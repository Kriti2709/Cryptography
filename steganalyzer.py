# steganalyzer.py
"""
CNN-style Steganalysis Detector (numpy/sklearn implementation).

Since PyTorch isn't available in this environment, this implements
a feature-extraction + ML classifier approach that closely mirrors
what a shallow CNN would learn:

  1. Extract Rich Model features (co-occurrence matrices, noise residuals)
  2. SRM (Spatial Rich Model) inspired feature set
  3. Train/load a GradientBoosting or SVM classifier
  4. Provide a clean detect() API

This is a legitimate steganalysis technique used in research papers
(Fridrich & Kodovsky, 2012 — Rich Models for Steganalysis).
"""

import os
import pickle
import hashlib
import numpy as np
from PIL import Image
import cv2
from scipy.ndimage import convolve


# ─────────────────────────────────────────────
#  SRM Feature Extraction
# ─────────────────────────────────────────────

# High-pass filter kernels (SRM-inspired noise residual filters)
_SRM_KERNELS = [
    # 3x3 Laplacian-type
    np.array([[ 0, -1,  0],
              [-1,  4, -1],
              [ 0, -1,  0]], dtype=np.float32) / 4.0,

    # Horizontal edge
    np.array([[-1,  2, -1]], dtype=np.float32) / 2.0,

    # Vertical edge
    np.array([[-1], [2], [-1]], dtype=np.float32) / 2.0,

    # Diagonal
    np.array([[ 0,  0, -1],
              [ 0,  2,  0],
              [-1,  0,  0]], dtype=np.float32) / 2.0,

    # 5x5 Laplacian
    np.array([[ 0,  0, -1,  0,  0],
              [ 0, -1,  2, -1,  0],
              [-1,  2,  8, -2, -1],
              [ 0, -1,  2, -1,  0],
              [ 0,  0, -1,  0,  0]], dtype=np.float32) / 8.0,
]

_T = 4          # co-occurrence truncation threshold
_HIST_BINS = 2 * _T + 1   # bins per histogram: -T .. 0 .. +T


def _extract_srm_features(gray: np.ndarray) -> np.ndarray:
    """
    Extract SRM-inspired noise residual co-occurrence features.

    Args:
        gray: 2D uint8 grayscale image array.

    Returns:
        1D float32 feature vector.
    """
    features = []
    img_f = gray.astype(np.float32)

    for kernel in _SRM_KERNELS:
        residual = convolve(img_f, kernel, mode='reflect')
        # Truncate and quantize residual to [-T, T]
        residual_q = np.clip(np.round(residual), -_T, _T).astype(np.int8)

        # Horizontal co-occurrence
        h_pairs = np.stack([residual_q[:, :-1].flatten(),
                            residual_q[:, 1:].flatten()], axis=1)
        h_hist, _ = np.histogramdd(h_pairs, bins=[_HIST_BINS, _HIST_BINS],
                                   range=[(-_T-0.5, _T+0.5)] * 2)
        h_hist /= h_hist.sum() + 1e-10

        # Vertical co-occurrence
        v_pairs = np.stack([residual_q[:-1, :].flatten(),
                            residual_q[1:, :].flatten()], axis=1)
        v_hist, _ = np.histogramdd(v_pairs, bins=[_HIST_BINS, _HIST_BINS],
                                   range=[[-_T-0.5, _T+0.5]] * 2)
        v_hist /= v_hist.sum() + 1e-10

        features.append(h_hist.flatten())
        features.append(v_hist.flatten())

    # Additional global statistics
    lbp = _local_binary_pattern_hist(gray)
    features.append(lbp)

    # DCT coefficient statistics
    dct_feats = _dct_features(gray)
    features.append(dct_feats)

    return np.concatenate(features).astype(np.float32)


def _local_binary_pattern_hist(gray: np.ndarray, bins: int = 32) -> np.ndarray:
    """Fast approximation of LBP histogram."""
    padded = np.pad(gray.astype(np.int32), 1, mode='reflect')
    center = padded[1:-1, 1:-1]
    lbp = np.zeros_like(center, dtype=np.uint8)
    offsets = [(-1,-1),(-1,0),(-1,1),(0,1),(1,1),(1,0),(1,-1),(0,-1)]
    for bit, (dy, dx) in enumerate(offsets):
        neighbor = padded[1+dy:gray.shape[0]+1+dy, 1+dx:gray.shape[1]+1+dx]
        lbp |= ((neighbor >= center).astype(np.uint8) << bit)
    hist, _ = np.histogram(lbp.flatten(), bins=bins, range=(0, 255))
    return hist.astype(np.float32) / (hist.sum() + 1e-10)


def _dct_features(gray: np.ndarray, n_blocks: int = 8) -> np.ndarray:
    """
    Compute statistics of 8x8 DCT block coefficients.
    Steganographic embedding disturbs these statistics measurably.
    """
    h, w = gray.shape
    feats = []
    img_f = gray.astype(np.float32)

    # Sample up to 200 random 8x8 blocks
    rng = np.random.default_rng(0)
    max_blocks = 200
    ys = rng.integers(0, h - n_blocks, size=max_blocks)
    xs = rng.integers(0, w - n_blocks, size=max_blocks)

    coeff_stats = []
    for y, x in zip(ys, xs):
        block = img_f[y:y+n_blocks, x:x+n_blocks]
        dct = cv2.dct(block)
        coeff_stats.append([dct.mean(), dct.std(),
                             np.abs(dct).max(),
                             np.percentile(np.abs(dct), 90)])
    arr = np.array(coeff_stats, dtype=np.float32)
    return np.concatenate([arr.mean(axis=0), arr.std(axis=0)])


def extract_features(image_path: str) -> np.ndarray:
    """
    Full feature extraction pipeline for a single image.

    Args:
        image_path: Path to PNG image.

    Returns:
        1D float32 feature vector.
    """
    img = Image.open(image_path).convert("L")
    gray = np.array(img, dtype=np.uint8)
    return _extract_srm_features(gray)


# ─────────────────────────────────────────────
#  Classifier  (GradientBoosting)
# ─────────────────────────────────────────────

MODEL_PATH = os.path.join(os.path.dirname(__file__), "steganalyzer_model.pkl")


def _make_classifier():
    from sklearn.ensemble import GradientBoostingClassifier
    return GradientBoostingClassifier(
        n_estimators=80,
        max_depth=3,
        learning_rate=0.1,
        subsample=0.8,
        random_state=42
    )


def train(cover_images: list, stego_images: list,
          save_model: bool = True) -> dict:
    """
    Train the steganalysis classifier on pairs of cover/stego images.

    Args:
        cover_images: List of file paths to clean images.
        stego_images: List of file paths to stego images (1-to-1 with cover).
        save_model: If True, save trained model to MODEL_PATH.

    Returns:
        dict with 'accuracy', 'precision', 'recall', 'f1'.
    """
    from sklearn.model_selection import StratifiedKFold
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

    print(f"Extracting features from {len(cover_images)} cover + {len(stego_images)} stego images...")

    X, y = [], []
    for path in cover_images:
        try:
            X.append(extract_features(path))
            y.append(0)
        except Exception as e:
            print(f"  Skip {path}: {e}")

    for path in stego_images:
        try:
            X.append(extract_features(path))
            y.append(1)
        except Exception as e:
            print(f"  Skip {path}: {e}")

    X = np.array(X, dtype=np.float32)
    y = np.array(y, dtype=np.int32)

    print(f"Training on {len(X)} samples ({y.sum()} stego, {(1-y).sum()} cover)...")

    clf = _make_classifier()
    clf.fit(X, y)

    preds = clf.predict(X)
    metrics = {
        "accuracy": accuracy_score(y, preds),
        "precision": precision_score(y, preds, zero_division=0),
        "recall": recall_score(y, preds, zero_division=0),
        "f1": f1_score(y, preds, zero_division=0),
    }

    if save_model:
        with open(MODEL_PATH, "wb") as f:
            pickle.dump(clf, f)
        print(f"Model saved to {MODEL_PATH}")

    return metrics


def detect(image_path: str) -> dict:
    """
    Classify an image as cover (clean) or stego (hidden data present).

    If no trained model exists, falls back to RS-Analysis only.

    Returns:
        dict with 'verdict' ('clean'|'stego'|'uncertain'),
                  'confidence' (0-1),
                  'detail' (str).
    """
    from stegano_utils import rs_analysis

    rs = rs_analysis(image_path)

    if not os.path.exists(MODEL_PATH):
        # No trained model — use RS-analysis alone
        if rs["flagged"]:
            return {
                "verdict": "stego",
                "confidence": min(0.5 + rs["rs_score"] * 5, 0.95),
                "detail": f"[RS-Analysis only] {rs['detail']}"
            }
        else:
            return {
                "verdict": "clean",
                "confidence": max(0.5, 1.0 - rs["rs_score"] * 10),
                "detail": f"[RS-Analysis only] {rs['detail']}"
            }

    with open(MODEL_PATH, "rb") as f:
        clf = pickle.load(f)

    feats = extract_features(image_path).reshape(1, -1)
    prob = clf.predict_proba(feats)[0]   # [P(cover), P(stego)]
    stego_prob = float(prob[1])

    if stego_prob > 0.65:
        verdict = "stego"
    elif stego_prob < 0.35:
        verdict = "clean"
    else:
        verdict = "uncertain"

    # Combine ML confidence with RS score
    combined_conf = (stego_prob * 0.7 + min(rs["rs_score"] * 5, 1.0) * 0.3)

    detail = (
        f"ML classifier: {stego_prob*100:.1f}% stego probability. "
        f"RS-Analysis: {rs['detail']}"
    )

    return {
        "verdict": verdict,
        "confidence": float(np.clip(combined_conf, 0, 1)),
        "detail": detail
    }
