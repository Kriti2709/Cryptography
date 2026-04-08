# entropy_map.py
"""
Texture entropy analysis module.

Computes a per-pixel entropy map of an image to guide adaptive embedding.
High-entropy regions (busy textures, edges) are preferred for hiding data
because changes there are statistically indistinguishable from natural noise.
"""

import numpy as np
from PIL import Image
import cv2


def compute_entropy_map(image: np.ndarray, block_size: int = 8) -> np.ndarray:
    """
    Compute a local Shannon entropy map for the image.

    For each pixel, compute the entropy of an NxN neighbourhood.
    Higher values = more texture = safer to embed.

    Args:
        image: Grayscale or RGB numpy array (uint8).
        block_size: Neighbourhood size for entropy estimation.

    Returns:
        2D float32 array of per-pixel entropy values (0.0 – 8.0 bits).
    """
    if image.ndim == 3:
        gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
    else:
        gray = image.copy()

    gray = gray.astype(np.float32)
    h, w = gray.shape
    entropy_map = np.zeros((h, w), dtype=np.float32)
    half = block_size // 2

    # Pad to handle borders
    padded = np.pad(gray, half, mode="reflect")

    for y in range(h):
        for x in range(w):
            block = padded[y:y + block_size, x:x + block_size].astype(np.uint8)
            hist = np.bincount(block.flatten(), minlength=256).astype(np.float32)
            hist /= hist.sum() + 1e-10
            nonzero = hist[hist > 0]
            entropy_map[y, x] = -np.sum(nonzero * np.log2(nonzero))

    return entropy_map


def compute_entropy_map_fast(image: np.ndarray, block_size: int = 8) -> np.ndarray:
    """
    Fast entropy map using sliding-window box filter approximation.
    Uses local variance as a proxy for entropy (highly correlated, 50x faster).

    Args:
        image: Grayscale or RGB numpy array (uint8).
        block_size: Neighbourhood size.

    Returns:
        2D float32 normalised entropy proxy map (0.0 – 1.0).
    """
    if image.ndim == 3:
        gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY).astype(np.float32)
    else:
        gray = image.astype(np.float32)

    kernel = np.ones((block_size, block_size), np.float32) / (block_size ** 2)

    mean = cv2.filter2D(gray, -1, kernel)
    mean_sq = cv2.filter2D(gray ** 2, -1, kernel)
    variance = np.maximum(mean_sq - mean ** 2, 0)

    # Add edge response (Laplacian magnitude)
    laplacian = np.abs(cv2.Laplacian(gray.astype(np.uint8), cv2.CV_32F))

    combined = variance + laplacian * 2.0
    # Normalize to [0, 1]
    mn, mx = combined.min(), combined.max()
    if mx > mn:
        combined = (combined - mn) / (mx - mn)
    return combined.astype(np.float32)


def get_embedding_mask(entropy_map: np.ndarray,
                       threshold_percentile: float = 40.0) -> np.ndarray:
    """
    Build a boolean mask of pixels safe to embed into.

    Args:
        entropy_map: 2D entropy map from compute_entropy_map_fast.
        threshold_percentile: Only use pixels above this entropy percentile.

    Returns:
        Boolean 2D mask — True = safe to embed.
    """
    threshold = np.percentile(entropy_map, threshold_percentile)
    return entropy_map >= threshold


def visualize_entropy(image_path: str, save_path: str = None):
    """
    Generate and optionally save a side-by-side entropy visualization.
    Useful for paper figures.

    Args:
        image_path: Path to source PNG image.
        save_path: If given, save the visualization there.

    Returns:
        PIL Image of the visualization.
    """
    import matplotlib.pyplot as plt
    import matplotlib.cm as cm

    img = np.array(Image.open(image_path).convert("RGB"))
    emap = compute_entropy_map_fast(img)
    mask = get_embedding_mask(emap)

    fig, axes = plt.subplots(1, 3, figsize=(14, 4))
    axes[0].imshow(img)
    axes[0].set_title("Original Image")
    axes[0].axis("off")

    im = axes[1].imshow(emap, cmap="hot", vmin=0, vmax=1)
    axes[1].set_title("Entropy Map (bright = high entropy)")
    axes[1].axis("off")
    plt.colorbar(im, ax=axes[1], fraction=0.046)

    overlay = img.copy()
    overlay[~mask] = (overlay[~mask] * 0.3).astype(np.uint8)
    axes[2].imshow(overlay)
    axes[2].set_title(f"Embedding Region\n(top {100 - 40:.0f}% entropy pixels)")
    axes[2].axis("off")

    plt.suptitle("Adaptive Entropy-Guided Embedding Analysis", fontsize=13, fontweight="bold")
    plt.tight_layout()

    if save_path:
        plt.savefig(save_path, dpi=150, bbox_inches="tight")
    buf_img = fig
    plt.close()
    return fig
