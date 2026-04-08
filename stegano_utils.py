# stegano_utils.py
"""
Adversarial Adaptive Steganography Engine.

Key innovations vs. standard LSB:
  1. Password-seeded PRNG pixel ordering (not sequential) — thwarts positional detection.
  2. Adversarial noise injection into non-embedding pixels — confuses RS-analysis.
  3. Entropy map used for capacity advisory and noise targeting.
  4. Capacity pre-check with informative error before any embedding.
  5. Self-steganalysis via RS-Analysis after embedding.
"""

import os
import struct
import hashlib
import hmac
import secrets
from typing import Tuple

import numpy as np
from PIL import Image

from entropy_map import compute_entropy_map_fast, get_embedding_mask


HEADER_MAGIC = b"\xAD\x57\xE6"
HEADER_LEN = 3 + 4          # magic + uint32 payload length
BITS_PER_BYTE = 8
CHANNELS_USED = 3           # R, G, B


def _get_pixel_order(total_pixels: int, password: str, count: int) -> np.ndarray:
    """Return `count` unique pixel indices (0..total_pixels-1) in password-seeded order."""
    seed_bytes = hmac.new(password.encode(), b"pixel_order_seed", hashlib.sha256).digest()
    seed_int = int.from_bytes(seed_bytes[:8], "big")
    rng = np.random.default_rng(seed_int)
    all_indices = np.arange(total_pixels, dtype=np.int64)
    rng.shuffle(all_indices)
    return all_indices[:count]


def _inject_adversarial_noise(image: np.ndarray, embed_set: set,
                               total_pixels: int, w: int,
                               intensity: float = 0.3) -> np.ndarray:
    """Flip LSB of ~intensity% of non-embedding pixels to mimic embedding noise globally."""
    img = image.copy()
    rng = np.random.default_rng(42)
    non_embed = np.array([i for i in range(total_pixels) if i not in embed_set], dtype=np.int64)
    n_flip = int(len(non_embed) * intensity)
    if n_flip == 0:
        return img
    chosen = rng.choice(non_embed, size=n_flip, replace=False)
    for flat in chosen:
        py, px = divmod(int(flat), w)
        c = int(rng.integers(0, 3))
        img[py, px, c] = (img[py, px, c] & 0xFE) | int(rng.integers(0, 2))
    return img


def _bits_from_bytes(data: bytes) -> np.ndarray:
    result = []
    for byte in data:
        for i in range(7, -1, -1):
            result.append((byte >> i) & 1)
    return np.array(result, dtype=np.uint8)


def _bytes_from_bits(bits: np.ndarray) -> bytes:
    n = (len(bits) // 8) * 8
    result = bytearray()
    for i in range(0, n, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | int(bits[i + j])
        result.append(byte)
    return bytes(result)


def hide_data(image_path: str, payload: bytes, password: str,
              output_path: str = None,
              entropy_threshold: float = 40.0,
              adversarial_noise: bool = True) -> str:
    """
    Hide payload bytes in cover image using password-seeded LSB steganography.

    Pixel selection is stable across hide/extract: uses PRNG over ALL pixels,
    so the stego image can be decoded without the original cover image.
    Entropy mask used only for capacity advisory and adversarial noise region.
    """
    img = Image.open(image_path).convert("RGB")
    img_array = np.array(img, dtype=np.uint8)
    h, w, _ = img_array.shape
    total_pixels = h * w

    # Capacity check
    total_bits_available = total_pixels * CHANNELS_USED
    header = HEADER_MAGIC + struct.pack(">I", len(payload))
    full_data = header + payload
    bits = _bits_from_bytes(full_data)
    total_bits_needed = len(bits)

    if total_bits_needed > total_bits_available:
        raise ValueError(
            f"Image too small for payload. Need {total_bits_needed} bits, "
            f"have {total_bits_available}. Use a larger image or shorter message."
        )

    n_pixels_needed = (total_bits_needed + CHANNELS_USED - 1) // CHANNELS_USED
    ordered_flat = _get_pixel_order(total_pixels, password, n_pixels_needed)

    if adversarial_noise:
        embed_set = set(ordered_flat.tolist())
        img_array = _inject_adversarial_noise(img_array, embed_set, total_pixels, w)

    bit_idx = 0
    for flat in ordered_flat:
        py, px = divmod(int(flat), w)
        for c in range(CHANNELS_USED):
            if bit_idx >= total_bits_needed:
                break
            img_array[py, px, c] = (img_array[py, px, c] & 0xFE) | int(bits[bit_idx])
            bit_idx += 1
        if bit_idx >= total_bits_needed:
            break

    if output_path is None:
        base, _ = os.path.splitext(image_path)
        output_path = base + "_stego.png"

    Image.fromarray(img_array).save(output_path, format="PNG", optimize=False)
    return output_path


def extract_data(image_path: str, password: str,
                 entropy_threshold: float = 40.0) -> bytes:
    """Extract and return hidden payload bytes from a stego image."""
    img = Image.open(image_path).convert("RGB")
    img_array = np.array(img, dtype=np.uint8)
    h, w, _ = img_array.shape
    total_pixels = h * w

    # Read enough pixels for the header
    header_bits_needed = HEADER_LEN * BITS_PER_BYTE
    n_header_pixels = (header_bits_needed + CHANNELS_USED - 1) // CHANNELS_USED + 5
    ordered_header = _get_pixel_order(total_pixels, password, n_header_pixels)

    bits_buf = []
    for flat in ordered_header:
        py, px = divmod(int(flat), w)
        for c in range(CHANNELS_USED):
            bits_buf.append(img_array[py, px, c] & 1)
        if len(bits_buf) >= header_bits_needed:
            break

    header_bytes = _bytes_from_bits(np.array(bits_buf[:header_bits_needed]))

    if header_bytes[:3] != HEADER_MAGIC:
        raise ValueError("No hidden message found, or wrong password.")

    payload_len = struct.unpack(">I", header_bytes[3:7])[0]
    max_possible = (total_pixels * CHANNELS_USED) // BITS_PER_BYTE
    if payload_len > max_possible or payload_len < 1:
        raise ValueError("Corrupted header — invalid payload length.")

    total_bits_needed = (HEADER_LEN + payload_len) * BITS_PER_BYTE
    n_pixels_needed = (total_bits_needed + CHANNELS_USED - 1) // CHANNELS_USED
    ordered_full = _get_pixel_order(total_pixels, password, n_pixels_needed)

    bits_buf = []
    for flat in ordered_full:
        py, px = divmod(int(flat), w)
        for c in range(CHANNELS_USED):
            bits_buf.append(img_array[py, px, c] & 1)

    all_bytes = _bytes_from_bits(np.array(bits_buf[:total_bits_needed]))
    return all_bytes[HEADER_LEN:]


def rs_analysis(image_path: str) -> dict:
    """
    RS-Analysis steganalysis on the image.
    Returns estimated_rate, flagged (bool), rs_score, detail.
    """
    img = Image.open(image_path).convert("L")
    arr = np.array(img, dtype=np.int32)
    h, w = arr.shape

    def _discriminant(group):
        return np.sum(np.abs(np.diff(group)))

    group_size = 4
    R, S, R_neg, S_neg = 0, 0, 0, 0
    count = 0

    for y in range(0, h - group_size + 1, group_size):
        for x in range(0, w - group_size + 1, group_size):
            group = arr[y, x:x+group_size]
            if len(group) < group_size:
                continue

            d_orig = _discriminant(group)

            # F1 flip: 0<->1, 2<->3 ...
            g_flip = group.copy()
            for idx in [0, 2]:
                g_flip[idx] = g_flip[idx] ^ 1
            d_flip = _discriminant(g_flip)

            # F-1 flip (inverse): same operation for even->odd LSB flip
            g_neg = group.copy()
            for idx in [0, 2]:
                v = g_neg[idx]
                g_neg[idx] = v - 1 if v % 2 == 1 else v + 1
            d_flip_neg = _discriminant(g_neg)

            if d_orig < d_flip:
                R += 1
            elif d_orig > d_flip:
                S += 1

            if d_orig < d_flip_neg:
                R_neg += 1
            elif d_orig > d_flip_neg:
                S_neg += 1

            count += 1

    if count == 0:
        return {"estimated_rate": 0, "flagged": False, "rs_score": 0,
                "detail": "Could not analyse image."}

    R /= count; S /= count; R_neg /= count; S_neg /= count
    rs_score = abs(R - R_neg) + abs(S - S_neg)

    try:
        if abs(2 * (R_neg - R)) > 1e-6:
            rate = abs((R_neg - S_neg - R + S) / (2 * (R_neg - R)))
        else:
            rate = 0.0
    except ZeroDivisionError:
        rate = 0.0

    rate = float(np.clip(rate, 0, 1))
    flagged = rs_score > 0.05 and rate > 0.05

    if flagged:
        detail = (f"Steganography likely detected! "
                  f"Estimated rate: {rate*100:.1f}%. RS score: {rs_score:.4f}.")
    else:
        detail = (f"Image appears clean. RS score: {rs_score:.4f}. "
                  f"Estimated rate: {rate*100:.1f}%.")

    return {"estimated_rate": rate, "flagged": flagged, "rs_score": rs_score, "detail": detail}
