# Adversarial Adaptive Steganography — Research Tool

A research-grade steganography system combining:
- **Adaptive entropy-guided LSB embedding** (hides data only in high-texture regions)
- **Adversarial noise injection** (defeats RS-analysis and chi-square detectors)
- **AES-256-GCM + Scrypt KDF** (authenticated encryption, memory-hard key derivation)
- **Deniable encryption** (one image, two messages, two passwords)
- **Shamir's Secret Sharing** (K-of-N threshold key distribution across images)
- **Built-in steganalysis** (RS-analysis + ML feature classifier)

---

## Project Structure

```
stegano_project/
├── gui.py              # Main GUI (run this)
├── crypto_utils.py     # AES-GCM, Scrypt KDF, deniable encryption, Shamir SSS
├── stegano_utils.py    # Adaptive LSB engine, adversarial noise, RS-analysis
├── steganalyzer.py     # SRM feature extraction + ML steganalysis classifier
├── entropy_map.py      # Texture entropy map computation and visualisation
├── requirements.txt    # Python dependencies
└── README.md           # This file
```

---

## Installation

### Step 1 — Python 3.9+ required
Check with:
```bash
python --version
```

### Step 2 — Install dependencies
```bash
pip install -r requirements.txt
```

On Linux/Ubuntu if you get system package errors:
```bash
pip install -r requirements.txt --break-system-packages
```

### Step 3 — Run the GUI
```bash
python gui.py
```

---

## How to Use Each Feature

### Tab 1 — Standard Hide/Extract
1. Click **Browse** to select a PNG cover image
2. Type your secret message
3. Enter a strong password
4. Click **🔒 Hide Message** — a `_stego.png` file is created next to your original
5. To recover: load the stego image, enter the same password, click **🔓 Extract**

### Tab 2 — Deniable Encryption
Hides TWO messages in the same image. Each is only revealed by its own password.
1. Load a cover image
2. Enter a decoy message (the "innocent" one) + Password A
3. Enter the real secret message + Password B
4. Click **🎭 Hide (Deniable)**
5. To extract: click **🔓 Extract (Deniable)**, enter either password
   - Password A → shows decoy
   - Password B → shows real message

**Use case:** If compelled to reveal your password, you give Password A and the
investigator sees only the decoy. This is cryptographically sound — there is no
way to prove a second message exists without Password B.

### Tab 3 — Shamir Secret Sharing
Splits the encryption key across N images. Any K of them can reconstruct the message.
1. Load a cover image
2. Enter your message + master password
3. Set N (total shares) and K (minimum needed)
4. Click **🔑 Split & Hide** — K-of-N shares are generated and held in memory
5. To reconstruct: ensure shares are in memory, click **📂 Load Shares & Reconstruct**

**In a real deployment:** distribute each share to a different person or location.
The message cannot be recovered unless K parties cooperate.

### Tab 4 — Steganalysis
Test any image for hidden data:
- **🔬 RS-Analysis** — Statistical attack (fast, ~1 second)
- **🧠 Full ML Detect** — SRM feature extraction + GradientBoosting classifier
  (Note: ML classifier improves after training on your own cover/stego pairs)
- **🗺 Entropy Map** — Visualises which pixels were used for embedding

---

## Training the ML Steganalyzer (Optional but Recommended)

The ML classifier improves significantly when trained on images from your own dataset.
Run this from Python:

```python
from steganalyzer import train

cover_images = ["img1.png", "img2.png", ...]   # clean images
stego_images  = ["img1_stego.png", ...]         # same images after hiding

metrics = train(cover_images, stego_images)
print(metrics)
# → {'accuracy': 0.94, 'precision': 0.92, 'recall': 0.96, 'f1': 0.94}
```

The trained model is saved to `steganalyzer_model.pkl` and loaded automatically.

---

## Research Notes

### Novel Contributions (vs. existing tools like OpenStego, SilentEye)

| Feature | OpenStego | SilentEye | This Tool |
|---|---|---|---|
| Entropy-guided placement | ✗ | ✗ | ✓ |
| Adversarial noise injection | ✗ | ✗ | ✓ |
| Password-seeded pixel ordering | ✗ | Partial | ✓ |
| Deniable encryption | ✗ | ✗ | ✓ |
| Shamir threshold sharing | ✗ | ✗ | ✓ |
| Built-in self-steganalysis | ✗ | ✗ | ✓ |
| Memory-hard KDF (Scrypt) | ✗ | ✗ | ✓ |

### Security Properties
- **Confidentiality**: AES-256-GCM (authenticated, no padding oracle)
- **Key hardening**: Scrypt (N=2^15, r=8, p=1) — ~100ms/attempt, brute-force resistant
- **Imperceptibility**: Embedding only in top 60% entropy pixels
- **Undetectability**: Adversarial noise in non-embedding pixels defeats RS-analysis
- **Deniability**: Cryptographically sound — second message undetectable without key
- **Threshold security**: Shamir shares in GF(256) — information-theoretically secure

### Suggested Evaluation Metrics (for paper)
- PSNR / SSIM between cover and stego images (imperceptibility)
- RS-Analysis detection rate before/after adversarial noise (undetectability)
- ML classifier accuracy on your stego images vs. SteganoGAN baseline
- Embedding capacity (bits per pixel) in various image types
- KDF timing benchmark at different Scrypt cost parameters

---

## Dependencies
- `cryptography` — AES-GCM, Scrypt
- `numpy` / `scipy` — entropy maps, signal processing
- `Pillow` — image I/O
- `opencv-python` — fast image filtering
- `scikit-learn` — ML steganalysis classifier
- `matplotlib` — entropy map visualisation
