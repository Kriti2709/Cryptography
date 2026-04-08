# app.py - Flask web dashboard
from flask import Flask, request, jsonify, render_template
import os, base64, tempfile, time

app = Flask(__name__)

# Rate limiter
_attempts = {}
MAX_ATTEMPTS = 3
COOLDOWN = 30

def _check_rate(ip):
    now = time.time()
    rec = _attempts.get(ip, {"count": 0, "locked_until": 0})
    if rec["locked_until"] > now:
        return False, int(rec["locked_until"] - now)
    return True, 0

def _fail(ip):
    rec = _attempts.get(ip, {"count": 0, "locked_until": 0})
    rec["count"] += 1
    if rec["count"] >= MAX_ATTEMPTS:
        rec["locked_until"] = time.time() + COOLDOWN
    _attempts[ip] = rec

def _reset(ip):
    _attempts[ip] = {"count": 0, "locked_until": 0}

def _remaining(ip):
    rec = _attempts.get(ip, {"count": 0, "locked_until": 0})
    return max(0, MAX_ATTEMPTS - rec["count"])

def _save_upload(b64_data, suffix=".png"):
    data = base64.b64decode(b64_data.split(",")[-1])
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    tmp.write(data)
    tmp.close()
    return tmp.name

def _cleanup(*paths):
    for p in paths:
        try:
            if p and os.path.exists(p):
                os.unlink(p)
        except Exception:
            pass

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/hide", methods=["POST"])
def api_hide():
    from crypto_utils import encrypt_message
    from stegano_utils import hide_data
    d = request.json
    img_path = out_path = None
    try:
        img_path = _save_upload(d["image"])
        out_path = img_path.replace(".png", "_stego.png")
        enc = encrypt_message(d["message"], d["password"])
        hide_data(img_path, enc, d["password"], out_path)
        with open(out_path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode()
        return jsonify({"success": True, "image": f"data:image/png;base64,{b64}"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path, out_path)

@app.route("/api/extract", methods=["POST"])
def api_extract():
    from crypto_utils import decrypt_message
    from stegano_utils import extract_data
    d = request.json
    ip = request.remote_addr
    ok, wait = _check_rate(ip)
    if not ok:
        return jsonify({"success": False, "error": f"Locked out. Wait {wait}s.", "locked": True})
    img_path = None
    try:
        img_path = _save_upload(d["image"])
        enc = extract_data(img_path, d["password"])
        msg = decrypt_message(enc, d["password"])
        _reset(ip)
        return jsonify({"success": True, "message": msg})
    except Exception:
        _fail(ip)
        remaining = _remaining(ip)
        return jsonify({"success": False,
                        "error": f"Wrong password or no hidden data. {remaining} attempt(s) left.",
                        "remaining": remaining})
    finally:
        _cleanup(img_path)

@app.route("/api/deniable/hide", methods=["POST"])
def api_deniable_hide():
    from crypto_utils import deniable_encrypt
    from stegano_utils import hide_data
    d = request.json
    if d["pw_a"] == d["pw_b"]:
        return jsonify({"success": False, "error": "Passwords A and B must be different."})
    img_path = out_path = None
    try:
        img_path = _save_upload(d["image"])
        out_path = img_path.replace(".png", "_deniable.png")
        blob = deniable_encrypt(d["real_msg"], d["decoy_msg"], d["pw_b"], d["pw_a"])
        hide_data(img_path, blob, d["pw_b"], out_path)
        with open(out_path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode()
        return jsonify({"success": True, "image": f"data:image/png;base64,{b64}"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path, out_path)

@app.route("/api/deniable/extract", methods=["POST"])
def api_deniable_extract():
    from crypto_utils import deniable_decrypt
    from stegano_utils import extract_data
    d = request.json
    img_path = None
    try:
        img_path = _save_upload(d["image"])
        blob = extract_data(img_path, d["password"])
        msg, role = deniable_decrypt(blob, d["password"])
        return jsonify({"success": True, "message": msg, "role": role})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path)

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    from stegano_utils import rs_analysis
    from steganalyzer import detect
    d = request.json
    img_path = None
    try:
        img_path = _save_upload(d["image"])
        rs = rs_analysis(img_path)
        ml = detect(img_path)
        return jsonify({"success": True, "rs": rs, "ml": ml})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path)

@app.route("/api/entropy", methods=["POST"])
def api_entropy():
    import numpy as np
    from PIL import Image
    from entropy_map import compute_entropy_map_fast, get_embedding_mask
    from io import BytesIO
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    d = request.json
    img_path = None
    try:
        img_path = _save_upload(d["image"])
        img = np.array(Image.open(img_path).convert("RGB"))
        emap = compute_entropy_map_fast(img)
        mask = get_embedding_mask(emap)

        fig, axes = plt.subplots(1, 3, figsize=(14, 4), facecolor="#0f0f1a")
        for ax in axes:
            ax.set_facecolor("#0f0f1a")
        axes[0].imshow(img)
        axes[0].set_title("Original", color="white", fontsize=12)
        axes[0].axis("off")

        im = axes[1].imshow(emap, cmap="inferno")
        axes[1].set_title("Entropy Map", color="white", fontsize=12)
        axes[1].axis("off")
        plt.colorbar(im, ax=axes[1])

        overlay = img.copy()
        overlay[~mask] = (overlay[~mask] * 0.2).astype(np.uint8)
        axes[2].imshow(overlay)
        axes[2].set_title("Embedding Zone (top 60%)", color="white", fontsize=12)
        axes[2].axis("off")

        plt.tight_layout()
        buf = BytesIO()
        plt.savefig(buf, format="png", dpi=120, facecolor="#0f0f1a")
        buf.seek(0)
        b64 = base64.b64encode(buf.read()).decode()
        plt.close()
        return jsonify({"success": True, "plot": f"data:image/png;base64,{b64}"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path)

@app.route("/api/shamir/split", methods=["POST"])
def api_shamir_split():
    import secrets as _sec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from crypto_utils import shamir_split
    from stegano_utils import hide_data
    d = request.json
    n, k = int(d["n"]), int(d["k"])
    if k > n:
        return jsonify({"success": False, "error": "K cannot exceed N."})
    img_path = out_path = None
    try:
        img_path = _save_upload(d["image"])
        out_path = img_path.replace(".png", "_shamir.png")
        session_key = _sec.token_bytes(32)
        nonce = _sec.token_bytes(12)
        ct = AESGCM(session_key).encrypt(nonce, d["message"].encode(), None)
        hide_data(img_path, nonce + ct, d["password"], out_path)
        shares = shamir_split(session_key, n, k)
        with open(out_path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode()
        share_list = [{"x": int(x), "data": s.hex()} for x, s in shares]
        return jsonify({"success": True,
                        "image": f"data:image/png;base64,{b64}",
                        "shares": share_list, "n": n, "k": k})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path, out_path)

@app.route("/api/shamir/reconstruct", methods=["POST"])
def api_shamir_reconstruct():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from crypto_utils import shamir_reconstruct
    from stegano_utils import extract_data
    d = request.json
    img_path = None
    try:
        img_path = _save_upload(d["image"])
        shares = [(s["x"], bytes.fromhex(s["data"])) for s in d["shares"]]
        session_key = shamir_reconstruct(shares)
        payload = extract_data(img_path, d["password"])
        nonce, ct = payload[:12], payload[12:]
        message = AESGCM(session_key).decrypt(nonce, ct, None).decode()
        return jsonify({"success": True, "message": message})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})
    finally:
        _cleanup(img_path)

if __name__ == "__main__":
    print("=" * 50)
    print("  StegoVault Web Dashboard")
    print("  Open: http://127.0.0.1:5000")
    print("=" * 50)
    app.run(debug=False, port=5000, host="127.0.0.1")
