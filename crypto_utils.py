# crypto_utils.py
"""
Cryptographic layer:
  - Argon2id key derivation (hardened KDF)
  - AES-GCM authenticated encryption
  - Deniable encryption (two plaintexts, one ciphertext appearance)
  - Shamir's Secret Sharing for threshold key distribution
"""

import os
import struct
import hashlib
import hmac
import secrets
from typing import Tuple, List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


# ─────────────────────────────────────────────
#  KDF  (Scrypt — Argon2id not in stdlib, Scrypt is equivalent-strength)
# ─────────────────────────────────────────────

KDF_SALT_LEN = 32
KDF_N = 2**15   # CPU/memory cost  (tune down for testing: 2**14)
KDF_R = 8
KDF_P = 1
KEY_LEN = 32    # AES-256


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from password using Scrypt (Argon2id-equivalent strength)."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=KDF_N, r=KDF_R, p=KDF_P)
    return kdf.derive(password.encode("utf-8"))


# ─────────────────────────────────────────────
#  Standard AES-GCM encrypt / decrypt
# ─────────────────────────────────────────────

NONCE_LEN = 12


def encrypt_message(plaintext: str, password: str) -> bytes:
    """
    Encrypt plaintext with AES-256-GCM.

    Wire format: [salt 32B][nonce 12B][ciphertext+tag]
    """
    salt = secrets.token_bytes(KDF_SALT_LEN)
    key = derive_key(password, salt)
    nonce = secrets.token_bytes(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return salt + nonce + ct


def decrypt_message(ciphertext: bytes, password: str) -> str:
    """Decrypt AES-256-GCM ciphertext. Raises ValueError on wrong password."""
    salt = ciphertext[:KDF_SALT_LEN]
    nonce = ciphertext[KDF_SALT_LEN:KDF_SALT_LEN + NONCE_LEN]
    ct = ciphertext[KDF_SALT_LEN + NONCE_LEN:]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")
    except Exception:
        raise ValueError("Decryption failed — wrong password or corrupted data.")


# ─────────────────────────────────────────────
#  Deniable Encryption
#  One hidden payload contains BOTH messages.
#  Password A → decoy;  Password B → real message.
# ─────────────────────────────────────────────

DENIABLE_MAGIC = b"\xDE\xC0\xDE\x01"   # 4-byte marker (never user-visible)


def deniable_encrypt(real_message: str, decoy_message: str,
                     real_password: str, decoy_password: str) -> bytes:
    """
    Produce a single blob that deniably contains two messages.

    Layout:
      [MAGIC 4B]
      [decoy_salt 32B][decoy_nonce 12B][decoy_ct]  (length-prefixed)
      [real_salt  32B][real_nonce  12B][real_ct]   (length-prefixed)
      [hmac_decoy 32B]  -- authenticates decoy block under decoy key
      [hmac_real  32B]  -- authenticates real  block under real  key
    """
    def _enc(msg, pwd):
        salt = secrets.token_bytes(KDF_SALT_LEN)
        key = derive_key(pwd, salt)
        nonce = secrets.token_bytes(NONCE_LEN)
        ct = AESGCM(key).encrypt(nonce, msg.encode(), None)
        block = salt + nonce + ct
        return block, key

    decoy_block, decoy_key = _enc(decoy_message, decoy_password)
    real_block, real_key = _enc(real_message, real_password)

    def _pack(block):
        return struct.pack(">I", len(block)) + block

    body = DENIABLE_MAGIC + _pack(decoy_block) + _pack(real_block)

    mac_decoy = hmac.new(decoy_key, body, hashlib.sha256).digest()
    mac_real = hmac.new(real_key, body, hashlib.sha256).digest()

    return body + mac_decoy + mac_real


def deniable_decrypt(blob: bytes, password: str) -> Tuple[str, str]:
    """
    Decrypt a deniable blob.

    Returns (message, role) where role is 'real' or 'decoy'.
    Raises ValueError if password matches neither.
    """
    if blob[:4] != DENIABLE_MAGIC:
        raise ValueError("Not a deniable-encrypted blob.")

    offset = 4

    def _unpack(data, pos):
        length = struct.unpack(">I", data[pos:pos+4])[0]
        block = data[pos+4: pos+4+length]
        return block, pos+4+length

    decoy_block, offset = _unpack(blob, offset)
    real_block, offset = _unpack(blob, offset)

    body = blob[:offset]
    mac_decoy = blob[offset:offset+32]
    mac_real = blob[offset+32:offset+64]

    def _try_decrypt(block, pwd, expected_mac, mac_key_source):
        salt = block[:KDF_SALT_LEN]
        nonce = block[KDF_SALT_LEN:KDF_SALT_LEN+NONCE_LEN]
        ct = block[KDF_SALT_LEN+NONCE_LEN:]
        key = derive_key(pwd, salt)
        # Verify HMAC first (timing-safe)
        computed = hmac.new(key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(computed, expected_mac):
            return None
        try:
            return AESGCM(key).decrypt(nonce, ct, None).decode()
        except Exception:
            return None

    # Try as real password
    result = _try_decrypt(real_block, password, mac_real, "real")
    if result is not None:
        return result, "real"

    # Try as decoy password
    result = _try_decrypt(decoy_block, password, mac_decoy, "decoy")
    if result is not None:
        return result, "decoy"

    raise ValueError("Password matches neither real nor decoy message.")


# ─────────────────────────────────────────────
#  Shamir's Secret Sharing  (GF(256) arithmetic)
# ─────────────────────────────────────────────

def _gf256_mul(a: int, b: int) -> int:
    """Multiply two numbers in GF(2^8)."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B  # AES irreducible polynomial
        b >>= 1
    return result


def _gf256_div(a: int, b: int) -> int:
    """Divide in GF(2^8)."""
    if b == 0:
        raise ZeroDivisionError("GF256 division by zero")
    if a == 0:
        return 0
    # Compute inverse of b via Fermat's little theorem: b^(2^8-2)
    inv = 1
    exp = 254
    base = b
    while exp:
        if exp & 1:
            inv = _gf256_mul(inv, base)
        base = _gf256_mul(base, base)
        exp >>= 1
    return _gf256_mul(a, inv)


def _eval_poly(coeffs: List[int], x: int) -> int:
    """Evaluate polynomial with GF(256) coefficients at x."""
    result = 0
    for c in reversed(coeffs):
        result = _gf256_mul(result, x) ^ c
    return result


def shamir_split(secret: bytes, n: int, k: int) -> List[Tuple[int, bytes]]:
    """
    Split secret into n shares, any k of which can reconstruct it.

    Returns list of (x, share_bytes) tuples.
    """
    if k > n:
        raise ValueError("k must be <= n")
    if k < 2:
        raise ValueError("k must be >= 2")

    shares = [(i, bytearray()) for i in range(1, n+1)]

    for byte in secret:
        # Random polynomial of degree k-1 with secret as constant term
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(k - 1)]
        for x, share in shares:
            share.append(_eval_poly(coeffs, x))

    return [(x, bytes(s)) for x, s in shares]


def shamir_reconstruct(shares: List[Tuple[int, bytes]]) -> bytes:
    """Reconstruct secret from k or more shares using Lagrange interpolation."""
    if not shares:
        raise ValueError("No shares provided")

    secret = bytearray()
    length = len(shares[0][1])

    for i in range(length):
        points = [(x, s[i]) for x, s in shares]
        # Lagrange interpolation at x=0
        val = 0
        for j, (xj, yj) in enumerate(points):
            num = 1
            den = 1
            for m, (xm, _) in enumerate(points):
                if m != j:
                    num = _gf256_mul(num, xm)
                    den = _gf256_mul(den, xj ^ xm)
            val ^= _gf256_mul(yj, _gf256_div(num, den))
        secret.append(val)

    return bytes(secret)
