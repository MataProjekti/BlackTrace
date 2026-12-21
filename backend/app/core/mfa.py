from __future__ import annotations

import base64
import hashlib
import os
import secrets
from io import BytesIO

import pyotp
import qrcode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings


def _get_mfa_key() -> bytes:
    settings = get_settings()
    if not settings.mfa_encryption_key:
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY is not configured. Set a base64-encoded 32-byte key."
        )
    try:
        key = base64.urlsafe_b64decode(settings.mfa_encryption_key.encode("utf-8"))
    except Exception as exc:
        raise RuntimeError("MFA_ENCRYPTION_KEY is not valid base64.") from exc
    if len(key) != 32:
        raise RuntimeError("MFA_ENCRYPTION_KEY must decode to exactly 32 bytes.")
    return key


def encrypt_secret(secret: str) -> str:
    """Encrypt a TOTP secret with AES-GCM. Never log the secret or ciphertext."""
    key = _get_mfa_key()
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, secret.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("utf-8")


def decrypt_secret(payload: str) -> str:
    """Decrypt an AES-GCM encrypted TOTP secret."""
    key = _get_mfa_key()
    try:
        raw = base64.urlsafe_b64decode(payload.encode("utf-8"))
    except Exception as exc:
        raise RuntimeError("Stored MFA secret is not valid base64.") from exc
    if len(raw) < 13:
        raise RuntimeError("Stored MFA secret is invalid.")
    nonce = raw[:12]
    ciphertext = raw[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, email: str, *, issuer_name: str = "BLACKTRACE") -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer_name)


def qr_data_uri(uri: str) -> str:
    image = qrcode.make(uri)
    buf = BytesIO()
    image.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def verify_totp(secret: str, code: str) -> bool:
    # valid_window=1 allows small clock drift.
    return bool(pyotp.TOTP(secret).verify(code.strip(), valid_window=1))


def generate_recovery_codes(count: int = 10) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(5)  # 10 hex chars
        codes.append(f"{raw[0:4]}-{raw[4:8]}-{raw[8:10]}{secrets.token_hex(1)}")
    # Normalize format to readable fixed groups.
    normalized: list[str] = []
    for _ in range(count):
        token = secrets.token_hex(6)
        normalized.append(f"{token[0:4]}-{token[4:8]}-{token[8:12]}")
    return normalized


def hash_recovery_code(code: str) -> str:
    normalized = code.strip().lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()
