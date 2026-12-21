"""Symmetric encryption for stored third-party API credentials.

Uses INTEL_ENCRYPTION_KEY when set, then MFA_ENCRYPTION_KEY, then a key derived
from JWT_SECRET_KEY so local development works without extra configuration.
Production deployments should set INTEL_ENCRYPTION_KEY (base64, 32 bytes).
"""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings


def _key() -> bytes:
    settings = get_settings()
    raw = settings.intel_encryption_key or settings.mfa_encryption_key
    if raw:
        try:
            key = base64.urlsafe_b64decode(raw.encode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError("Encryption key is not valid base64.") from exc
        if len(key) != 32:
            raise RuntimeError("Encryption key must decode to exactly 32 bytes.")
        return key
    return hashlib.sha256(f"blacktrace-intel:{settings.jwt_secret_key}".encode()).digest()


def encrypt_value(value: str) -> str:
    nonce = os.urandom(12)
    ciphertext = AESGCM(_key()).encrypt(nonce, value.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("utf-8")


def decrypt_value(payload: str) -> str:
    raw = base64.urlsafe_b64decode(payload.encode("utf-8"))
    if len(raw) < 13:
        raise RuntimeError("Stored credential is invalid.")
    plaintext = AESGCM(_key()).decrypt(raw[:12], raw[12:], None)
    return plaintext.decode("utf-8")
