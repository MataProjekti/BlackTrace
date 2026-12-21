from __future__ import annotations

import re

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Argon2id is the Phase 2 password hash choice (documented in docs/PROGRESS.md).
_password_hasher = PasswordHasher(type=Type.ID)

# Small local blocklist; not a substitute for a full breached-password service.
_BLOCKLIST = {
    "password",
    "123456789",
    "qwerty",
    "letmein",
    "admin123",
    "welcome123",
    "blacktrace",
    "changeme",
    "iloveyou",
    "monkey",
    "dragon",
}


def hash_password(password: str) -> str:
    """Hash a password using Argon2id. Never log the plaintext password."""
    return _password_hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Verify a password against an Argon2id hash."""
    try:
        return _password_hasher.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def validate_password_policy(password: str) -> None:
    """Validate password policy.

    Policy:
    - minimum 12 characters
    - reject passwords containing common blocked terms
    """
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")

    normalized = re.sub(r"[^a-z0-9]+", "", password.lower())
    for blocked in _BLOCKLIST:
        blocked_norm = re.sub(r"[^a-z0-9]+", "", blocked.lower())
        if blocked_norm and blocked_norm in normalized:
            raise ValueError("Password is too common. Choose a stronger password.")
