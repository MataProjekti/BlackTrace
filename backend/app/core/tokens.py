from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from app.core.config import get_settings

AUDIENCE = "blacktrace-api"
ISSUER = "blacktrace"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _encode(payload: dict[str, Any]) -> str:
    settings = get_settings()
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(
    *,
    subject: str,
    organization_id: str,
    role: str,
    jti: str | None = None,
) -> str:
    settings = get_settings()
    now = _utc_now()
    payload = {
        "sub": subject,
        "org": organization_id,
        "role": role,
        "jti": jti or str(uuid.uuid4()),
        "purpose": "access",
        "aud": AUDIENCE,
        "iss": ISSUER,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    return _encode(payload)


def create_mfa_challenge_token(*, subject: str, organization_id: str, jti: str | None = None) -> str:
    now = _utc_now()
    payload = {
        "sub": subject,
        "org": organization_id,
        "jti": jti or str(uuid.uuid4()),
        "purpose": "mfa_challenge",
        "aud": AUDIENCE,
        "iss": ISSUER,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    return _encode(payload)


def create_refresh_token(
    *,
    subject: str,
    organization_id: str,
    family_id: str,
    jti: str | None = None,
) -> str:
    settings = get_settings()
    now = _utc_now()
    payload = {
        "sub": subject,
        "org": organization_id,
        "fid": family_id,
        "jti": jti or str(uuid.uuid4()),
        "purpose": "refresh",
        "aud": AUDIENCE,
        "iss": ISSUER,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(days=settings.refresh_token_expire_days)).timestamp()),
    }
    return _encode(payload)


def decode_token(token: str, *, expected_purpose: str) -> dict[str, Any]:
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "sub", "jti", "purpose"]},
    )
    purpose = payload.get("purpose")
    if purpose != expected_purpose:
        raise jwt.InvalidTokenError("Invalid token purpose")
    return payload


def hash_refresh_token(token: str) -> str:
    """Hash refresh token before DB lookup/storage. Never log the raw token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
