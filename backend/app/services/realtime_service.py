"""Short-lived WebSocket tickets (never put long-lived JWTs in query strings)."""

from __future__ import annotations

import json
import secrets
import time
import uuid
from typing import Any

from app.core.config import get_settings
from app.core.redis_client import get_redis
from app.services.authz import Principal

# In-process fallback store (plain dict so tests can inspect/seed it).
_memory_tickets: dict[str, dict[str, Any]] = {}


def _redis_key(ticket: str) -> str:
    return f"blacktrace:ws:ticket:{ticket}"


def issue_ws_ticket_sync(*, user_id: str, organization_id: str, role: str, ttl_seconds: int | None = None) -> dict[str, Any]:
    ttl = int(ttl_seconds or get_settings().ws_ticket_ttl_seconds)
    ticket = secrets.token_urlsafe(32)
    record = {
        "user_id": str(user_id),
        "organization_id": str(organization_id),
        "role": str(role),
        "exp": time.time() + ttl,
        "jti": secrets.token_hex(8),
    }
    _memory_tickets[ticket] = record
    return {"ticket": ticket, "expires_in": ttl, "record": record}


async def issue_ws_ticket(principal: Principal) -> dict[str, Any]:
    settings = get_settings()
    issued = issue_ws_ticket_sync(
        user_id=str(principal.user_id),
        organization_id=str(principal.organization_id),
        role=principal.role.value,
        ttl_seconds=settings.ws_ticket_ttl_seconds,
    )
    redis = await get_redis()
    if redis is not None:
        try:
            await redis.setex(_redis_key(issued["ticket"]), settings.ws_ticket_ttl_seconds, json.dumps(issued["record"]))
            # Redis is authoritative when available; remove the local copy.
            _memory_tickets.pop(issued["ticket"], None)
        except Exception:
            pass
    return {"ticket": issued["ticket"], "expires_in": issued["expires_in"]}


async def consume_ws_ticket(ticket: str) -> dict[str, Any] | None:
    """Validate and burn a ticket. Single use, short TTL, scoped to user + organization."""
    if not ticket:
        return None
    record: dict[str, Any] | None = _memory_tickets.pop(ticket, None)
    if record is None:
        redis = await get_redis()
        if redis is not None:
            try:
                raw = await redis.get(_redis_key(ticket))
                if raw is not None:
                    await redis.delete(_redis_key(ticket))
                    record = json.loads(raw)
            except Exception:
                record = None
    if record is None:
        return None
    if float(record.get("exp", 0)) < time.time():
        return None
    try:
        uuid.UUID(str(record["organization_id"]))
        uuid.UUID(str(record["user_id"]))
    except Exception:
        return None
    return record
