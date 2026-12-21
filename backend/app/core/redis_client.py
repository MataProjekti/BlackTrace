from __future__ import annotations

import logging

from redis.asyncio import Redis

from app.core.config import get_settings

logger = logging.getLogger("blacktrace.redis")

_redis_client: Redis | None = None
_redis_unavailable = False


async def get_redis() -> Redis | None:
    """Return a shared Redis client, or None when Redis is unavailable.

    Callers must handle None by falling back to safe in-memory behavior where appropriate.
    """
    global _redis_client, _redis_unavailable
    if _redis_client is not None:
        return _redis_client
    if _redis_unavailable:
        return None

    settings = get_settings()
    try:
        client = Redis.from_url(settings.redis_url, encoding="utf-8", decode_responses=True)
        await client.ping()
    except Exception:
        _redis_unavailable = True
        logger.warning("redis_unavailable", extra={"status_code": 0})
        return None

    _redis_client = client
    return _redis_client


async def close_redis() -> None:
    global _redis_client, _redis_unavailable
    if _redis_client is not None:
        try:
            await _redis_client.aclose()
        except Exception:
            pass
    _redis_client = None
    _redis_unavailable = False
