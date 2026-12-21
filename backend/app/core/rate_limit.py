from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from app.core.redis_client import get_redis


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    retry_after: int
    remaining: int


_local_buckets: dict[str, list[float]] = {}
_local_lock = asyncio.Lock()


async def reset_rate_limits() -> None:
    """Clear local rate-limit state (test helper)."""
    global _local_buckets
    async with _local_lock:
        _local_buckets = {}
    redis = await get_redis()
    if redis is None:
        return
    # Best-effort cleanup for test keys.
    try:
        keys: list[str] = []
        async for key in redis.scan_iter(match="rl:*"):
            keys.append(key)
        if keys:
            await redis.delete(*keys)
    except Exception:
        # Local state is already cleared; Redis cleanup is best-effort.
        return


async def check_rate_limit(key: str, limit: int, window_seconds: int) -> RateLimitResult:
    """Sliding-window rate limit.

    Uses Redis sorted sets when available; falls back to process-local memory.
    Keys must be non-sensitive (no raw passwords/tokens).
    """
    redis = await get_redis()
    if redis is not None:
        return await _check_redis(redis, key, limit, window_seconds)
    return await _check_local(key, limit, window_seconds)


async def _check_redis(redis: object, key: str, limit: int, window_seconds: int) -> RateLimitResult:
    now_ms = int(time.time() * 1000)
    window_ms = window_seconds * 1000
    cutoff = now_ms - window_ms
    member = f"{now_ms}"
    pipe = redis.pipeline(transaction=True)  # type: ignore[attr-defined]
    pipe.zremrangebyscore(key, 0, cutoff)
    pipe.zcard(key)
    pipe.zadd(key, {member: now_ms})
    pipe.expire(key, window_seconds + 1)
    pipe.zrange(key, 0, 0, withscores=True)
    results = await pipe.execute()
    count_before = int(results[1])
    oldest = results[4]
    if count_before >= limit:
        # Over limit: remove the optimistic member we just added.
        try:
            await redis.zrem(key, member)  # type: ignore[attr-defined]
        except Exception:
            pass
        retry_after = window_seconds
        if oldest:
            oldest_ms = int(float(oldest[0][1]))
            retry_after = max(1, int(((oldest_ms + window_ms) - now_ms) / 1000) + 1)
        return RateLimitResult(allowed=False, retry_after=retry_after, remaining=0)

    remaining = max(0, limit - (count_before + 1))
    return RateLimitResult(allowed=True, retry_after=0, remaining=remaining)


async def _check_local(key: str, limit: int, window_seconds: int) -> RateLimitResult:
    now = time.time()
    cutoff = now - window_seconds
    async with _local_lock:
        bucket = [ts for ts in _local_buckets.get(key, []) if ts > cutoff]
        if len(bucket) >= limit:
            retry_after = max(1, int((bucket[0] + window_seconds) - now) + 1)
            _local_buckets[key] = bucket
            return RateLimitResult(allowed=False, retry_after=retry_after, remaining=0)
        bucket.append(now)
        _local_buckets[key] = bucket
        remaining = max(0, limit - len(bucket))
        return RateLimitResult(allowed=True, retry_after=0, remaining=remaining)
