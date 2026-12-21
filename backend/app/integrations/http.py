"""Shared HTTP helpers for external vulnerability feeds: rate limiting and retries."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import deque
from collections.abc import Awaitable, Callable
from email.utils import parsedate_to_datetime

import httpx

logger = logging.getLogger("blacktrace.integrations.http")

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class IntegrationError(RuntimeError):
    """Raised when an upstream feed cannot be fetched after retries."""


class RollingWindowRateLimiter:
    """Allow at most `limit` requests per rolling `window_seconds` window.

    The limiter is process-local. Celery runs syncs in one worker at a time (single
    beat schedule per source), which is enough to stay inside the public NVD quota.
    """

    def __init__(
        self,
        *,
        limit: int,
        window_seconds: float = 30.0,
        safety_margin: float = 0.25,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self.safety_margin = safety_margin
        self._clock = clock
        self._sleep = sleep
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()
        self.waits = 0

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = self._clock()
                while self._timestamps and now - self._timestamps[0] >= self.window_seconds:
                    self._timestamps.popleft()
                if len(self._timestamps) < self.limit:
                    self._timestamps.append(now)
                    return
                wait_for = self._timestamps[0] + self.window_seconds - now + self.safety_margin
            self.waits += 1
            await self._sleep(max(0.0, wait_for))


def _retry_after_seconds(response: httpx.Response) -> float | None:
    raw = response.headers.get("Retry-After")
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except ValueError:
        try:
            dt = parsedate_to_datetime(raw)
            return max(0.0, dt.timestamp() - time.time())
        except Exception:
            return None


def backoff_delay(attempt: int, *, base: float, cap: float, rng: random.Random) -> float:
    """Exponential backoff with full jitter. attempt starts at 0."""
    ceiling = min(cap, base * (2**attempt))
    return rng.uniform(0.0, ceiling)


async def request_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict | None = None,
    headers: dict | None = None,
    limiter: RollingWindowRateLimiter | None = None,
    max_retries: int = 4,
    backoff_base: float = 1.0,
    backoff_cap: float = 30.0,
    rng: random.Random | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> dict:
    rng = rng or random.Random()
    last_error: str = "unknown error"
    for attempt in range(max_retries + 1):
        if limiter is not None:
            await limiter.acquire()
        try:
            response = await client.get(url, params=params, headers=headers)
        except httpx.TransportError as exc:
            last_error = f"transport error: {type(exc).__name__}"
            if attempt >= max_retries:
                break
            await sleep(backoff_delay(attempt, base=backoff_base, cap=backoff_cap, rng=rng))
            continue

        if response.status_code == 200:
            data = response.json()
            if not isinstance(data, dict):
                raise IntegrationError("Unexpected non-object JSON payload")
            return data

        if response.status_code in RETRYABLE_STATUS:
            last_error = f"HTTP {response.status_code}"
            if attempt >= max_retries:
                break
            retry_after = _retry_after_seconds(response)
            if retry_after is not None:
                delay = min(backoff_cap, max(retry_after, 0.0))
            else:
                delay = backoff_delay(attempt, base=backoff_base, cap=backoff_cap, rng=rng)
            logger.warning(
                "upstream_retry",
                extra={"status": response.status_code, "attempt": attempt + 1, "delay_s": round(delay, 3)},
            )
            await sleep(delay)
            continue

        raise IntegrationError(f"Unexpected HTTP {response.status_code} from upstream feed")

    raise IntegrationError(f"Upstream feed failed after retries: {last_error}")
