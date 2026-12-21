from __future__ import annotations

import asyncio
import random
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta

import httpx

from app.core.config import get_settings
from app.integrations.http import IntegrationError, RollingWindowRateLimiter, request_json

NVD_MAX_WINDOW_DAYS = 120
NVD_MAX_RESULTS_PER_PAGE = 2000
NVD_RATE_NO_KEY = 5
NVD_RATE_WITH_KEY = 50
NVD_RATE_WINDOW_SECONDS = 30.0


def nvd_datetime(dt: datetime) -> str:
    """NVD API 2.0 date-time format: ISO-8601 with millisecond precision and offset."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="milliseconds")


def split_window(start: datetime, end: datetime, max_days: int = NVD_MAX_WINDOW_DAYS) -> list[tuple[datetime, datetime]]:
    """Split [start, end] into chunks no longer than `max_days` (NVD hard limit)."""
    if end <= start:
        raise ValueError("end must be after start")
    chunks: list[tuple[datetime, datetime]] = []
    cursor = start
    step = timedelta(days=max_days)
    while cursor < end:
        chunk_end = min(cursor + step, end)
        chunks.append((cursor, chunk_end))
        cursor = chunk_end
    return chunks


class NvdClient:
    """Async client for the NVD CVE API 2.0.

    - Optional API key from environment (NVD_API_KEY).
    - Respects rolling 30 s limits: 5 requests without a key, 50 with a key.
    - Retries 429/5xx/transport errors with exponential backoff and jitter.
    - Follows resultsPerPage/startIndex pagination.
    - Incremental sync uses lastModStartDate/lastModEndDate (max 120-day windows).
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        rate_limiter: RollingWindowRateLimiter | None = None,
        max_retries: int = 4,
        backoff_base: float = 1.0,
        backoff_cap: float = 30.0,
        page_size: int = NVD_MAX_RESULTS_PER_PAGE,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        settings = get_settings()
        self.api_key = api_key if api_key is not None else settings.nvd_api_key
        self.base_url = base_url or settings.nvd_api_url
        self.page_size = max(1, min(page_size, NVD_MAX_RESULTS_PER_PAGE))
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_cap = backoff_cap
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=httpx.Timeout(60.0))
        self.limiter = rate_limiter or RollingWindowRateLimiter(
            limit=NVD_RATE_WITH_KEY if self.api_key else NVD_RATE_NO_KEY,
            window_seconds=NVD_RATE_WINDOW_SECONDS,
            sleep=sleep,
        )

    @property
    def headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "BLACKTRACE/1.0 vulnerability-sync"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> NvdClient:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def fetch_page(self, params: dict[str, str | int]) -> dict:
        return await request_json(
            self._client,
            self.base_url,
            params=params,
            headers=self.headers,
            limiter=self.limiter,
            max_retries=self.max_retries,
            backoff_base=self.backoff_base,
            backoff_cap=self.backoff_cap,
            rng=self._rng,
            sleep=self._sleep,
        )

    async def iter_pages(self, params: dict[str, str | int]) -> AsyncIterator[dict]:
        """Yield each NVD page until startIndex reaches totalResults."""
        start_index = 0
        while True:
            page = await self.fetch_page({**params, "resultsPerPage": self.page_size, "startIndex": start_index})
            yield page
            vulnerabilities = page.get("vulnerabilities") or []
            total = int(page.get("totalResults") or 0)
            start_index += len(vulnerabilities)
            if not vulnerabilities or start_index >= total:
                return

    async def iter_cves(
        self,
        *,
        start: datetime,
        end: datetime,
        incremental: bool = True,
    ) -> AsyncIterator[dict]:
        """Yield raw NVD vulnerability entries for a date window, chunked to <=120 days."""
        if incremental:
            start_key, end_key = "lastModStartDate", "lastModEndDate"
        else:
            start_key, end_key = "pubStartDate", "pubEndDate"
        for chunk_start, chunk_end in split_window(start, end):
            params: dict[str, str | int] = {
                start_key: nvd_datetime(chunk_start),
                end_key: nvd_datetime(chunk_end),
            }
            async for page in self.iter_pages(params):
                for item in page.get("vulnerabilities") or []:
                    if isinstance(item, dict):
                        yield item

    def incremental(self, *, since: datetime, until: datetime | None = None) -> AsyncIterator[dict]:
        return self.iter_cves(start=since, end=until or datetime.now(UTC), incremental=True)

    def backfill(self, *, days: int = 120, until: datetime | None = None) -> AsyncIterator[dict]:
        """Bounded first-run backfill by published date. `days` is clamped to 1..120."""
        days = max(1, min(int(days), NVD_MAX_WINDOW_DAYS))
        end = until or datetime.now(UTC)
        start = end - timedelta(days=days)
        return self.iter_cves(start=start, end=end, incremental=False)


__all__ = [
    "IntegrationError",
    "NVD_MAX_WINDOW_DAYS",
    "NvdClient",
    "nvd_datetime",
    "split_window",
]
