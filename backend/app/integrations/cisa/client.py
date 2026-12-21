from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import date

import httpx

from app.core.config import get_settings
from app.integrations.http import IntegrationError, request_json


@dataclass(frozen=True)
class KevEntry:
    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: date | None
    short_description: str
    required_action: str
    due_date: date | None
    known_ransomware_campaign_use: str | None
    notes: str | None
    raw: dict


def _parse_date(value: object) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def parse_kev_feed(feed: dict) -> list[KevEntry]:
    entries: list[KevEntry] = []
    for item in feed.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        entries.append(
            KevEntry(
                cve_id=cve_id,
                vendor_project=str(item.get("vendorProject") or ""),
                product=str(item.get("product") or ""),
                vulnerability_name=str(item.get("vulnerabilityName") or ""),
                date_added=_parse_date(item.get("dateAdded")),
                short_description=str(item.get("shortDescription") or ""),
                required_action=str(item.get("requiredAction") or ""),
                due_date=_parse_date(item.get("dueDate")),
                known_ransomware_campaign_use=(
                    str(item.get("knownRansomwareCampaignUse")) if item.get("knownRansomwareCampaignUse") else None
                ),
                notes=str(item.get("notes")) if item.get("notes") else None,
                raw=item,
            )
        )
    return entries


class CisaKevClient:
    """Client for the CISA Known Exploited Vulnerabilities JSON feed."""

    def __init__(
        self,
        *,
        url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = 4,
        backoff_base: float = 1.0,
        backoff_cap: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self.url = url or get_settings().cisa_kev_url
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=httpx.Timeout(60.0))
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_cap = backoff_cap
        self._sleep = sleep
        self._rng = rng or random.Random()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def fetch_feed(self) -> dict:
        return await request_json(
            self._client,
            self.url,
            headers={"Accept": "application/json", "User-Agent": "BLACKTRACE/1.0 kev-sync"},
            max_retries=self.max_retries,
            backoff_base=self.backoff_base,
            backoff_cap=self.backoff_cap,
            rng=self._rng,
            sleep=self._sleep,
        )

    async def fetch_catalog(self) -> list[KevEntry]:
        try:
            feed = await self.fetch_feed()
        except IntegrationError:
            raise
        return parse_kev_feed(feed)


__all__ = ["CisaKevClient", "IntegrationError", "KevEntry", "parse_kev_feed"]
