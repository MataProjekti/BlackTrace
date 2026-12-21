from __future__ import annotations

import json
import random
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from httpx import AsyncClient
from sqlalchemy import func, select

from app.core.config import get_settings
from app.integrations.cisa.client import CisaKevClient, parse_kev_feed
from app.integrations.http import IntegrationError, RollingWindowRateLimiter
from app.integrations.ingest import apply_kev_entries, upsert_nvd_items
from app.integrations.nvd.client import NvdClient, split_window
from app.integrations.nvd.parser import parse_cpe23, parse_nvd_cve
from app.integrations.nvd.sync import execute_nvd_sync, run_nvd_sync
from app.models.cve import Cve
from app.models.cve_affected_product import CveAffectedProduct
from app.models.enums import SyncStatus
from app.repositories.sync_run_repository import SyncRunRepository
from app.core.tokens import create_access_token
from tests.conftest import auth_headers, register_user

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _all_vulns() -> list[dict]:
    p1 = load_fixture("nvd_page1.json")
    p2 = load_fixture("nvd_page2.json")
    return p1["vulnerabilities"] + p2["vulnerabilities"]


# --------------------------------------------------------------- parser / CPE


def test_parse_cve_v31_with_cpe_range() -> None:
    raw = load_fixture("nvd_page1.json")["vulnerabilities"][0]
    parsed = parse_nvd_cve(raw)
    assert parsed is not None
    assert parsed.cve_id == "CVE-2021-41773"
    # English description is selected, never the Spanish one.
    assert parsed.description.startswith("A flaw was found")
    assert parsed.cvss_score == 7.5
    assert parsed.cvss_version == "3.1"
    assert parsed.cvss_vector.startswith("CVSS:3.1/AV:N")
    assert parsed.severity.value == "high"
    assert parsed.cwe_ids == ["CWE-22"]
    assert len(parsed.references) == 2
    assert parsed.vuln_status == "Modified"
    assert parsed.published_at is not None and parsed.published_at.year == 2021
    assert len(parsed.affected_products) == 1
    ap = parsed.affected_products[0]
    assert (ap.part, ap.vendor, ap.product) == ("a", "apache", "http_server")
    assert ap.version == "2.4.49"
    assert ap.version_start_including == "2.4.49"
    assert ap.version_end_excluding == "2.4.50"
    assert ap.version_range == ">= 2.4.49, < 2.4.50"
    assert ap.raw_source if hasattr(ap, "raw_source") else ap.raw


def test_parse_cve_v2_fallback() -> None:
    raw = load_fixture("nvd_page1.json")["vulnerabilities"][1]
    parsed = parse_nvd_cve(raw)
    assert parsed is not None
    assert parsed.cvss_score == 9.3
    assert parsed.cvss_version == "2.0"
    assert parsed.cvss_v2_score == 9.3
    assert parsed.severity.value == "high"  # NVD baseSeverity HIGH; 9.3 without severity would be critical
    assert parsed.affected_products[0].version_end_including == "sp2"


def test_parse_all_four_cpe_bounds_and_escaped_colons() -> None:
    raw = load_fixture("nvd_page2.json")["vulnerabilities"][0]
    parsed = parse_nvd_cve(raw)
    assert parsed is not None
    assert len(parsed.affected_products) == 2
    nginx = parsed.affected_products[0]
    assert nginx.vendor == "f5" and nginx.product == "nginx"
    assert nginx.version_start_excluding == "1.18.0"
    assert nginx.version_end_including == "1.24.0"
    assert nginx.version_range == "> 1.18.0, <= 1.24.0"
    # Escaped colon inside a CPE component stays in the same component.
    part, vendor, product, version = parse_cpe23(r"cpe:2.3:a:acme\:labs:widget\:pro:2.1:*:*:*:*:*:*:*")
    assert (part, vendor, product, version) == ("a", "acme:labs", "widget:pro", "2.1")
    # Wildcards become None.
    assert parse_cpe23("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")[3] is None
    # Malformed input never raises.
    assert parse_cpe23("not-a-cpe") == (None, "", "", None)


def test_parse_rejects_invalid_entries() -> None:
    assert parse_nvd_cve({}) is None
    assert parse_nvd_cve({"cve": {"id": "NOT-A-CVE"}}) is None


# --------------------------------------------------------------- rate limiting


@pytest.mark.asyncio
async def test_rolling_window_rate_limiter_limits_requests() -> None:
    now = [0.0]
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(round(delay, 3))
        now[0] += delay

    limiter = RollingWindowRateLimiter(
        limit=5, window_seconds=30.0, safety_margin=0.25, clock=lambda: now[0], sleep=fake_sleep
    )
    for _ in range(5):
        await limiter.acquire()
    assert sleeps == []
    assert limiter.waits == 0
    await limiter.acquire()
    assert limiter.waits == 1
    assert sleeps == [30.25]
    # After the window has passed, 4 more slots are free (one was already used by the waiting request).
    for _ in range(4):
        await limiter.acquire()
    assert limiter.waits == 1
    await limiter.acquire()
    assert limiter.waits == 2


def test_client_rate_limit_depends_on_api_key() -> None:
    async def run() -> None:
        no_key = NvdClient(api_key="")
        try:
            assert no_key.limiter.limit == 5
            assert "apiKey" not in no_key.headers
        finally:
            await no_key.aclose()
        with_key = NvdClient(api_key="secret-key")
        try:
            assert with_key.limiter.limit == 50
            assert with_key.headers["apiKey"] == "secret-key"
        finally:
            await with_key.aclose()

    import asyncio

    asyncio.run(run())


# --------------------------------------------------------------- retries


@pytest.mark.asyncio
async def test_nvd_retries_429_and_503_with_backoff_and_respects_retry_after() -> None:
    settings = get_settings()
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    responses = [
        httpx.Response(429, headers={"Retry-After": "7"}),
        httpx.Response(503),
        httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []}),
    ]
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return responses[calls["n"] - 1]

    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(side_effect=handler)
        client = NvdClient(
            api_key="",
            max_retries=3,
            backoff_base=1.0,
            backoff_cap=30.0,
            sleep=fake_sleep,
            rng=random.Random(1),
        )
        try:
            page = await client.fetch_page({"resultsPerPage": 1, "startIndex": 0})
        finally:
            await client.aclose()
    assert page["totalResults"] == 0
    assert calls["n"] == 3
    assert len(sleeps) == 2
    assert sleeps[0] == 7.0  # Retry-After honored
    assert 0.0 <= sleeps[1] <= 2.0  # exponential backoff with jitter


@pytest.mark.asyncio
async def test_nvd_gives_up_after_max_retries() -> None:
    settings = get_settings()
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(return_value=httpx.Response(503))
        client = NvdClient(api_key="", max_retries=2, sleep=fake_sleep, rng=random.Random(2))
        try:
            with pytest.raises(IntegrationError):
                await client.fetch_page({"startIndex": 0})
        finally:
            await client.aclose()
    assert len(sleeps) == 2


# --------------------------------------------------------------- pagination / windows


@pytest.mark.asyncio
async def test_nvd_pagination_follows_start_index() -> None:
    settings = get_settings()
    page1 = load_fixture("nvd_page1.json")
    page2 = load_fixture("nvd_page2.json")
    seen_starts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        start = request.url.params.get("startIndex", "0")
        seen_starts.append(start)
        assert request.url.params.get("resultsPerPage") == "2"
        return httpx.Response(200, json=page1 if start == "0" else page2)

    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(side_effect=handler)
        client = NvdClient(api_key="", page_size=2, rng=random.Random(3))
        try:
            items = [item async for item in client.iter_cves(start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 2, tzinfo=UTC))]
        finally:
            await client.aclose()
    assert seen_starts == ["0", "2"]
    assert [i["cve"]["id"] for i in items] == ["CVE-2021-41773", "CVE-2017-0144", "CVE-2023-44487"]


def test_split_window_never_exceeds_120_days() -> None:
    start = datetime(2025, 1, 1, tzinfo=UTC)
    end = start + timedelta(days=121)
    chunks = split_window(start, end)
    assert len(chunks) == 2
    assert all((c_end - c_start) <= timedelta(days=120) for c_start, c_end in chunks)
    assert chunks[0][0] == start and chunks[-1][1] == end
    with pytest.raises(ValueError):
        split_window(end, start)


@pytest.mark.asyncio
async def test_nvd_backfill_is_limited_to_120_days() -> None:
    settings = get_settings()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(side_effect=handler)
        client = NvdClient(api_key="", rng=random.Random(4))
        try:
            _ = [item async for item in client.backfill(days=999, until=datetime(2026, 12, 18, tzinfo=UTC))]
        finally:
            await client.aclose()
    params = seen[0].url.params
    assert "pubStartDate" in params and "pubEndDate" in params
    start = datetime.fromisoformat(params["pubStartDate"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(params["pubEndDate"].replace("Z", "+00:00"))
    assert (end - start) == timedelta(days=120)


# --------------------------------------------------------------- ingestion / idempotency / KEV


@pytest.mark.asyncio
async def test_upsert_is_idempotent_and_replaces_affected_products(db_session) -> None:
    items = _all_vulns()
    first = await upsert_nvd_items(db_session, items)
    await db_session.commit()
    assert (first.created, first.updated, first.failed) == (3, 0, 0)

    count_cves = (await db_session.execute(select(func.count()).select_from(Cve))).scalar_one()
    count_ap = (await db_session.execute(select(func.count()).select_from(CveAffectedProduct))).scalar_one()
    assert count_cves == 3
    assert count_ap == 4

    second = await upsert_nvd_items(db_session, items)
    await db_session.commit()
    assert (second.created, second.updated) == (0, 3)
    assert (await db_session.execute(select(func.count()).select_from(Cve))).scalar_one() == 3
    assert (await db_session.execute(select(func.count()).select_from(CveAffectedProduct))).scalar_one() == 4

    row = (await db_session.execute(select(Cve).where(Cve.cve_id == "CVE-2021-41773"))).scalar_one()
    assert row.cvss_v2_score is None
    assert row.cvss_score == 7.5
    assert row.is_kev is False
    assert row.raw_source and row.raw_source["cve"]["id"] == "CVE-2021-41773"


@pytest.mark.asyncio
async def test_kev_merge_updates_existing_and_creates_placeholder_idempotently(db_session) -> None:
    await upsert_nvd_items(db_session, _all_vulns())
    await db_session.commit()
    entries = parse_kev_feed(load_fixture("cisa_kev.json"))
    assert len(entries) == 2

    counts = await apply_kev_entries(db_session, entries)
    await db_session.commit()
    assert counts.created == 1  # CVE-2022-9999 placeholder
    assert counts.updated == 1  # CVE-2021-41773 existing CVE
    # Recompute: existing CVE updated once, new placeholder created once.
    row = (await db_session.execute(select(Cve).where(Cve.cve_id == "CVE-2021-41773"))).scalar_one()
    assert row.is_kev is True
    assert str(row.kev_due_date) == "2021-11-17"
    assert row.kev_required_action == "Apply updates per vendor instructions."
    assert row.kev_ransomware_use == "Unknown"
    placeholder = (await db_session.execute(select(Cve).where(Cve.cve_id == "CVE-2022-9999"))).scalar_one()
    assert placeholder.source == "cisa"
    assert placeholder.severity.value == "info"
    assert placeholder.kev_ransomware_use == "Known"
    assert placeholder.kev_date_added is not None and placeholder.kev_date_added.isoformat() == "2024-05-01"

    again = await apply_kev_entries(db_session, entries)
    await db_session.commit()
    assert again.created == 0
    assert (await db_session.execute(select(func.count()).select_from(Cve))).scalar_one() == 4
    ap_count = (await db_session.execute(select(func.count()).select_from(CveAffectedProduct))).scalar_one()
    assert ap_count == 5  # 4 NVD entries + 1 placeholder affected product

    # A later NVD sync must not clear KEV flags.
    await upsert_nvd_items(db_session, _all_vulns())
    await db_session.commit()
    refreshed = (await db_session.execute(select(Cve).where(Cve.cve_id == "CVE-2021-41773"))).scalar_one()
    assert refreshed.is_kev is True
    assert refreshed.kev_due_date is not None


@pytest.mark.asyncio
async def test_cisa_client_fetch_catalog_uses_fixture() -> None:
    settings = get_settings()
    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.cisa_kev_url).mock(return_value=httpx.Response(200, json=load_fixture("cisa_kev.json")))
        client = CisaKevClient(rng=random.Random(5))
        try:
            entries = await client.fetch_catalog()
        finally:
            await client.aclose()
    assert [e.cve_id for e in entries] == ["CVE-2021-41773", "CVE-2022-9999"]
    assert entries[0].date_added is not None and entries[0].date_added.year == 2021


# --------------------------------------------------------------- sync runs


@pytest.mark.asyncio
async def test_execute_nvd_sync_writes_sync_run_with_counts_and_uses_incremental_after_success(db_session) -> None:
    settings = get_settings()
    page1 = load_fixture("nvd_page1.json")
    page2 = load_fixture("nvd_page2.json")
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        start = request.url.params.get("startIndex", "0")
        if start == "0":
            body = {**page1, "totalResults": 3}
        else:
            body = {**page2, "totalResults": 3}
        return httpx.Response(200, json=body)

    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(side_effect=handler)
        client = NvdClient(api_key="", page_size=2, rng=random.Random(6))
        try:
            repo = SyncRunRepository(db_session)
            run = await repo.create(source="nvd")
            await db_session.commit()
            result = await execute_nvd_sync(db_session, run, days=120, client=client, correlate=False)
            assert result.status == SyncStatus.success
            assert result.created_count == 3
            assert result.updated_count == 0
            assert result.failed_count == 0
            assert result.finished_at is not None
            assert result.records_processed == 3

            first_params = requests_seen[0].url.params
            assert "pubStartDate" in first_params  # first run is a bounded backfill

            # Second run (incremental) must use lastModStartDate/lastModEndDate.
            requests_seen.clear()
            run2 = await repo.create(source="nvd")
            await db_session.commit()
            result2 = await execute_nvd_sync(db_session, run2, client=client, correlate=False)
            assert result2.status == SyncStatus.success
            assert result2.updated_count == 3
            second_params = requests_seen[0].url.params
            assert "lastModStartDate" in second_params and "lastModEndDate" in second_params
        finally:
            await client.aclose()


@pytest.mark.asyncio
async def test_execute_nvd_sync_failure_is_recorded(db_session) -> None:
    settings = get_settings()
    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(return_value=httpx.Response(500))
        client = NvdClient(api_key="", max_retries=0, rng=random.Random(7))
        try:
            repo = SyncRunRepository(db_session)
            run = await repo.create(source="nvd")
            await db_session.commit()
            result = await execute_nvd_sync(db_session, run, client=client, correlate=False)
        finally:
            await client.aclose()
    assert result.status == SyncStatus.failed
    assert result.error_message and "HTTP 500" in result.error_message
    assert result.finished_at is not None


@pytest.mark.asyncio
async def test_run_kev_sync_service_records_run(db_session) -> None:
    from app.integrations.cisa.sync import run_kev_sync

    settings = get_settings()
    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.cisa_kev_url).mock(return_value=httpx.Response(200, json=load_fixture("cisa_kev.json")))
        client = CisaKevClient(rng=random.Random(8))
        try:
            result = await run_kev_sync(client=client, session=db_session, correlate=False)
        finally:
            await client.aclose()
    assert result["status"] == "success"
    assert result["source"] == "cisa_kev"
    assert result["created"] == 2
    run = await SyncRunRepository(db_session).get_by_id(uuid.UUID(result["sync_run_id"]))
    assert run is not None and run.finished_at is not None


# --------------------------------------------------------------- API endpoints


async def _make_org_and_members(api_client: AsyncClient, db_session) -> dict:
    owner = await register_user(api_client, email="owner-p4@example.com", organization_name="Phase4 Org")
    token = owner["token"]
    me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(token))).json()
    from app.models.membership import Membership
    from app.models.user import User

    for role in ("admin", "viewer"):
        await register_user(api_client, email=f"{role}-p4@example.com", organization_name=f"Phase4 {role} Org")
        inv = await api_client.post(
            f"/api/v1/organizations/{me['organization_id']}/members/invitations",
            headers=auth_headers(token),
            json={"email": f"{role}-p4@example.com", "role": role},
        )
        assert inv.status_code == 201, inv.text
    tokens = {"owner": token}
    for role in ("admin", "viewer"):
        user = (await db_session.execute(select(User).where(User.email == f"{role}-p4@example.com"))).scalar_one()
        membership = (
            await db_session.execute(
                select(Membership).where(
                    Membership.user_id == user.id, Membership.organization_id == uuid.UUID(me["organization_id"])
                )
            )
        ).scalar_one()
        tokens[role] = create_access_token(
            subject=str(user.id), organization_id=me["organization_id"], role=membership.role.value
        )
    return {"org_id": me["organization_id"], "tokens": tokens}


@pytest.mark.asyncio
async def test_api_sync_and_search_endpoints(api_client: AsyncClient, db_session) -> None:
    settings = get_settings()
    ctx = await _make_org_and_members(api_client, db_session)
    tokens = ctx["tokens"]

    # Viewers and analysts cannot trigger sync; viewer is denied by permission matrix.
    denied = await api_client.post("/api/v1/vulnerabilities/sync", headers=auth_headers(tokens["viewer"]), json={"source": "nvd"})
    assert denied.status_code == 403

    page1 = load_fixture("nvd_page1.json")
    page2 = load_fixture("nvd_page2.json")

    def nvd_handler(request: httpx.Request) -> httpx.Response:
        if "startIndex" in request.url.params and request.url.params["startIndex"] != "0":
            return httpx.Response(200, json=page2)
        return httpx.Response(200, json=page1)

    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(side_effect=nvd_handler)
        mock.get(settings.cisa_kev_url).mock(return_value=httpx.Response(200, json=load_fixture("cisa_kev.json")))
        # Inline task mode runs the sync inside the request (tests only).
        resp = await api_client.post(
            "/api/v1/vulnerabilities/sync",
            headers=auth_headers(tokens["admin"]),
            json={"source": "nvd", "days": 30},
        )
        assert resp.status_code == 202, resp.text
        body = resp.json()
        assert body["status"] == "success"
        assert body["created"] == 3
        run_id = body["sync_run_id"]

        status_resp = await api_client.get(f"/api/v1/vulnerabilities/sync/{run_id}", headers=auth_headers(tokens["viewer"]))
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "success"

        # CISA sync merges KEV flags.
        cisa = await api_client.post(
            "/api/v1/vulnerabilities/sync", headers=auth_headers(tokens["owner"]), json={"source": "cisa"}
        )
        assert cisa.status_code == 202
        assert cisa.json()["status"] == "success"

    # Search by CVE id / keyword and filters.
    exact = await api_client.get("/api/v1/vulnerabilities?q=CVE-2021-41773", headers=auth_headers(tokens["viewer"]))
    assert exact.status_code == 200
    data = exact.json()
    assert data["total"] == 1
    item = data["items"][0]
    assert item["cve_id"] == "CVE-2021-41773"
    assert item["is_kev"] is True
    assert item["is_simulated"] is False
    assert item["severity"] == "high"
    assert item["affected_asset_count"] == 0

    keyword = await api_client.get("/api/v1/vulnerabilities?q=path%20traversal", headers=auth_headers(tokens["viewer"]))
    assert keyword.json()["total"] == 1

    kev_only = await api_client.get("/api/v1/vulnerabilities?kev=true", headers=auth_headers(tokens["viewer"]))
    assert {i["cve_id"] for i in kev_only.json()["items"]} == {"CVE-2021-41773", "CVE-2022-9999"}

    sev = await api_client.get("/api/v1/vulnerabilities?severity=high&min_cvss=7&max_cvss=8", headers=auth_headers(tokens["viewer"]))
    assert {i["cve_id"] for i in sev.json()["items"]} == {"CVE-2021-41773", "CVE-2023-44487"}

    product = await api_client.get("/api/v1/vulnerabilities?product=nginx", headers=auth_headers(tokens["viewer"]))
    assert [i["cve_id"] for i in product.json()["items"]] == ["CVE-2023-44487"]

    date_filtered = await api_client.get(
        "/api/v1/vulnerabilities?published_from=2023-01-01T00:00:00Z", headers=auth_headers(tokens["viewer"])
    )
    assert [i["cve_id"] for i in date_filtered.json()["items"]] == ["CVE-2023-44487"]

    sorted_asc = await api_client.get(
        "/api/v1/vulnerabilities?sort=cvss_score&order=asc", headers=auth_headers(tokens["viewer"])
    )
    all_scores = [i["cvss_score"] for i in sorted_asc.json()["items"]]
    scores = [s for s in all_scores if s is not None]
    assert scores == sorted(scores)
    assert all_scores[-1] is None  # CVEs without a score sort last

    paged = await api_client.get("/api/v1/vulnerabilities?page=1&page_size=2", headers=auth_headers(tokens["viewer"]))
    assert len(paged.json()["items"]) == 2 and paged.json()["total"] == 4 and paged.json()["pages"] == 2

    detail = await api_client.get("/api/v1/vulnerabilities/CVE-2021-41773", headers=auth_headers(tokens["viewer"]))
    assert detail.status_code == 200
    d = detail.json()
    assert d["cve_id"] == "CVE-2021-41773"
    assert d["kev"]["is_kev"] is True and d["kev"]["required_action"]
    assert d["kev"]["ransomware_use"] == "Unknown"
    assert d["affected_products"][0]["version_range"] == ">= 2.4.49, < 2.4.50"
    assert d["my_affected_assets"] == []
    assert d["is_simulated"] is False
    assert (await api_client.get("/api/v1/vulnerabilities/CVE-1999-0001", headers=auth_headers(tokens["viewer"]))).status_code == 404

    # Sync status header stats.
    status = await api_client.get("/api/v1/vulnerabilities/sync/status", headers=auth_headers(tokens["viewer"]))
    assert status.status_code == 200
    stats = status.json()
    assert stats["total_cves"] == 4
    assert stats["kev_count"] == 2


@pytest.mark.asyncio
async def test_sync_run_tenant_isolation_and_rate_limit(api_client: AsyncClient, db_session) -> None:
    other = await register_user(api_client, email="other-p4@example.com", organization_name="Other P4 Org")
    other_headers = auth_headers(other["token"])
    ctx = await _make_org_and_members(api_client, db_session)
    headers = auth_headers(ctx["tokens"]["admin"])
    settings = get_settings()

    # Mocked upstream failure keeps the test offline; the run row must stay private to the org.
    with respx.mock(assert_all_called=False) as mock:
        mock.get(settings.nvd_api_url).mock(return_value=httpx.Response(503))
        resp = await api_client.post("/api/v1/vulnerabilities/sync", headers=headers, json={"source": "nvd", "days": 1})
        assert resp.status_code == 202
        run_id = resp.json()["sync_run_id"]
        cross = await api_client.get(f"/api/v1/vulnerabilities/sync/{run_id}", headers=other_headers)
        assert cross.status_code == 404

        # Per-user sync rate limit: 10/hour by default.
        r = resp
        for _ in range(12):
            r = await api_client.post("/api/v1/vulnerabilities/sync", headers=headers, json={"source": "nvd", "days": 1})
            if r.status_code == 429:
                break
        assert r.status_code == 429
        assert "Retry-After" in r.headers
        status_resp = await api_client.get(f"/api/v1/vulnerabilities/sync/{run_id}", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] in {"failed", "success"}
        if status_resp.json()["status"] == "failed":
            assert status_resp.json()["error_summary"]

    _ = (SyncRunRepository, execute_nvd_sync, run_nvd_sync)
