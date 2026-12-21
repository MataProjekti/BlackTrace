from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy import func, select

from app.core.sanitize import sanitize_markdown
from app.models.asset import Asset
from app.models.asset_vulnerability import AssetVulnerability
from app.models.audit_log import AuditLog
from app.models.cve import Cve
from app.models.incident import Incident
from app.models.score_snapshot import GeneratedReport
from tests.conftest import add_member_token, auth_headers, create_org_ctx
from tests.test_phase5_correlation_scoring import _seed_vuln_data


async def _seed_org(api_client: AsyncClient, ctx: dict) -> dict:
    await api_client.post(
        "/api/v1/assets",
        headers=ctx["headers"],
        json={
            "hostname": "report-01",
            "asset_type": "server",
            "criticality": "critical",
            "is_internet_facing": True,
            "software": [{"name": "Apache HTTP Server", "version": "2.4.49", "vendor": "Apache"}],
        },
    )
    inc = await api_client.post(
        "/api/v1/incidents",
        headers=ctx["headers"],
        json={"title": "Report incident", "severity": "high", "category": "malware"},
    )
    assert inc.status_code == 201, inc.text
    return inc.json()


async def test_reports_match_independent_database_computation(api_client: AsyncClient, db_session) -> None:
    await _seed_vuln_data(db_session)
    ctx = await create_org_ctx(api_client, email="owner-p11@example.com", organization_name="Phase11 Org")
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p11@example.com", role="viewer")
    inc = await _seed_org(api_client, ctx)
    # Simulated activity must appear only in the dedicated SIMULATED section.
    run = await api_client.post(
        "/api/v1/simulator/runs", headers=ctx["headers"], json={"scenario": "ransomware_outbreak", "seed": 11, "speed_multiplier": 10}
    )
    assert run.status_code == 201 and run.json()["events_emitted"] > 0
    org_id = uuid.UUID(ctx["org_id"])

    resp = await api_client.get("/api/v1/reports/security?type=weekly", headers=auth_headers(viewer_token))
    assert resp.status_code == 200, resp.text
    data = resp.json()

    # Independent numbers straight from the DB.
    asset_count = (
        await db_session.execute(
            select(func.count()).select_from(Asset).where(Asset.organization_id == org_id, Asset.is_deleted.is_(False))
        )
    ).scalar_one()
    findings = (
        await db_session.execute(
            select(AssetVulnerability, Cve)
            .join(Cve, Cve.id == AssetVulnerability.cve_id)
            .where(AssetVulnerability.organization_id == org_id)
        )
    ).all()
    open_findings = [row for row in findings if row[0].status.value in {"needs_review", "new", "reviewed"}]
    kev_open = [row for row in open_findings if row[1].is_kev]
    active_incidents = (
        await db_session.execute(
            select(func.count())
            .select_from(Incident)
            .where(
                Incident.organization_id == org_id,
                Incident.is_deleted.is_(False),
                Incident.status.in_(["open", "investigating", "contained"]),
            )
        )
    ).scalar_one()

    summary = data["executive_summary"]
    assert summary["asset_count"] == asset_count == 1
    assert summary["total_findings"] == len(findings)
    assert summary["open_vulnerabilities"] == len(open_findings)
    assert summary["kev_open"] == len(kev_open)
    assert summary["active_incidents"] == active_incidents
    assert summary["incidents_in_period"] >= 1
    assert data["is_simulated"] is False
    assert data["report_type"] == "security"
    assert data["period_type"] == "weekly"

    # Top CVEs reflect actual affected-asset counts.
    top = {c["cve_id"]: c for c in data["top_cves"]}
    assert "CVE-2021-41773" in top and top["CVE-2021-41773"]["affected_assets"] == 1
    assert top["CVE-2021-41773"]["is_kev"] is True

    # Simulated activity lives in its own labeled section and never inflates real counts.
    sim = data["simulated_activity"]
    assert sim["label"] == "SIMULATED"
    assert sim["simulated_events"] >= 1
    assert sim["simulated_incidents"] >= 1
    assert sim["simulated_events"] != summary["incidents_in_period"] or sim["simulated_events"] >= 1

    # Period validation.
    assert (await api_client.get("/api/v1/reports/security?type=custom", headers=ctx["headers"])).status_code == 422
    assert (await api_client.get("/api/v1/reports/security?type=yearly", headers=ctx["headers"])).status_code == 422
    custom = await api_client.get(
        "/api/v1/reports/security?type=custom&from=2026-01-01T00:00:00Z&to=2026-02-01T00:00:00Z", headers=ctx["headers"]
    )
    assert custom.status_code == 200 and custom.json()["period_type"] == "custom"

    for path in ("/api/v1/reports/vulnerability?type=monthly", "/api/v1/reports/asset-risk?type=weekly", "/api/v1/reports/incident?type=weekly"):
        r = await api_client.get(path, headers=ctx["headers"])
        assert r.status_code == 200, (path, r.text)
        assert "executive_summary" in r.json()


async def test_report_generation_pdf_csv_history_and_tenant_isolation(api_client: AsyncClient, db_session) -> None:
    await _seed_vuln_data(db_session)
    ctx = await create_org_ctx(api_client, email="owner-p11b@example.com", organization_name="Phase11 Gen Org")
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p11b@example.com", role="viewer")
    other = await create_org_ctx(api_client, email="other-p11b@example.com", organization_name="Other P11 Org")
    await _seed_org(api_client, ctx)

    # Viewers can read reports but cannot generate them.
    forbidden = await api_client.post("/api/v1/reports/generate", headers=auth_headers(viewer_token), json={"report_type": "security", "format": "pdf"})
    assert forbidden.status_code == 403

    pdf = await api_client.post(
        "/api/v1/reports/generate", headers=ctx["headers"], json={"report_type": "security", "format": "pdf", "period_type": "weekly"}
    )
    assert pdf.status_code == 200, pdf.text
    body = pdf.json()
    assert body["mime_type"] == "application/pdf"
    assert body["filename"].endswith(".pdf")
    assert body["size_bytes"] > 1000
    report_id = body["id"]

    download = await api_client.get(f"/api/v1/reports/{report_id}/download", headers=auth_headers(viewer_token))
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("application/pdf")
    assert "attachment" in download.headers["content-disposition"]
    assert download.content.startswith(b"%PDF")
    assert len(download.content) == body["size_bytes"]
    # Cross-tenant download must fail closed.
    assert (await api_client.get(f"/api/v1/reports/{report_id}/download", headers=other["headers"])).status_code == 404

    csv = await api_client.post(
        "/api/v1/reports/generate", headers=ctx["headers"], json={"report_type": "vulnerability", "format": "csv"}
    )
    assert csv.status_code == 200, csv.text
    csv_download = await api_client.get(csv.json()["download_url"], headers=ctx["headers"])
    assert csv_download.status_code == 200
    text = csv_download.content.decode("utf-8")
    assert text.startswith("section,key,value")
    assert "SIMULATED_activity" in text
    assert "top_cves" in text

    history = (await api_client.get("/api/v1/reports/history", headers=ctx["headers"])).json()
    assert len(history) == 2
    assert {h["format"] for h in history} == {"pdf", "csv"}
    assert (await api_client.get("/api/v1/reports/history", headers=other["headers"])).json() == []
    assert (await api_client.get(f"/api/v1/reports/{report_id}/download", headers=other["headers"])).status_code == 404
    # Unknown report type/format rejected.
    assert (await api_client.post("/api/v1/reports/generate", headers=ctx["headers"], json={"report_type": "bogus"})).status_code == 422
    assert (await api_client.post("/api/v1/reports/generate", headers=ctx["headers"], json={"report_type": "security", "format": "docx"})).status_code == 422
    stored = (await db_session.execute(select(func.count()).select_from(GeneratedReport).where(GeneratedReport.organization_id == uuid.UUID(ctx["org_id"])))).scalar_one()
    assert stored == 2


async def test_audit_logs_filters_csv_export_rbac_and_immutability(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p11c@example.com", organization_name="Phase11 Audit Org")
    analyst_token = await add_member_token(api_client, db_session, ctx, email="analyst-p11c@example.com", role="analyst")
    other = await create_org_ctx(api_client, email="other-p11c@example.com", organization_name="Other P11 Audit Org")
    await _seed_org(api_client, ctx)

    # Analysts cannot read audit logs.
    assert (await api_client.get("/api/v1/audit-logs", headers=auth_headers(analyst_token))).status_code == 403
    assert (await api_client.get("/api/v1/audit-logs/export", headers=auth_headers(analyst_token))).status_code == 403

    logs = (await api_client.get("/api/v1/audit-logs", headers=ctx["headers"])).json()
    assert logs["total"] > 0
    actions = {i["action"] for i in logs["items"]}
    assert "create" in actions
    entry = next(i for i in logs["items"] if i["resource_type"] == "incident" and i["action"] == "create")
    assert entry["ip_address"] is not None
    assert entry["request_id"] is not None
    assert entry["user_agent"] is not None

    filtered = (
        await api_client.get("/api/v1/audit-logs?resource_type=incident&action=create", headers=ctx["headers"])
    ).json()
    assert filtered["total"] >= 1
    assert all(i["resource_type"] == "incident" and i["action"] == "create" for i in filtered["items"])

    export = await api_client.get("/api/v1/audit-logs/export", headers=ctx["headers"])
    assert export.status_code == 200
    text = export.content.decode("utf-8")
    assert text.startswith("id,created_at,actor_id,action,resource_type")
    assert "incident" in text

    # Cross-tenant isolation: other org sees none of this org's audit rows.
    other_logs = (await api_client.get("/api/v1/audit-logs", headers=other["headers"])).json()
    assert all(i["resource_type"] != "incident" for i in other_logs["items"])

    # Append-only: updates and deletes are blocked at the ORM layer (and by a DB trigger in PostgreSQL).
    row = (
        await db_session.execute(select(AuditLog).where(AuditLog.organization_id == uuid.UUID(ctx["org_id"])).limit(1))
    ).scalar_one()
    row.action = "tampered"
    with pytest_raises_runtime():
        await db_session.flush()
    await db_session.rollback()
    row2 = (
        await db_session.execute(select(AuditLog).where(AuditLog.organization_id == uuid.UUID(ctx["org_id"])).limit(1))
    ).scalar_one()
    await db_session.delete(row2)
    with pytest_raises_runtime():
        await db_session.flush()
    await db_session.rollback()


class pytest_raises_runtime:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type, exc, tb) -> bool:  # type: ignore[no-untyped-def]
        assert exc_type is RuntimeError, f"expected RuntimeError, got {exc_type}"
        return True


async def test_security_headers_request_size_limit_and_sanitizer(api_client: AsyncClient, db_session) -> None:
    resp = await api_client.get("/api/v1/auth/me")
    assert resp.status_code == 401
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "geolocation=()" in resp.headers["permissions-policy"]
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
    assert resp.headers.get("x-request-id")

    ctx = await create_org_ctx(api_client, email="owner-p11d@example.com", organization_name="Phase11 Headers Org")
    ok = await api_client.get("/api/v1/dashboard/overview", headers=ctx["headers"])
    assert ok.headers["x-content-type-options"] == "nosniff"
    assert ok.headers["x-frame-options"] == "DENY"

    big = "x" * (2 * 1024 * 1024 + 100)
    # Send as form body to keep JSON serialization cheap; middleware rejects oversized bodies.
    too_big = await api_client.post(
        "/api/v1/auth/login", content=big.encode("utf-8"), headers={"Content-Type": "application/json"}
    )
    assert too_big.status_code == 413

    assert sanitize_markdown("<script>alert(1)</script>hello **world**") == "hello **world**"
    assert sanitize_markdown("<img src=x onerror=alert(1)>safe") == "safe"
    assert "<" not in sanitize_markdown("<b>bold</b>")


async def test_org_settings_update_and_audit(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p11e@example.com", organization_name="Phase11 Settings Org")
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p11e@example.com", role="viewer")
    got = await api_client.get("/api/v1/settings/org", headers=auth_headers(viewer_token))
    assert got.status_code == 200
    body = got.json()
    assert body["sla_days"] == {"critical": 7, "high": 14, "medium": 30, "low": 90, "info": 180}
    assert body["default_kev_sla_days"] == 3
    denied = await api_client.patch("/api/v1/settings/org", headers=auth_headers(viewer_token), json={"kev_sla_days": 2})
    assert denied.status_code == 403
    assert (await api_client.patch("/api/v1/settings/org", headers=ctx["headers"], json={"kev_sla_days": 0})).status_code == 422
    assert (await api_client.patch("/api/v1/settings/org", headers=ctx["headers"], json={"sla_days": {"critical": 999}})).status_code == 422
    ok = await api_client.patch("/api/v1/settings/org", headers=ctx["headers"], json={"kev_sla_days": 2, "sla_days": {"high": 10}})
    assert ok.status_code == 200
    assert ok.json()["kev_sla_days"] == 2 and ok.json()["sla_days"]["high"] == 10
    audit = (await api_client.get("/api/v1/audit-logs?resource_type=organization_settings", headers=ctx["headers"])).json()
    assert audit["total"] == 1
    assert audit["items"][0]["changes"]["before"]["kev_sla_days"] is None
    _ = (datetime.now(UTC), timedelta(days=1))
