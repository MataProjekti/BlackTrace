from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from httpx import AsyncClient
from sqlalchemy import func, select

from app.integrations.cisa.client import parse_kev_feed
from app.integrations.ingest import apply_kev_entries, upsert_nvd_items
from app.models.asset import Asset
from app.models.asset_vulnerability import AssetVulnerability, AssetVulnerabilityHistory
from app.models.cve import Cve
from app.models.incident import Incident
from app.models.score_snapshot import ConfigFinding, SecurityScoreSnapshot
from app.services.priority import compute_priority, compute_sla_due, is_sla_overdue, sla_days_for
from app.services.scoring import ConfigFindingInput, FindingInput, IncidentInput, ScoreInput, compute_security_score
from app.services.version_match import compare_versions, version_in_range
from tests.conftest import add_member_token, auth_headers, create_org_ctx

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> dict:
    import json

    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


async def _seed_vuln_data(db_session) -> None:
    items = _load("nvd_page1.json")["vulnerabilities"] + _load("nvd_page2.json")["vulnerabilities"]
    await upsert_nvd_items(db_session, items)
    await apply_kev_entries(db_session, parse_kev_feed(_load("cisa_kev.json")))
    await db_session.commit()


# --------------------------------------------------------------- version matching


def test_version_comparison_edge_cases() -> None:
    assert compare_versions("2.4.49", "2.4.50") == -1
    assert compare_versions("2.4.49", "2.4.49") == 0
    assert compare_versions("1.10.0", "1.9.9") == 1  # numeric, not lexical
    assert compare_versions("v1.2.3", "1.2.3") == 0
    assert compare_versions("1.2.3a", "1.2.3") == -1  # PEP 440 pre-release ordering
    # Non-PEP440 fallbacks (tolerant token comparison, never raises).
    assert compare_versions("2.4.49b", "2.4.49a") == 1
    assert compare_versions("1.2.3p1", "1.2.3p2") == -1
    assert compare_versions("R2", "r1") == 1
    assert compare_versions("", "") == 0
    assert compare_versions("weird.build", "weird.build") == 0
    assert version_in_range("2.4.49", start_including="2.4.49", end_excluding="2.4.50") is True
    assert version_in_range("2.4.50", start_including="2.4.49", end_excluding="2.4.50") is False
    assert version_in_range("2.4.49", start_excluding="2.4.49") is False
    assert version_in_range("1.24.0", start_excluding="1.18.0", end_including="1.24.0") is True
    assert version_in_range("1.18.0", start_excluding="1.18.0", end_including="1.24.0") is False
    assert version_in_range("1.24.1", start_excluding="1.18.0", end_including="1.24.0") is False
    assert version_in_range(None, end_including="1.0") is False  # unknown version is never silently in range
    assert version_in_range("3.0", exact="3.0") is True
    assert version_in_range("3.01", exact="3.0") is False
    assert version_in_range("1.0", start_including="0.9") is True


# --------------------------------------------------------------- scoring examples from docs/SCORING.md


def test_scoring_example_1_clean_org() -> None:
    result = compute_security_score(ScoreInput(findings=[], incidents=[], config_findings=[]))
    assert result["score"] == 100.0
    assert result["band"] == "strong"
    assert result["total_deduction"] == 0.0


def test_scoring_example_2_one_kev_critical_finding() -> None:
    finding = FindingInput(
        severity="critical", asset_criticality="high", internet_facing=True, is_kev=True, sla_overdue=False, status="new"
    )
    result = compute_security_score(ScoreInput(findings=[finding], incidents=[], config_findings=[]))
    assert result["breakdown"]["vulnerability_exposure"]["raw"] == 32.12  # rounded display of 32.125
    assert result["breakdown"]["vulnerability_exposure"]["capped_penalty"] == 32.125
    assert result["score"] == 67.9
    assert result["band"] == "fair"


def test_scoring_example_3_mixed_estate() -> None:
    findings = [
        FindingInput(severity="critical", asset_criticality="critical", internet_facing=True, is_kev=False, sla_overdue=True, status="new"),
        FindingInput(severity="high", asset_criticality="medium", internet_facing=False, is_kev=True, sla_overdue=False, status="reviewed"),
        FindingInput(severity="medium", asset_criticality="low", internet_facing=True, is_kev=False, sla_overdue=False, status="new"),
        FindingInput(severity="low", asset_criticality="medium", internet_facing=False, is_kev=False, sla_overdue=True, status="needs_review"),
    ]
    result = compute_security_score(
        ScoreInput(
            findings=findings,
            incidents=[IncidentInput(severity="high", status="open")],
            config_findings=[ConfigFindingInput(severity="medium", status="open")],
        )
    )
    breakdown = result["breakdown"]
    assert breakdown["vulnerability_exposure"]["capped_penalty"] == 38.64375
    assert breakdown["sla_overdue"]["capped_penalty"] == 5.0
    assert breakdown["open_incidents"]["capped_penalty"] == 5.0
    assert breakdown["configuration_findings"]["capped_penalty"] == 1.0
    assert result["total_deduction"] == 49.64375
    assert result["score"] == 50.4
    assert result["band"] == "fair"


def test_scoring_example_4_category_cap() -> None:
    findings = [
        FindingInput(severity="critical", asset_criticality="critical", internet_facing=True, is_kev=False, sla_overdue=False, status="new")
        for _ in range(10)
    ]
    result = compute_security_score(ScoreInput(findings=findings, incidents=[], config_findings=[]))
    assert result["breakdown"]["vulnerability_exposure"]["raw"] == 225.0
    assert result["breakdown"]["vulnerability_exposure"]["capped_penalty"] == 45.0
    assert result["score"] == 55.0
    assert result["band"] == "fair"


def test_scoring_example_5_all_categories_saturated() -> None:
    findings = [
        FindingInput(severity="critical", asset_criticality="critical", internet_facing=True, is_kev=False, sla_overdue=True, status="new")
        for _ in range(10)
    ]
    incidents = [IncidentInput(severity="critical", status="open") for _ in range(5)]
    config = [ConfigFindingInput(severity="high", status="open") for _ in range(10)]
    result = compute_security_score(ScoreInput(findings=findings, incidents=incidents, config_findings=config))
    assert result["breakdown"]["vulnerability_exposure"]["capped_penalty"] == 45.0
    assert result["breakdown"]["sla_overdue"]["capped_penalty"] == 20.0
    assert result["breakdown"]["open_incidents"]["capped_penalty"] == 20.0
    assert result["breakdown"]["configuration_findings"]["capped_penalty"] == 15.0
    assert result["score"] == 0.0
    assert result["band"] == "critical"


def test_scoring_closed_items_do_not_penalize() -> None:
    findings = [
        FindingInput(severity="critical", asset_criticality="critical", internet_facing=True, is_kev=True, sla_overdue=True, status="remediated"),
        FindingInput(severity="critical", asset_criticality="critical", internet_facing=True, is_kev=True, sla_overdue=True, status="accepted"),
    ]
    incidents = [IncidentInput(severity="critical", status="resolved")]
    config = [ConfigFindingInput(severity="critical", status="resolved")]
    result = compute_security_score(ScoreInput(findings=findings, incidents=incidents, config_findings=config))
    assert result["score"] == 100.0


# --------------------------------------------------------------- priority + SLA


def test_priority_formula_worked_example() -> None:
    result = compute_priority(cvss_score=9.8, is_kev=True, asset_criticality="critical", internet_facing=True, age_days=15.0)
    assert result["score"] == 94.2
    c = result["components"]
    assert c["cvss"]["points"] == 39.2
    assert c["kev"]["points"] == 20.0
    assert c["asset_criticality"]["points"] == 20.0
    assert c["exposure"]["points"] == 10.0
    assert c["age"]["points"] == 5.0
    assert "formula" in result and result["weights"]["cvss"] == 0.40


def test_priority_age_is_capped_and_cvss_clamped() -> None:
    old = compute_priority(cvss_score=12.0, is_kev=False, asset_criticality="low", internet_facing=False, age_days=999.0)
    assert old["components"]["age"]["points"] == 10.0
    assert old["components"]["cvss"]["points"] == 40.0
    assert old["components"]["asset_criticality"]["points"] == 5.0
    assert old["score"] == 55.0
    unknown = compute_priority(cvss_score=None, is_kev=False, asset_criticality="medium", internet_facing=False, age_days=0.0)
    assert unknown["score"] == 10.0


def test_sla_days_and_overdue_rules() -> None:
    assert sla_days_for("critical", is_kev=False) == 7
    assert sla_days_for("high", is_kev=False) == 14
    assert sla_days_for("medium", is_kev=False) == 30
    assert sla_days_for("low", is_kev=False) == 90
    assert sla_days_for("low", is_kev=True) == 3
    org = {"sla_days": {"critical": 2, "medium": 10}, "kev_sla_days": 1}
    assert sla_days_for("critical", is_kev=False, org_settings=org) == 2
    assert sla_days_for("high", is_kev=False, org_settings=org) == 14
    assert sla_days_for("critical", is_kev=True, org_settings=org) == 1
    seen = datetime(2026, 1, 1, tzinfo=UTC)
    assert compute_sla_due(seen, "critical", is_kev=False) == seen + timedelta(days=7)
    assert compute_sla_due(seen, "high", is_kev=True, org_settings=org) == seen + timedelta(days=1)
    now = datetime(2026, 2, 1, tzinfo=UTC)
    assert is_sla_overdue("new", seen + timedelta(days=1), now) is True
    assert is_sla_overdue("new", seen + timedelta(days=40), now) is False
    assert is_sla_overdue("remediated", seen - timedelta(days=1), now) is False
    assert is_sla_overdue("accepted", seen, now, accepted_until=now + timedelta(days=5)) is False
    assert is_sla_overdue("accepted", seen, now, accepted_until=now - timedelta(days=5)) is True
    assert is_sla_overdue("new", None, now) is False


# --------------------------------------------------------------- correlation + API flow


async def _create_asset(api_client: AsyncClient, headers: dict, payload: dict) -> dict:
    resp = await api_client.post("/api/v1/assets", headers=headers, json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def test_correlation_end_to_end_confidence_idempotency_and_rescan(api_client: AsyncClient, db_session) -> None:
    await _seed_vuln_data(db_session)
    ctx = await create_org_ctx(api_client, email="owner-p5@example.com", organization_name="Phase5 Org")
    headers = ctx["headers"]

    web = await _create_asset(
        api_client,
        headers,
        {
            "hostname": "web-01",
            "asset_type": "server",
            "criticality": "high",
            "is_internet_facing": True,
            "software": [{"name": "Apache HTTP Server", "version": "2.4.49", "vendor": "Apache"}],
        },
    )
    await _create_asset(
        api_client,
        headers,
        {
            "hostname": "web-old",
            "asset_type": "server",
            "software": [{"name": "Apache HTTP Server", "version": "2.4.48", "vendor": "Apache"}],
        },
    )
    await _create_asset(
        api_client,
        headers,
        {
            "hostname": "edge-01",
            "asset_type": "server",
            "criticality": "critical",
            "software": [{"name": "nginx", "cpe": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"}],
        },
    )
    await _create_asset(
        api_client,
        headers,
        {
            "hostname": "win-srv",
            "asset_type": "server",
            "software": [{"name": "Windows Server 2008", "vendor": "Microsoft"}],
        },
    )
    await _create_asset(
        api_client,
        headers,
        {
            "hostname": "gw-01",
            "asset_type": "network",
            "software": [{"name": "Edge Gateway", "version": "2.0", "vendor": "Example Vendor"}],
        },
    )

    # web-01: CVE-2021-41773 (medium) and CVE-2023-44487 apache entry (medium)
    detail = (await api_client.get("/api/v1/vulnerabilities/CVE-2021-41773", headers=headers)).json()
    mine = {a["hostname"]: a for a in detail["my_affected_assets"]}
    assert "web-01" in mine and "web-old" not in mine  # out-of-range version is never matched
    hit = mine["web-01"]
    assert hit["match_confidence"] == "medium"
    assert "Apache" in hit["match_reason"] or "apache" in hit["match_reason"]
    assert hit["status"] == "new"
    assert hit["priority_score"] > 0
    assert hit["priority"]["components"]["asset_criticality"]["raw"] == "high"
    assert hit["priority"]["components"]["exposure"]["points"] == 10.0
    assert hit["sla_due_at"] is not None
    assert hit["history"][0]["to_status"] == "new"

    # edge-01: exact CPE match on nginx entry => high confidence.
    nginx_detail = (await api_client.get("/api/v1/vulnerabilities/CVE-2023-44487", headers=headers)).json()
    nginx_mine = {a["hostname"]: a for a in nginx_detail["my_affected_assets"]}
    assert nginx_mine["edge-01"]["match_confidence"] == "high"
    assert "CPE matched" in nginx_mine["edge-01"]["match_reason"]
    assert nginx_mine["edge-01"]["status"] == "new"

    # win-srv: product matches but version is missing => needs_review, never silently "new".
    win_detail = (await api_client.get("/api/v1/vulnerabilities/CVE-2017-0144", headers=headers)).json()
    win_mine = {a["hostname"]: a for a in win_detail["my_affected_assets"]}
    assert win_mine["win-srv"]["match_confidence"] == "needs_review"
    assert win_mine["win-srv"]["status"] == "needs_review"

    # gw-01: KEV placeholder with vendor/product and no version constraint => medium + KEV priority.
    gw_detail = (await api_client.get("/api/v1/vulnerabilities/CVE-2022-9999", headers=headers)).json()
    gw_mine = {a["hostname"]: a for a in gw_detail["my_affected_assets"]}
    assert gw_mine["gw-01"]["match_confidence"] == "medium"
    assert gw_mine["gw-01"]["priority"]["components"]["kev"]["normalized"] == 1.0

    # Idempotent rescan: no duplicate rows, status preserved.
    finding_id = hit["finding_id"]
    reviewed = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{finding_id}", headers=headers, json={"status": "reviewed"}
    )
    assert reviewed.status_code == 200, reviewed.text
    before = (await db_session.execute(select(func.count()).select_from(AssetVulnerability))).scalar_one()
    rescan = await api_client.post(f"/api/v1/assets/{web['id']}/rescan", headers=headers)
    assert rescan.status_code == 200
    assert rescan.json()["status"] == "completed"
    after = (await db_session.execute(select(func.count()).select_from(AssetVulnerability))).scalar_one()
    assert after == before
    again = (await api_client.get("/api/v1/vulnerabilities/CVE-2021-41773", headers=headers)).json()
    still = {a["hostname"]: a for a in again["my_affected_assets"]}["web-01"]
    assert still["status"] == "reviewed"

    # Software change triggers correlation: adding a vulnerable version creates a new finding.
    changed = await api_client.put(
        f"/api/v1/assets/{web['id']}/software",
        headers=headers,
        json={"software": [{"name": "Apache HTTP Server", "version": "2.4.49", "vendor": "Apache"}, {"name": "nginx", "version": "1.24.0", "vendor": "F5"}]},
    )
    assert changed.status_code == 200, changed.text
    updated_detail = (await api_client.get("/api/v1/vulnerabilities/CVE-2023-44487", headers=headers)).json()
    updated_mine = {a["hostname"]: a for a in updated_detail["my_affected_assets"]}
    assert updated_mine["web-01"]["status"] == "new"
    assert updated_mine["web-01"]["match_confidence"] in {"medium", "high"}

    # Affected product and affects_org filters on the search endpoint.
    affected = await api_client.get("/api/v1/vulnerabilities?affects_org=true", headers=headers)
    assert affected.status_code == 200
    assert affected.json()["total"] >= 3
    remediated_filter = await api_client.get("/api/v1/vulnerabilities?remediation_status=reviewed", headers=headers)
    assert [i["cve_id"] for i in remediated_filter.json()["items"]] == ["CVE-2021-41773"]


async def test_finding_workflow_rbac_and_history(api_client: AsyncClient, db_session) -> None:
    await _seed_vuln_data(db_session)
    ctx = await create_org_ctx(api_client, email="owner-p5b@example.com", organization_name="Phase5 WF Org")
    headers = ctx["headers"]
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p5@example.com", role="viewer")
    other = await create_org_ctx(api_client, email="other-p5@example.com", organization_name="Other P5 Org")

    await _create_asset(
        api_client,
        headers,
        {"hostname": "db-01", "asset_type": "database", "criticality": "critical", "software": [{"name": "Edge Gateway", "version": "2.0", "vendor": "Example Vendor"}]},
    )
    win = await _create_asset(
        api_client,
        headers,
        {"hostname": "win-02", "asset_type": "server", "software": [{"name": "Windows Server 2008", "vendor": "Microsoft"}]},
    )
    queue = (await api_client.get("/api/v1/asset-vulnerabilities/queue", headers=headers)).json()
    assert queue["total"] >= 2
    by_cve = {item["cve_id"]: item for item in queue["items"]}
    gw = by_cve["CVE-2022-9999"]
    win_finding = by_cve["CVE-2017-0144"]
    # Sorted by priority descending.
    scores = [i["priority_score"] for i in queue["items"]]
    assert scores == sorted(scores, reverse=True)

    # Viewer cannot mutate; analyst cannot touch findings from another org.
    denied = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=auth_headers(viewer_token), json={"status": "reviewed"}
    )
    assert denied.status_code == 403
    cross = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=other["headers"], json={"status": "reviewed"}
    )
    assert cross.status_code == 404
    assert (await api_client.get(f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=other["headers"])).status_code == 404

    # needs_review -> accepted is illegal, returns 409 with allowed next statuses.
    bad = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{win_finding['id']}", headers=headers, json={"status": "accepted", "justification": "x", "accepted_until": (datetime.now(UTC) + timedelta(days=5)).isoformat()}
    )
    assert bad.status_code == 409
    detail = bad.json()["detail"]
    assert "new" in detail["allowed_next_statuses"] and "reviewed" in detail["allowed_next_statuses"]

    # new -> accepted directly is illegal (must pass through reviewed).
    direct = await api_client.patch(f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=headers, json={"status": "accepted"})
    assert direct.status_code == 409

    r1 = await api_client.patch(f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=headers, json={"status": "reviewed"})
    assert r1.status_code == 200 and r1.json()["status"] == "reviewed"

    # Accepting requires justification and a future expiry.
    no_just = await api_client.patch(f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=headers, json={"status": "accepted"})
    assert no_just.status_code == 422
    no_expiry = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=headers, json={"status": "accepted", "justification": "Compensating control"}
    )
    assert no_expiry.status_code == 422
    past = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{gw['id']}",
        headers=headers,
        json={"status": "accepted", "justification": "Compensating control", "accepted_until": (datetime.now(UTC) - timedelta(days=1)).isoformat()},
    )
    assert past.status_code == 422

    expiry = (datetime.now(UTC) + timedelta(days=14)).isoformat()
    accepted = await api_client.patch(
        f"/api/v1/asset-vulnerabilities/{gw['id']}",
        headers=headers,
        json={"status": "accepted", "justification": "Compensating control", "accepted_until": expiry, "note": "Risk board approval"},
    )
    assert accepted.status_code == 200, accepted.text
    body = accepted.json()
    assert body["status"] == "accepted"
    assert body["accepted_justification"] == "Compensating control"
    assert body["accepted_until"] is not None
    assert body["sla_overdue"] is False
    assert [h["to_status"] for h in body["history"]] == ["new", "reviewed", "accepted"]

    remediated = await api_client.patch(f"/api/v1/asset-vulnerabilities/{gw['id']}", headers=headers, json={"status": "remediated"})
    assert remediated.status_code == 200
    assert remediated.json()["status"] == "remediated"
    assert remediated.json()["remediated_at"] is not None

    # Bulk transition with per-item errors: remediated -> reviewed is illegal, needs_review -> reviewed is allowed.
    bulk = await api_client.post(
        "/api/v1/asset-vulnerabilities/bulk",
        headers=headers,
        json={"finding_ids": [gw["id"], win_finding["id"]], "status": "reviewed"},
    )
    assert bulk.status_code == 200
    assert bulk.json()["updated"] == [win_finding["id"]]
    assert len(bulk.json()["errors"]) == 1
    assert bulk.json()["errors"][0]["finding_id"] == gw["id"]

    history_rows = (
        await db_session.execute(
            select(AssetVulnerabilityHistory).where(AssetVulnerabilityHistory.asset_vulnerability_id == uuid.UUID(gw["id"]))
        )
    ).scalars().all()
    assert len(history_rows) == 4  # new, reviewed, accepted, remediated

    # Per-org SLA override applies to new findings created afterwards.
    upd = await api_client.patch("/api/v1/settings/org", headers=headers, json={"sla_days": {"critical": 2}, "kev_sla_days": 1})
    assert upd.status_code == 200, upd.text
    assert upd.json()["kev_sla_days"] == 1
    assert upd.json()["sla_days"]["critical"] == 2
    _ = win


async def test_dashboard_overview_matches_independent_score_and_ranges(api_client: AsyncClient, db_session) -> None:
    await _seed_vuln_data(db_session)
    ctx = await create_org_ctx(api_client, email="owner-p5c@example.com", organization_name="Phase5 Dash Org")
    headers = ctx["headers"]
    other = await create_org_ctx(api_client, email="other-p5c@example.com", organization_name="Other P5 Dash Org")

    await _create_asset(
        api_client,
        headers,
        {
            "hostname": "crit-01",
            "asset_type": "server",
            "criticality": "critical",
            "is_internet_facing": True,
            "software": [{"name": "Apache HTTP Server", "version": "2.4.49", "vendor": "Apache"}],
        },
    )
    # Incident in this org and one in another org that must not influence the score.
    inc = await api_client.post(
        "/api/v1/incidents",
        headers=headers,
        json={"title": "Suspicious login", "severity": "high", "category": "unauthorized_access"},
    )
    assert inc.status_code == 201, inc.text
    other_asset = await _create_asset(
        api_client,
        other["headers"],
        {"hostname": "other-01", "asset_type": "server", "criticality": "critical", "software": [{"name": "Edge Gateway", "version": "2.0", "vendor": "Example Vendor"}]},
    )
    assert other_asset["id"]

    # Independent recomputation from the database (tenant filtered).
    org_id = uuid.UUID(ctx["org_id"])
    asset_rows = (await db_session.execute(select(Asset).where(Asset.organization_id == org_id, Asset.is_deleted.is_(False)))).scalars().all()
    asset_map = {a.id: a for a in asset_rows}
    rows = (
        await db_session.execute(
            select(AssetVulnerability, Cve)
            .join(Cve, Cve.id == AssetVulnerability.cve_id)
            .where(AssetVulnerability.organization_id == org_id)
        )
    ).all()
    now = datetime.now(UTC)
    inputs: list[FindingInput] = []
    for f, cve in rows:
        asset = asset_map[f.asset_id]
        inputs.append(
            FindingInput(
                severity=cve.severity.value,
                asset_criticality=asset.criticality.value,
                internet_facing=asset.is_internet_facing,
                is_kev=cve.is_kev,
                sla_overdue=is_sla_overdue(f.status.value, f.sla_due_at, now, f.accepted_until),
                status=f.status.value,
            )
        )
    incidents = (await db_session.execute(select(Incident).where(Incident.organization_id == org_id))).scalars().all()
    config = (await db_session.execute(select(ConfigFinding).where(ConfigFinding.organization_id == org_id))).scalars().all()
    expected = compute_security_score(
        ScoreInput(
            findings=inputs,
            incidents=[IncidentInput(severity=i.severity.value, status=i.status.value) for i in incidents],
            config_findings=[ConfigFindingInput(severity=c.severity, status=c.status) for c in config],
        )
    )

    resp = await api_client.get("/api/v1/dashboard/overview?range=30d", headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["score"] == expected["score"]
    assert set(data["score_breakdown"].keys()) == {
        "vulnerability_exposure",
        "sla_overdue",
        "open_incidents",
        "configuration_findings",
    }
    assert data["score_breakdown"]["open_incidents"]["active_incidents"] == 1
    assert data["active_incidents"] == 1
    assert data["asset_count"] == 1
    assert data["open_vulnerabilities"] >= 1
    assert data["severity_counters"]["high"] >= 1
    assert data["kev_open"] == expected["breakdown"]["vulnerability_exposure"]["open_findings"] - 1  # one KEV finding matched
    assert data["remediation_status_counts"]["new"] >= 1
    assert data["sla_compliance"]["tracked"] >= 1
    assert [a["hostname"] for a in data["top_risky_assets"]] == ["crit-01"]
    reasons = data["top_risky_assets"][0]["reasons"]
    assert any("open finding" in r for r in reasons) and "Internet-facing asset" in reasons
    assert "correlated_cases" in [s["stage"] for s in data["alert_funnel"]]
    assert data["range"]["key"] == "30d"
    assert len(data["alert_funnel"]) == 4
    assert data["mttr"]["overall_hours"] is None  # no resolved incidents yet => no invented MTTR

    # Snapshots are real stored history only.
    assert data["vulnerability_trend"] == []
    snap = await api_client.post("/api/v1/dashboard/snapshots", headers=headers)
    assert snap.status_code == 200, snap.text
    assert snap.json()["score"] == expected["score"]
    after = (await api_client.get("/api/v1/dashboard/overview?range=90d", headers=headers)).json()
    assert len(after["vulnerability_trend"]) == 1
    assert after["vulnerability_trend"][0]["score"] == expected["score"]
    assert after["vulnerability_trend"][0]["open"] == data["open_vulnerabilities"]

    # Second snapshot same day updates instead of duplicating.
    await api_client.post("/api/v1/dashboard/snapshots", headers=headers)
    count = (
        await db_session.execute(
            select(func.count()).select_from(SecurityScoreSnapshot).where(SecurityScoreSnapshot.organization_id == org_id)
        )
    ).scalar_one()
    assert count == 1

    # Custom range validation.
    bad = await api_client.get("/api/v1/dashboard/overview?range=custom", headers=headers)
    assert bad.status_code == 422
    bad2 = await api_client.get("/api/v1/dashboard/overview?range=1y", headers=headers)
    assert bad2.status_code == 422
    custom = await api_client.get(
        "/api/v1/dashboard/overview?range=custom&from=2026-01-01T00:00:00Z&to=2026-01-31T00:00:00Z", headers=headers
    )
    assert custom.status_code == 200
    assert custom.json()["range"]["key"] == "custom"

    # Tenant isolation: the other org sees only its own state.
    other_dash = (await api_client.get("/api/v1/dashboard/overview", headers=other["headers"])).json()
    assert other_dash["asset_count"] == 1
    assert other_dash["active_incidents"] == 0
    assert [a["hostname"] for a in other_dash["top_risky_assets"]] == ["other-01"]
    assert other_dash["score"] != data["score"] or other_dash["open_vulnerabilities"] != data["open_vulnerabilities"]
