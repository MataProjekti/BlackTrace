from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.events import subscribe_local
from app.models.audit_log import AuditLog
from app.models.incident import Incident
from app.models.incident_event import IncidentEvent
from app.services.incident_service import ALLOWED_TRANSITIONS, allowed_next_states
from tests.conftest import add_member_token, auth_headers, create_org_ctx
from tests.test_phase5_correlation_scoring import _seed_vuln_data


async def _create_incident(client: AsyncClient, headers: dict, **overrides) -> dict:
    payload = {"title": "Suspicious login", "description": "Multiple failed logins", "severity": "high", "category": "unauthorized_access"}
    payload.update(overrides)
    resp = await client.post("/api/v1/incidents", headers=headers, json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_state_machine_is_explicit() -> None:
    assert ALLOWED_TRANSITIONS == {
        "open": ["investigating"],
        "investigating": ["contained"],
        "contained": ["resolved"],
        "resolved": ["open"],
    }
    assert allowed_next_states("open") == ["investigating"]
    assert allowed_next_states("resolved") == ["open"]


async def test_incident_crud_filters_and_timeline(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p6@example.com", organization_name="Phase6 Org")
    headers = ctx["headers"]
    analyst_token = await add_member_token(api_client, db_session, ctx, email="analyst-p6@example.com", role="analyst")
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p6@example.com", role="viewer")
    analyst_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(analyst_token))).json()

    # Viewer is read-only.
    denied = await api_client.post("/api/v1/incidents", headers=auth_headers(viewer_token), json={"title": "Nope", "severity": "low", "category": "other"})
    assert denied.status_code == 403

    # Analyst can create for themselves, not assign to someone else across the team.
    ok = await api_client.post(
        "/api/v1/incidents",
        headers=auth_headers(analyst_token),
        json={"title": "Analyst finding", "severity": "medium", "category": "phishing", "assignee_id": analyst_me["user_id"]},
    )
    assert ok.status_code == 201, ok.text

    owner_id = ctx["user_id"]
    cross_assign = await api_client.post(
        "/api/v1/incidents",
        headers=auth_headers(analyst_token),
        json={"title": "Assign to owner", "severity": "low", "category": "other", "assignee_id": owner_id},
    )
    assert cross_assign.status_code == 403

    # Admin/owner can assign to any member; non-members are rejected.
    inc = await _create_incident(api_client, headers, title="Ransomware on file server", severity="critical", category="malware", assignee_id=analyst_me["user_id"])
    assert inc["status"] == "open"
    assert inc["is_simulated"] is False and inc["source"] == "manual"
    assert inc["allowed_next_states"] == ["investigating"]

    non_member = await api_client.post(
        "/api/v1/incidents",
        headers=headers,
        json={"title": "Bad assignee", "severity": "low", "category": "other", "assignee_id": str(uuid.uuid4())},
    )
    assert non_member.status_code == 422

    # Filters, search, pagination.
    listing = await api_client.get("/api/v1/incidents", headers=auth_headers(viewer_token))
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 2
    only_critical = (await api_client.get("/api/v1/incidents?severity=critical", headers=headers)).json()
    assert [i["title"] for i in only_critical["items"]] == ["Ransomware on file server"]
    by_cat = (await api_client.get("/api/v1/incidents?category=phishing", headers=headers)).json()
    assert by_cat["total"] == 1
    by_assignee = (await api_client.get(f"/api/v1/incidents?assignee={analyst_me['user_id']}", headers=headers)).json()
    assert by_assignee["total"] == 2
    search = (await api_client.get("/api/v1/incidents?q=ransomware", headers=headers)).json()
    assert search["total"] == 1
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
    in_future = (await api_client.get(f"/api/v1/incidents?date_from={future}", headers=headers)).json()
    assert in_future["total"] == 0
    paged = (await api_client.get("/api/v1/incidents?page=1&page_size=1", headers=headers)).json()
    assert len(paged["items"]) == 1 and paged["total"] == 2 and paged["pages"] == 2

    # Comments are sanitized, merged into the timeline, and ordered by time.
    comment = await api_client.post(
        f"/api/v1/incidents/{inc['id']}/comments",
        headers=auth_headers(analyst_token),
        json={"body": "Containment started <script>alert(1)</script>**now**"},
    )
    assert comment.status_code == 201, comment.text
    assert comment.json()["body"] == "Containment started **now**"
    viewer_comment = await api_client.post(
        f"/api/v1/incidents/{inc['id']}/comments", headers=auth_headers(viewer_token), json={"body": "Read only"}
    )
    assert viewer_comment.status_code == 403

    note = await api_client.post(
        f"/api/v1/incidents/{inc['id']}/events",
        headers=auth_headers(analyst_token),
        json={"event_type": "note", "message": "Checked EDR logs"},
    )
    assert note.status_code == 201
    evidence = await api_client.post(
        f"/api/v1/incidents/{inc['id']}/events",
        headers=headers,
        json={"event_type": "evidence_added", "message": "Disk image hash", "payload": {"sha256": "abc"}},
    )
    assert evidence.status_code == 201

    timeline = (await api_client.get(f"/api/v1/incidents/{inc['id']}/timeline", headers=auth_headers(viewer_token))).json()
    times = [entry["at"] for entry in timeline]
    assert times == sorted(times)
    types = [entry["event_type"] for entry in timeline]
    assert "created" in types and "assigned" in types and "comment_added" in types and "note" in types and "evidence_added" in types
    # comment_added events are represented by the comment entry itself (no duplicate).
    assert sum(1 for t in types if t == "comment_added") == 1
    comment_entries = [e for e in timeline if e["entry_type"] == "comment"]
    assert len(comment_entries) == 1 and comment_entries[0]["message"] == "Containment started **now**"

    # Every change wrote an incident_events row.
    db_events = (await db_session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == uuid.UUID(inc["id"])))).scalars().all()
    assert {e.event_type for e in db_events} >= {"created", "assigned", "comment_added", "note", "evidence_added"}

    # GET detail bundles linked data and timeline.
    detail = (await api_client.get(f"/api/v1/incidents/{inc['id']}", headers=headers)).json()
    assert detail["id"] == inc["id"]
    assert detail["linked_assets"] == [] and detail["linked_vulnerabilities"] == []
    assert len(detail["timeline"]) == len(timeline)


async def test_incident_workflow_illegal_transitions_reopen_and_resolution(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p6b@example.com", organization_name="Phase6 WF Org")
    headers = ctx["headers"]
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p6b@example.com", role="viewer")
    inc = await _create_incident(api_client, headers, title="Workflow test")
    url = f"/api/v1/incidents/{inc['id']}"

    # open -> contained is illegal.
    r = await api_client.patch(url, headers=headers, json={"status": "contained"})
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["allowed_next_states"] == ["investigating"]
    assert detail["current_status"] == "open"

    # open -> open is also rejected.
    assert (await api_client.patch(url, headers=headers, json={"status": "open"})).status_code == 409

    # viewer cannot change status.
    assert (await api_client.patch(url, headers=auth_headers(viewer_token), json={"status": "investigating"})).status_code == 403

    r = await api_client.patch(url, headers=headers, json={"status": "investigating"})
    assert r.status_code == 200 and r.json()["status"] == "investigating"
    assert r.json()["allowed_next_states"] == ["contained"]

    # investigating -> resolved is illegal.
    r = await api_client.patch(url, headers=headers, json={"status": "resolved", "resolution_summary": "x"})
    assert r.status_code == 409 and r.json()["detail"]["allowed_next_states"] == ["contained"]

    r = await api_client.patch(url, headers=headers, json={"status": "contained"})
    assert r.status_code == 200 and r.json()["contained_at"] is not None

    # Resolving requires a resolution summary.
    r = await api_client.patch(url, headers=headers, json={"status": "resolved"})
    assert r.status_code == 422
    r = await api_client.patch(url, headers=headers, json={"status": "resolved", "resolution_summary": "   "})
    assert r.status_code == 422
    r = await api_client.patch(url, headers=headers, json={"status": "resolved", "resolution_summary": "Host isolated and rebuilt"})
    assert r.status_code == 200
    resolved = r.json()
    assert resolved["status"] == "resolved"
    assert resolved["resolved_at"] is not None
    assert resolved["resolution_summary"] == "Host isolated and rebuilt"
    assert resolved["allowed_next_states"] == ["open"]

    # Reopen from resolved requires a mandatory reason.
    r = await api_client.patch(url, headers=headers, json={"status": "open"})
    assert r.status_code == 422
    r = await api_client.patch(url, headers=headers, json={"status": "open", "reason": "New infection found"})
    assert r.status_code == 200
    reopened = r.json()
    assert reopened["status"] == "open"
    assert reopened["resolved_at"] is None
    assert reopened["contained_at"] is None
    assert reopened["resolution_summary"] is None

    timeline = (await api_client.get(f"{url}/timeline", headers=headers)).json()
    status_events = [e for e in timeline if e["event_type"] == "status_changed"]
    transitions = [(e["payload"]["from"], e["payload"]["to"]) for e in status_events]
    assert transitions == [
        ("open", "investigating"),
        ("investigating", "contained"),
        ("contained", "resolved"),
        ("resolved", "open"),
    ]
    assert status_events[-1]["payload"]["reason"] == "New infection found"
    assert status_events[2]["payload"]["resolution_summary"] == "Host isolated and rebuilt"

    # Severity change + assignment produce events.
    analyst_token = await add_member_token(api_client, db_session, ctx, email="analyst-p6b@example.com", role="analyst")
    analyst_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(analyst_token))).json()
    r = await api_client.patch(url, headers=headers, json={"severity": "critical", "assignee_id": analyst_me["user_id"]})
    assert r.status_code == 200
    assert r.json()["severity"] == "critical"
    # Analyst cannot reassign to another member (owner).
    r = await api_client.patch(url, headers=auth_headers(analyst_token), json={"assignee_id": ctx["user_id"]})
    assert r.status_code == 403
    # Analyst can unassign themselves.
    r = await api_client.patch(url, headers=auth_headers(analyst_token), json={"assignee_id": None})
    assert r.status_code == 200 and r.json()["assignee_id"] is None

    timeline = (await api_client.get(f"{url}/timeline", headers=headers)).json()
    types = [e["event_type"] for e in timeline]
    assert "severity_changed" in types and "assigned" in types


async def test_incident_linking_metrics_rbac_delete_and_audit(api_client: AsyncClient, db_session) -> None:
    await _seed_vuln_data(db_session)
    ctx = await create_org_ctx(api_client, email="owner-p6c@example.com", organization_name="Phase6 Metrics Org")
    headers = ctx["headers"]
    analyst_token = await add_member_token(api_client, db_session, ctx, email="analyst-p6c@example.com", role="analyst")
    other = await create_org_ctx(api_client, email="other-p6c@example.com", organization_name="Other P6 Org")

    asset = (
        await api_client.post(
            "/api/v1/assets",
            headers=headers,
            json={"hostname": "srv-01", "asset_type": "server", "criticality": "high"},
        )
    ).json()
    other_asset = (
        await api_client.post(
            "/api/v1/assets", headers=other["headers"], json={"hostname": "other-srv", "asset_type": "server"}
        )
    ).json()

    inc = await _create_incident(api_client, headers, title="Brute force on srv-01", severity="critical", category="unauthorized_access")
    url = f"/api/v1/incidents/{inc['id']}"

    # Link own asset, reject cross-tenant asset.
    r = await api_client.post(f"{url}/assets", headers=headers, json={"asset_id": asset["id"]})
    assert r.status_code == 201 and r.json()["already_linked"] is False
    again = await api_client.post(f"{url}/assets", headers=headers, json={"asset_id": asset["id"]})
    assert again.status_code == 201 and again.json()["already_linked"] is True
    cross = await api_client.post(f"{url}/assets", headers=headers, json={"asset_id": other_asset["id"]})
    assert cross.status_code == 404
    ghost = await api_client.post(f"{url}/assets", headers=headers, json={"asset_id": str(uuid.uuid4())})
    assert ghost.status_code == 404

    # Link vulnerability by CVE id; unknown CVE -> 404.
    r = await api_client.post(f"{url}/vulnerabilities", headers=headers, json={"cve_id": "CVE-2021-41773"})
    assert r.status_code == 201 and r.json()["cve_id"] == "CVE-2021-41773"
    again = await api_client.post(f"{url}/vulnerabilities", headers=headers, json={"cve_id": "cve-2021-41773"})
    assert again.status_code == 201 and again.json()["already_linked"] is True
    assert (await api_client.post(f"{url}/vulnerabilities", headers=headers, json={"cve_id": "CVE-1999-0001"})).status_code == 404

    detail = (await api_client.get(url, headers=headers)).json()
    assert [a["hostname"] for a in detail["linked_assets"]] == ["srv-01"]
    assert [v["cve_id"] for v in detail["linked_vulnerabilities"]] == ["CVE-2021-41773"]
    timeline = (await api_client.get(f"{url}/timeline", headers=headers)).json()
    assert {"asset_linked", "vulnerability_linked"} <= {e["event_type"] for e in timeline}

    # Metrics: drive the workflow, then pin exact timestamps to verify MTTA/MTTC/MTTR math.
    base = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=20)
    for target in ("investigating", "contained"):
        r = await api_client.patch(url, headers=headers, json={"status": target})
        assert r.status_code == 200, r.text
    r = await api_client.patch(url, headers=headers, json={"status": "resolved", "resolution_summary": "Blocked source IP"})
    assert r.status_code == 200
    inc_row = (await db_session.execute(select(Incident).where(Incident.id == uuid.UUID(inc["id"])))).scalar_one()
    inc_row.detected_at = base
    inc_row.contained_at = base + timedelta(hours=3)
    inc_row.resolved_at = base + timedelta(hours=8)
    events = (
        await db_session.execute(
            select(IncidentEvent).where(IncidentEvent.incident_id == inc_row.id, IncidentEvent.event_type == "status_changed")
        )
    ).scalars().all()
    for ev in events:
        if (ev.payload or {}).get("to") == "investigating":
            ev.occurred_at = base + timedelta(hours=1)
    await db_session.commit()

    metrics = (await api_client.get("/api/v1/incidents/metrics", headers=headers)).json()
    assert metrics["mtta"]["overall_hours"] == 1.0
    assert metrics["mttc"]["overall_hours"] == 3.0
    assert metrics["mttr"]["overall_hours"] == 8.0
    assert metrics["mttr"]["by_severity"]["critical"] == {"avg_hours": 8.0, "count": 1}
    assert metrics["mtta"]["sample_size"] == 1

    # Notifications were published on the org bus for create / assign / status change.
    queue = subscribe_local(ctx["org_id"])
    second = await _create_incident(api_client, headers, title="Notify me", severity="low", category="other")
    await api_client.patch(f"/api/v1/incidents/{second['id']}", headers=headers, json={"status": "investigating"})
    received: list[str] = []
    while not queue.empty():
        received.append(queue.get_nowait()["type"])
    assert "incident.created" in received
    assert "incident.status_changed" in received

    # RBAC: only admins/owners can delete.
    assert (await api_client.delete(url, headers=auth_headers(analyst_token))).status_code == 403
    assert (await api_client.delete(url, headers=other["headers"])).status_code == 404

    # Cross-tenant reads/writes fail closed.
    assert (await api_client.get(url, headers=other["headers"])).status_code == 404
    assert (await api_client.patch(url, headers=other["headers"], json={"title": "hacked"})).status_code == 404
    assert (await api_client.get(f"{url}/timeline", headers=other["headers"])).status_code == 404
    assert (await api_client.post(f"{url}/comments", headers=other["headers"], json={"body": "x"})).status_code == 404
    other_list = (await api_client.get("/api/v1/incidents", headers=other["headers"])).json()
    assert other_list["total"] == 0

    # Cross-tenant assignee (member of another org only) is rejected.
    other_owner_id = other["user_id"]
    r = await api_client.post(
        "/api/v1/incidents",
        headers=headers,
        json={"title": "Cross assignee", "severity": "low", "category": "other", "assignee_id": other_owner_id},
    )
    assert r.status_code == 422

    deleted = await api_client.delete(url, headers=headers)
    assert deleted.status_code == 204
    assert (await api_client.get(url, headers=headers)).status_code == 404
    assert (await api_client.get("/api/v1/incidents", headers=headers)).json()["total"] == 1  # soft deleted hidden, "Notify me" remains

    # Audit entries exist for all mutations.
    audit = (await db_session.execute(select(AuditLog).where(AuditLog.organization_id == uuid.UUID(ctx["org_id"])))).scalars().all()
    incident_audits = [a for a in audit if a.resource_type == "incident"]
    assert any(a.action == "create" for a in incident_audits)
    assert any(a.action == "update" for a in incident_audits)
    assert any(a.action == "delete" for a in incident_audits)


@pytest.mark.asyncio
async def test_notifications_and_events_are_tenant_scoped(api_client: AsyncClient, db_session) -> None:
    a = await create_org_ctx(api_client, email="owner-p6d@example.com", organization_name="P6 Notify A")
    b = await create_org_ctx(api_client, email="owner-p6e@example.com", organization_name="P6 Notify B")
    qa = subscribe_local(a["org_id"])
    qb = subscribe_local(b["org_id"])
    await _create_incident(api_client, a["headers"], title="Only for A", severity="low", category="other")
    assert not qa.empty()
    assert qb.empty()
    assert qa.get_nowait()["organization_id"] == a["org_id"]
