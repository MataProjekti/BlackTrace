from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.events import CHANNELS, deliver_local, subscribe_local
from app.main import app
from app.models.alert import Alert, SimulatorRun
from app.models.asset import Asset
from app.models.enums import Severity
from app.models.incident import Incident
from app.models.security_event import SecurityEvent
from app.simulator.detection import (
    ALERT_CHAIN_MIN_ASSETS,
    LOGIN_FAILURE_THRESHOLD,
    LOGIN_FAILURE_WINDOW_SECONDS,
    evaluate_detections,
)
from app.simulator.engine import Scenario, get_scenario, load_scenarios, plan_events
from app.simulator.service import SimulatorService
from app.services.realtime_service import consume_ws_ticket, issue_ws_ticket_sync
from tests.conftest import add_member_token, auth_headers, create_org_ctx

REQUIRED_SCENARIOS = {
    "ransomware_outbreak",
    "phishing_campaign",
    "brute_force_ssh",
    "lateral_movement",
    "data_exfiltration",
    "zero_day_exploitation",
    "ddos_wave",
    "insider_privilege_abuse",
    "misconfiguration_drift",
}


def _plan_assets() -> list[dict]:
    return [
        {"id": "a1", "hostname": "web-01", "asset_type": "server", "criticality": "critical", "internet_facing": True, "environment": "prod"},
        {"id": "a2", "hostname": "web-02", "asset_type": "server", "criticality": "high", "internet_facing": True, "environment": "prod"},
        {"id": "a3", "hostname": "ws-01", "asset_type": "workstation", "criticality": "medium", "internet_facing": False, "environment": "corp"},
        {"id": "a4", "hostname": "ws-02", "asset_type": "workstation", "criticality": "low", "internet_facing": False, "environment": "corp"},
        {"id": "a5", "hostname": "db-01", "asset_type": "database", "criticality": "critical", "internet_facing": False, "environment": "prod"},
        {"id": "a6", "hostname": "ws-03", "asset_type": "workstation", "criticality": "medium", "internet_facing": False, "environment": "dev"},
    ]


def test_all_scenarios_load_and_use_documented_event_types() -> None:
    from app.models.enums import EventType

    scenarios = load_scenarios()
    assert REQUIRED_SCENARIOS <= set(scenarios)
    assert "ambient_noise" in scenarios
    valid_event_types = {e.value for e in EventType}
    for scenario in scenarios.values():
        assert scenario.stages, scenario.id
        for stage in scenario.stages:
            assert stage.event_type in valid_event_types, (scenario.id, stage.event_type)
            assert 0.0 <= stage.at <= 1.0
            assert stage.mitre_tactic and stage.mitre_tactic.startswith("TA")
    required_techniques = {s.mitre_technique for sc in scenarios.values() for s in sc.stages}
    assert {"T1110", "T1486", "T1059", "T1041"} <= required_techniques


def test_scenario_planner_is_deterministic_with_seed() -> None:
    scenario = get_scenario("ransomware_outbreak")
    assert scenario is not None
    assets = _plan_assets()
    plan_a, path_a = plan_events(scenario, assets, seed=42, duration_seconds=30, speed_multiplier=10)
    plan_b, path_b = plan_events(scenario, assets, seed=42, duration_seconds=30, speed_multiplier=10)
    assert [(e.stage, e.asset_id, e.offset_seconds, e.event_type) for e in plan_a] == [
        (e.stage, e.asset_id, e.offset_seconds, e.event_type) for e in plan_b
    ]
    assert path_a == path_b and path_a
    # Every planned event targets a recorded org asset and is labeled simulated.
    valid_ids = {a["id"] for a in assets}
    assert all(e.asset_id in valid_ids for e in plan_a)
    assert all(e.payload["simulated"] is True for e in plan_a)
    # 10x speed halves the real-time offset versus 1x.
    plan_slow, _ = plan_events(scenario, assets, seed=42, duration_seconds=30, speed_multiplier=1)
    assert plan_a[0].offset_seconds == pytest.approx(plan_slow[0].offset_seconds / 10)

    # Different seeds produce different target selections across a small sample.
    selections = {
        tuple(e.asset_id for e in plan_events(scenario, assets, seed=s, duration_seconds=30)[0])
        for s in range(8)
    }
    assert len(selections) > 1


def test_zero_day_scenario_prefers_kev_exposed_asset() -> None:
    scenario = get_scenario("zero_day_exploitation")
    assert scenario is not None
    assets = _plan_assets()
    plan, path = plan_events(
        scenario, assets, seed=1, duration_seconds=20, kev_findings_by_asset={"a5": "CVE-2022-9999"}
    )
    exploit_events = [e for e in plan if e.event_type == "vuln_exploit_attempt"]
    assert exploit_events
    assert all(e.asset_id == "a5" for e in exploit_events)
    assert all(e.payload.get("cve_id") == "CVE-2022-9999" and e.payload.get("is_kev") is True for e in exploit_events)
    assert path[0] == "a5"


def test_planner_never_targets_unknown_or_other_org_assets() -> None:
    scenario = get_scenario("brute_force_ssh")
    assert scenario is not None
    assets = _plan_assets()
    plan, _ = plan_events(scenario, assets, seed=7, duration_seconds=20)
    assert {e.asset_id for e in plan} <= {a["id"] for a in assets}
    # Empty organisation: no events, no invented targets.
    assert plan_events(scenario, [], seed=7, duration_seconds=20) == ([], [])


def test_detection_rule_constants_are_documented() -> None:
    assert LOGIN_FAILURE_THRESHOLD == 10
    assert LOGIN_FAILURE_WINDOW_SECONDS == 120
    assert ALERT_CHAIN_MIN_ASSETS == 3


async def _make_asset(client: AsyncClient, headers: dict, hostname: str, **extra) -> dict:
    payload = {"hostname": hostname, "asset_type": "server", "criticality": "high", "is_internet_facing": False}
    payload.update(extra)
    resp = await client.post("/api/v1/assets", headers=headers, json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def test_ransomware_outbreak_10x_end_to_end_and_ws_events(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p7@example.com", organization_name="Phase7 Org")
    headers = ctx["headers"]
    for name in ("ws-01", "ws-02", "srv-01", "db-01"):
        await _make_asset(api_client, headers, name)

    before = (await api_client.get("/api/v1/dashboard/overview", headers=headers)).json()
    queue = subscribe_local(ctx["org_id"])

    resp = await api_client.post(
        "/api/v1/simulator/runs",
        headers=headers,
        json={"scenario": "ransomware_outbreak", "speed_multiplier": 10, "duration_seconds": 10, "seed": 1337},
    )
    assert resp.status_code == 201, resp.text
    run = resp.json()
    assert run["status"] == "completed"
    assert run["is_simulated"] is True and run["source"] == "simulator"
    assert run["speed_multiplier"] == 10
    assert run["seed"] == 1337
    assert run["events_emitted"] > 0
    assert run["created_incidents"] >= 1
    assert run["attack_path"] and set(run["attack_path"]) <= {a["id"] for a in (await api_client.get("/api/v1/assets", headers=headers)).json()["items"]}

    org_id = uuid.UUID(ctx["org_id"])
    # Every simulator event row is labeled.
    events = (await db_session.execute(select(SecurityEvent).where(SecurityEvent.organization_id == org_id))).scalars().all()
    assert len(events) == run["events_emitted"]
    assert all(e.is_simulated is True and e.source == "simulator" for e in events)
    assert all(e.scenario_id == "ransomware_outbreak" for e in events)

    # Alert + auto incident exist and are labeled SIMULATED.
    alerts = (await db_session.execute(select(Alert).where(Alert.organization_id == org_id))).scalars().all()
    assert alerts and all(a.is_simulated is True and a.source == "simulator" for a in alerts)
    incidents = (await db_session.execute(select(Incident).where(Incident.organization_id == org_id))).scalars().all()
    sim_incidents = [i for i in incidents if i.is_simulated]
    assert sim_incidents and all(i.source == "simulator" for i in sim_incidents)
    assert any(i.title == "Ransomware outbreak suspected" for i in sim_incidents)
    detail = (await api_client.get(f"/api/v1/incidents/{sim_incidents[0].id}", headers=headers)).json()
    assert detail["is_simulated"] is True and detail["source"] == "simulator"
    assert "SIMULATED" in detail["timeline"][0]["message"]

    # Assets that saw high/critical events are marked degraded.
    asset_rows = (await db_session.execute(select(Asset).where(Asset.organization_id == org_id))).scalars().all()
    assert any((a.status.value if hasattr(a.status, "value") else str(a.status)) == "degraded" for a in asset_rows)

    # Score dropped because a real open critical simulated incident now counts (and is labeled).
    after = (await api_client.get("/api/v1/dashboard/overview", headers=headers)).json()
    assert after["score"] < before["score"]
    assert after["active_incidents"] >= 1
    assert after["top_tactics"] and all(t["is_simulated"] is True for t in after["top_tactics"])
    funnel = {f["stage"]: f["count"] for f in after["alert_funnel"]}
    assert funnel["raw_events"] == run["events_emitted"]
    assert funnel["alerts"] >= 1 and funnel["incidents"] >= 1
    overview_alerts = (await api_client.get("/api/v1/dashboard/alerts", headers=headers)).json()
    assert overview_alerts and all(a["is_simulated"] is True for a in overview_alerts)

    # WS bus received labeled events across channels.
    types: dict[str, list[dict]] = {}
    while not queue.empty():
        item = queue.get_nowait()
        types.setdefault(item["type"], []).append(item)
    for expected in ("simulator.attack_path", "event.created", "alert.created", "incident.created", "score.changed", "simulator.run_completed"):
        assert expected in types, types.keys()
    assert types["event.created"][0]["data"]["is_simulated"] is True
    assert types["alert.created"][0]["data"]["is_simulated"] is True
    assert types["simulator.attack_path"][0]["data"]["attack_path"] == run["attack_path"]

    # Runs are listed per org and never for another org.
    runs = (await api_client.get("/api/v1/simulator/runs", headers=headers)).json()
    assert [r["id"] for r in runs] == [run["id"]]
    other = await create_org_ctx(api_client, email="other-p7@example.com", organization_name="Other P7 Org")
    assert (await api_client.get("/api/v1/simulator/runs", headers=other["headers"])).json() == []


async def test_simulator_rbac_and_no_assets(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p7b@example.com", organization_name="Phase7 RBAC Org")
    headers = ctx["headers"]
    viewer_token = await add_member_token(api_client, db_session, ctx, email="viewer-p7@example.com", role="viewer")
    analyst_token = await add_member_token(api_client, db_session, ctx, email="analyst-p7@example.com", role="analyst")

    assert (await api_client.get("/api/v1/simulator/scenarios", headers=auth_headers(viewer_token))).status_code == 200
    denied = await api_client.post(
        "/api/v1/simulator/runs", headers=auth_headers(viewer_token), json={"scenario": "ambient_noise"}
    )
    assert denied.status_code == 403
    denied_reset = await api_client.delete("/api/v1/simulator/data", headers=auth_headers(analyst_token))
    assert denied_reset.status_code == 403
    denied_stop = await api_client.post(f"/api/v1/simulator/runs/{uuid.uuid4()}/stop", headers=auth_headers(viewer_token))
    assert denied_stop.status_code == 403

    # Analyst can run; an org without recorded assets gets zero events (never fabricates targets).
    res = await api_client.post(
        "/api/v1/simulator/runs", headers=auth_headers(analyst_token), json={"scenario": "ransomware_outbreak", "seed": 5}
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["status"] == "completed"
    assert body["events_emitted"] == 0
    assert body["created_incidents"] == 0
    assert body["attack_path"] == []
    scenarios = (await api_client.get("/api/v1/simulator/scenarios", headers=headers)).json()
    assert all(s["is_simulated"] is True for s in scenarios)
    assert (await api_client.post("/api/v1/simulator/runs", headers=headers, json={"scenario": "does_not_exist"})).status_code == 404


async def test_stop_run_and_cross_tenant(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p7c@example.com", organization_name="Phase7 Stop Org")
    other = await create_org_ctx(api_client, email="other-p7c@example.com", organization_name="Other P7 Stop Org")
    run = SimulatorRun(
        organization_id=uuid.UUID(ctx["org_id"]),
        scenario="ambient_noise",
        speed_multiplier=1,
        duration_seconds=60,
        seed=1,
        status="running",
        started_at=datetime.now(UTC),
        config={"attack_path": []},
    )
    db_session.add(run)
    await db_session.commit()
    cross = await api_client.post(f"/api/v1/simulator/runs/{run.id}/stop", headers=other["headers"])
    assert cross.status_code == 404
    stopped = await api_client.post(f"/api/v1/simulator/runs/{run.id}/stop", headers=ctx["headers"])
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopped"
    assert stopped.json()["finished_at"] is not None


async def test_detection_thresholds_and_alert_chain(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p7d@example.com", organization_name="Phase7 Detect Org")
    headers = ctx["headers"]
    org_id = uuid.UUID(ctx["org_id"])
    assets = [await _make_asset(api_client, headers, f"host-{i}") for i in range(3)]
    run = SimulatorRun(
        organization_id=org_id,
        scenario="test_chain",
        speed_multiplier=10,
        duration_seconds=10,
        seed=1,
        status="running",
        started_at=datetime.now(UTC),
        config={},
    )
    db_session.add(run)
    await db_session.commit()

    manual_scenario = Scenario(id="test_chain", name="Test", description="", duration_seconds=10, stages=(), auto_incident=None)
    now = datetime.now(UTC)

    def make_events(asset_id: str, count: int) -> list[SecurityEvent]:
        out = []
        for i in range(count):
            ev = SecurityEvent(
                organization_id=org_id,
                asset_id=uuid.UUID(asset_id),
                is_simulated=True,
                source="simulator",
                scenario_id="test_chain",
                run_id=run.id,
                event_type="login_failure_burst",
                severity=Severity.medium,
                mitre_tactic="TA0006",
                payload={"simulated": True},
                occurred_at=now + timedelta(seconds=i),
            )
            db_session.add(ev)
            out.append(ev)
        return out

    # 9 failures on one asset: below threshold -> no alert.
    events = make_events(assets[0]["id"], 9)
    await db_session.flush()
    result = await evaluate_detections(db_session, organization_id=org_id, run_id=run.id, scenario=manual_scenario, new_events=events, now=now)
    await db_session.commit()
    assert result["alerts_created"] == 0

    # One more failure (10 total, within 120s) -> alert for that asset.
    extra = make_events(assets[0]["id"], 1)
    await db_session.flush()
    result = await evaluate_detections(db_session, organization_id=org_id, run_id=run.id, scenario=manual_scenario, new_events=extra, now=now)
    await db_session.commit()
    assert result["alerts_created"] == 1
    # Re-evaluating does not duplicate the alert.
    dup = make_events(assets[0]["id"], 1)
    await db_session.flush()
    again = await evaluate_detections(db_session, organization_id=org_id, run_id=run.id, scenario=manual_scenario, new_events=dup, now=now)
    await db_session.commit()
    assert again["alerts_created"] == 0

    alert = (await db_session.execute(select(Alert).where(Alert.organization_id == org_id))).scalars().first()
    assert alert is not None and alert.rule == "brute_force_threshold"
    assert alert.is_simulated is True and alert.source == "simulator" and alert.severity.value == "high"
    assert alert.title == "Brute-force attempt detected on host-0"

    # Events older than the 120s window do not count together.
    stale_now = now + timedelta(seconds=LOGIN_FAILURE_WINDOW_SECONDS + 5)
    old_events = []
    for i in range(LOGIN_FAILURE_THRESHOLD):
        ev = SecurityEvent(
            organization_id=org_id,
            asset_id=uuid.UUID(assets[1]["id"]),
            is_simulated=True,
            source="simulator",
            scenario_id="test_chain",
            run_id=run.id,
            event_type="login_failure_burst",
            severity=Severity.medium,
            payload={},
            occurred_at=now - timedelta(minutes=10) + timedelta(seconds=i),
        )
        db_session.add(ev)
        old_events.append(ev)
    await db_session.flush()
    fresh_events = []
    for i in range(LOGIN_FAILURE_THRESHOLD):
        ev = SecurityEvent(
            organization_id=org_id,
            asset_id=uuid.UUID(assets[1]["id"]),
            is_simulated=True,
            source="simulator",
            scenario_id="test_chain",
            run_id=run.id,
            event_type="login_failure_burst",
            severity=Severity.medium,
            payload={},
            occurred_at=stale_now - timedelta(seconds=i),
        )
        db_session.add(ev)
        fresh_events.append(ev)
    await db_session.flush()
    spaced = await evaluate_detections(db_session, organization_id=org_id, run_id=run.id, scenario=manual_scenario, new_events=old_events + fresh_events, now=stale_now)
    await db_session.commit()
    # The combined list spans >120s between oldest and newest, but 10 fresh events are inside one window => alerted once.
    assert spaced["alerts_created"] == 1

    # Alerts across 3 distinct assets in one run -> auto incident "Lateral movement suspected".
    for idx in (1, 2):
        more = make_events(assets[idx]["id"], LOGIN_FAILURE_THRESHOLD)
        await db_session.flush()
        res = await evaluate_detections(db_session, organization_id=org_id, run_id=run.id, scenario=manual_scenario, new_events=more, now=now)
        await db_session.commit()
    incidents = (await db_session.execute(select(Incident).where(Incident.organization_id == org_id))).scalars().all()
    lateral = [i for i in incidents if i.title == "Lateral movement suspected"]
    assert len(lateral) == 1
    assert lateral[0].is_simulated is True and lateral[0].source == "simulator"
    assert lateral[0].severity.value == "critical"
    # All alerts for the run are linked to the chain incident.
    linked = (await db_session.execute(select(func.count()).select_from(Alert).where(Alert.run_id == run.id, Alert.incident_id.is_not(None)))).scalar_one()
    assert linked >= 3


async def test_reset_deletes_only_simulated_data_for_the_org(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p7e@example.com", organization_name="Phase7 Reset Org")
    headers = ctx["headers"]
    other = await create_org_ctx(api_client, email="other-p7e@example.com", organization_name="Other P7 Reset Org")
    await _make_asset(api_client, headers, "ws-01", asset_type="workstation")
    await _make_asset(api_client, headers, "ws-02", asset_type="workstation")
    await _make_asset(api_client, other["headers"], "other-ws", asset_type="workstation")

    # Manual (real) incident that must survive the reset.
    manual = await api_client.post(
        "/api/v1/incidents", headers=headers, json={"title": "Real incident", "severity": "medium", "category": "other"}
    )
    assert manual.status_code == 201

    sim = await api_client.post(
        "/api/v1/simulator/runs", headers=headers, json={"scenario": "ransomware_outbreak", "seed": 99, "speed_multiplier": 10}
    )
    assert sim.status_code == 201 and sim.json()["events_emitted"] > 0
    sim_other = await api_client.post(
        "/api/v1/simulator/runs", headers=other["headers"], json={"scenario": "ransomware_outbreak", "seed": 99, "speed_multiplier": 10}
    )
    assert sim_other.status_code == 201 and sim_other.json()["events_emitted"] > 0

    org_id = uuid.UUID(ctx["org_id"])
    before_events = (await db_session.execute(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.organization_id == org_id))).scalar_one()
    assert before_events > 0

    reset = await api_client.delete("/api/v1/simulator/data", headers=headers)
    assert reset.status_code == 200, reset.text
    body = reset.json()
    assert body["simulated_data_removed"] is True
    assert body["deleted_incidents"] >= 1
    assert body["restored_assets"] >= 1

    # Simulated data for this org is gone.
    assert (await db_session.execute(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.organization_id == org_id))).scalar_one() == 0
    assert (await db_session.execute(select(func.count()).select_from(Alert).where(Alert.organization_id == org_id))).scalar_one() == 0
    assert (await db_session.execute(select(func.count()).select_from(SimulatorRun).where(SimulatorRun.organization_id == org_id))).scalar_one() == 0
    remaining_incidents = (await db_session.execute(select(Incident).where(Incident.organization_id == org_id))).scalars().all()
    assert [i.title for i in remaining_incidents] == ["Real incident"]
    assets = (await db_session.execute(select(Asset).where(Asset.organization_id == org_id))).scalars().all()
    assert all((a.status.value if hasattr(a.status, "value") else str(a.status)) == "active" for a in assets)

    # Other org's simulated data is untouched.
    other_id = uuid.UUID(other["org_id"])
    assert (await db_session.execute(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.organization_id == other_id))).scalar_one() > 0
    assert (await db_session.execute(select(func.count()).select_from(Incident).where(Incident.organization_id == other_id, Incident.is_simulated.is_(True)))).scalar_one() >= 1


async def test_ws_ticket_lifecycle_and_http_endpoint(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="owner-p7f@example.com", organization_name="Phase7 WS Org")
    resp = await api_client.post("/api/v1/ws/ticket", headers=ctx["headers"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["ticket"] and body["expires_in"] > 0
    record = await consume_ws_ticket(body["ticket"])
    assert record is not None and record["organization_id"] == ctx["org_id"]
    assert await consume_ws_ticket(body["ticket"]) is None  # single use
    assert await consume_ws_ticket("not-a-ticket") is None

    issued = issue_ws_ticket_sync(user_id=ctx["user_id"], organization_id=ctx["org_id"], role="viewer", ttl_seconds=5)
    from app.services import realtime_service

    realtime_service._memory_tickets[issued["ticket"]]["exp"] = time.time() - 1
    assert await consume_ws_ticket(issued["ticket"]) is None  # expired

    assert (await api_client.post("/api/v1/ws/ticket")).status_code == 401
    assert CHANNELS == ("alerts", "incidents", "assets", "score", "sync", "events")


def test_ws_rejects_bad_ticket_and_delivers_only_own_org() -> None:
    client = TestClient(app)
    with client.websocket_connect("/api/v1/ws?ticket=invalid-ticket") as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401

    org_a = str(uuid.uuid4())
    org_b = str(uuid.uuid4())
    ticket_a = issue_ws_ticket_sync(user_id=str(uuid.uuid4()), organization_id=org_a, role="analyst")["ticket"]
    with client.websocket_connect(f"/api/v1/ws?ticket={ticket_a}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"
        assert hello["organization_id"] == org_a
        assert set(hello["channels"]) == set(CHANNELS)
        # Ticket is burned on use.
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/api/v1/ws?ticket={ticket_a}") as ws2:
                ws2.receive_json()

        # Events for org B must never be delivered to org A's connection.
        deliver_local(org_b, {"channel": "alerts", "type": "alert.created", "organization_id": org_b, "data": {"is_simulated": True}})
        deliver_local(org_a, {"channel": "alerts", "type": "alert.created", "organization_id": org_a, "data": {"is_simulated": True, "marker": "for-a"}})
        msg = ws.receive_json()
        assert msg["organization_id"] == org_a
        assert msg["data"]["marker"] == "for-a"

        # Client can ping and change channel subscriptions.
        ws.send_json({"action": "ping"})
        pong = ws.receive_json()
        assert pong["type"] == "pong"
        ws.send_json({"action": "subscribe", "channels": ["score"]})
        sub = ws.receive_json()
        assert sub["type"] == "subscribed" and sub["channels"] == ["score"]
        deliver_local(org_a, {"channel": "alerts", "type": "alert.created", "organization_id": org_a, "data": {"marker": "filtered"}})
        deliver_local(org_a, {"channel": "score", "type": "score.changed", "organization_id": org_a, "data": {"score": 88.0}})
        only_score = ws.receive_json()
        assert only_score["channel"] == "score"
        assert only_score["data"]["score"] == 88.0


async def test_simulator_inline_dispatch_respects_org_boundary(api_client: AsyncClient, db_session) -> None:
    """Simulator service never touches assets outside the caller's organization."""
    a = await create_org_ctx(api_client, email="owner-p7g@example.com", organization_name="P7 Scope A")
    b = await create_org_ctx(api_client, email="owner-p7g2@example.com", organization_name="P7 Scope B")
    asset_b = await _make_asset(api_client, b["headers"], "b-secret")
    await _make_asset(api_client, a["headers"], "a-own", asset_type="workstation")
    res = await api_client.post(
        "/api/v1/simulator/runs", headers=a["headers"], json={"scenario": "ransomware_outbreak", "seed": 3, "speed_multiplier": 10}
    )
    assert res.status_code == 201
    run = res.json()
    assert asset_b["id"] not in run["attack_path"]
    events = (await db_session.execute(select(SecurityEvent).where(SecurityEvent.organization_id == uuid.UUID(a["org_id"])))).scalars().all()
    assert events and all(str(e.asset_id) != asset_b["id"] for e in events)
    _ = SimulatorService
