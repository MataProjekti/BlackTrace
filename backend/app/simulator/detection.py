"""Documented simulator detection rules.

Rules (code is the source of truth; docs/DETECTION_RULES.md mirrors them):
  R1 brute_force_threshold: 10 or more `login_failure_burst` events on one asset
     within 120 seconds -> alert "Brute-force attempt detected" (severity high).
  R2 alert_chain: alerts across 3 or more distinct assets during one simulator run
     -> auto-create incident "Lateral movement suspected" (severity critical).
  R3 scenario_auto_incident: if the scenario defines `auto_incident`, create it once
     per run and link the affected recorded assets.

All artifacts produced here are labeled is_simulated=true and source='simulator'.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import publish_event
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.enums import (
    AlertStatus,
    AssetStatus,
    IncidentCategory,
    IncidentEventType,
    IncidentStatus,
    Severity,
)
from app.models.incident import Incident
from app.models.incident_asset import IncidentAsset
from app.models.incident_event import IncidentEvent
from app.models.security_event import SecurityEvent
from app.repositories.asset_repository import AssetRepository
from app.simulator.engine import Scenario

LOGIN_FAILURE_THRESHOLD = 10
LOGIN_FAILURE_WINDOW_SECONDS = 120
ALERT_CHAIN_MIN_ASSETS = 3
LATERAL_INCIDENT_TITLE = "Lateral movement suspected"


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def _alert_dict(alert: Alert) -> dict[str, Any]:
    return {
        "id": str(alert.id),
        "title": alert.title,
        "description": alert.description,
        "rule": alert.rule,
        "severity": _val(alert.severity),
        "status": _val(alert.status),
        "asset_id": str(alert.asset_id) if alert.asset_id else None,
        "incident_id": str(alert.incident_id) if alert.incident_id else None,
        "mitre_tactic": alert.mitre_tactic,
        "is_simulated": alert.is_simulated,
        "source": alert.source,
        "scenario_id": alert.scenario_id,
        "triggered_at": alert.triggered_at.isoformat() if alert.triggered_at else None,
    }


def _incident_dict(incident: Incident) -> dict[str, Any]:
    return {
        "id": str(incident.id),
        "title": incident.title,
        "description": incident.description,
        "severity": _val(incident.severity),
        "category": _val(incident.category),
        "status": _val(incident.status),
        "detected_at": incident.detected_at.isoformat() if incident.detected_at else None,
        "is_simulated": incident.is_simulated,
        "source": incident.source,
    }


async def _create_incident(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    title: str,
    description: str,
    category: str,
    severity: str,
    mitre_tactics: list[str],
    now: datetime,
    run_id: uuid.UUID,
    scenario_id: str,
    asset_ids: list[uuid.UUID],
) -> Incident:
    incident = Incident(
        organization_id=organization_id,
        title=title,
        description=description,
        severity=Severity(severity),
        category=IncidentCategory(category),
        status=IncidentStatus.open,
        detected_at=now,
        mitre_tactics=mitre_tactics,
        is_simulated=True,
        source="simulator",
    )
    session.add(incident)
    await session.flush()
    seen: set[uuid.UUID] = set()
    for asset_id in asset_ids:
        if asset_id in seen:
            continue
        seen.add(asset_id)
        session.add(IncidentAsset(organization_id=organization_id, incident_id=incident.id, asset_id=asset_id))
    session.add(
        IncidentEvent(
            organization_id=organization_id,
            incident_id=incident.id,
            event_type=IncidentEventType.created.value,
            severity=Severity(severity),
            message=f"SIMULATED incident auto-created by simulator ({scenario_id})",
            payload={"run_id": str(run_id), "scenario_id": scenario_id, "is_simulated": True},
            occurred_at=now,
        )
    )
    await session.flush()
    return incident


async def evaluate_detections(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    run_id: uuid.UUID,
    scenario: Scenario,
    new_events: list[SecurityEvent],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Apply R1-R3 and asset degradation for events emitted in one simulator batch."""
    now = now or datetime.now(UTC)
    alerts_created: list[Alert] = []
    incidents_created: list[Incident] = []
    degraded_assets: list[Asset] = []

    existing_alerts = list(
        (
            await session.execute(
                select(Alert).where(Alert.organization_id == organization_id, Alert.run_id == run_id)
            )
        )
        .scalars()
        .all()
    )
    existing_keys = {(a.rule, a.asset_id) for a in existing_alerts}
    events_by_asset: dict[uuid.UUID | None, list[SecurityEvent]] = {}
    hostname_by_asset: dict[uuid.UUID, str] = {}
    for ev in new_events:
        events_by_asset.setdefault(ev.asset_id, []).append(ev)
    if events_by_asset:
        asset_rows = list(
            (
                await session.execute(
                    select(Asset).where(
                        Asset.organization_id == organization_id,
                        Asset.id.in_([aid for aid in events_by_asset if aid is not None]),
                    )
                )
            )
            .scalars()
            .all()
        )
        hostname_by_asset = {a.id: a.hostname for a in asset_rows}

    # R1: brute force threshold. Count login_failure_burst events for the asset within the
    # same simulator run that fall inside any rolling 120-second window ending at the newest event.
    def _aware(dt: datetime) -> datetime:
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)

    login_assets = {
        e.asset_id
        for e in new_events
        if e.event_type == "login_failure_burst" and e.asset_id is not None
    }
    window_seconds = LOGIN_FAILURE_WINDOW_SECONDS
    for asset_id in sorted(login_assets, key=str):
        assert asset_id is not None
        all_login = list(
            (
                await session.execute(
                    select(SecurityEvent).where(
                        SecurityEvent.organization_id == organization_id,
                        SecurityEvent.asset_id == asset_id,
                        SecurityEvent.run_id == run_id,
                        SecurityEvent.event_type == "login_failure_burst",
                    )
                )
            )
            .scalars()
            .all()
        )
        seen_ids = {e.id for e in all_login}
        for ev in events_by_asset.get(asset_id, []):
            if ev.event_type == "login_failure_burst" and ev.id not in seen_ids:
                all_login.append(ev)
        if len(all_login) < LOGIN_FAILURE_THRESHOLD:
            continue
        ordered = sorted(all_login, key=lambda e: _aware(e.occurred_at))
        max_in_window = 0
        left = 0
        for right, ev in enumerate(ordered):
            while (_aware(ev.occurred_at) - _aware(ordered[left].occurred_at)).total_seconds() > window_seconds:
                left += 1
            max_in_window = max(max_in_window, right - left + 1)
        if max_in_window < LOGIN_FAILURE_THRESHOLD:
            continue
        key = ("brute_force_threshold", asset_id)
        if key in existing_keys:
            continue
        window_events = ordered[-max_in_window:]
        hostname = hostname_by_asset.get(asset_id, "unknown asset")
        alert = Alert(
            organization_id=organization_id,
            asset_id=asset_id,
            run_id=run_id,
            title=f"Brute-force attempt detected on {hostname}",
            description=(
                f"{len(window_events)} login_failure_burst events within "
                f"{LOGIN_FAILURE_WINDOW_SECONDS}s (threshold {LOGIN_FAILURE_THRESHOLD}). SIMULATED."
            ),
            rule="brute_force_threshold",
            severity=Severity.high,
            status=AlertStatus.open,
            is_simulated=True,
            source="simulator",
            scenario_id=scenario.id,
            mitre_tactic="TA0006",
            details={"count": len(window_events), "window_seconds": LOGIN_FAILURE_WINDOW_SECONDS, "simulated": True},
            triggered_at=now,
        )
        session.add(alert)
        await session.flush()
        existing_keys.add(key)
        alerts_created.append(alert)

    await session.flush()

    # R2: alert chain across >= 3 distinct assets in this run.
    run_alerts = list(
        (
            await session.execute(select(Alert).where(Alert.organization_id == organization_id, Alert.run_id == run_id))
        )
        .scalars()
        .all()
    )
    chain_assets = sorted({a.asset_id for a in run_alerts if a.asset_id is not None}, key=str)
    chain_incident: Incident | None = None
    if len(chain_assets) >= ALERT_CHAIN_MIN_ASSETS:
        existing_lateral = (
            await session.execute(
                select(Incident).where(
                    Incident.organization_id == organization_id,
                    Incident.is_simulated.is_(True),
                    Incident.title == LATERAL_INCIDENT_TITLE,
                    Incident.detected_at >= now - timedelta(minutes=30),
                )
            )
        ).scalars().first()
        if existing_lateral is None:
            chain_incident = await _create_incident(
                session,
                organization_id=organization_id,
                title=LATERAL_INCIDENT_TITLE,
                description=(
                    f"Detection rule alert_chain: alerts on {len(chain_assets)} distinct assets during one simulated run. SIMULATED."
                ),
                category="unauthorized_access",
                severity="critical",
                mitre_tactics=["TA0008"],
                now=now,
                run_id=run_id,
                scenario_id=scenario.id,
                asset_ids=chain_assets,
            )
            incidents_created.append(chain_incident)
            for alert in run_alerts:
                alert.incident_id = chain_incident.id

    # R3: scenario-defined auto incident.
    if scenario.auto_incident is not None:
        existing_auto = (
            await session.execute(
                select(Incident).where(
                    Incident.organization_id == organization_id,
                    Incident.is_simulated.is_(True),
                    Incident.title == scenario.auto_incident.title,
                    Incident.detected_at >= now - timedelta(minutes=30),
                )
            )
        ).scalars().first()
        if existing_auto is None:
            event_assets = sorted({e.asset_id for e in new_events if e.asset_id is not None}, key=str)
            if not event_assets:
                event_assets = chain_assets
            auto_incident = await _create_incident(
                session,
                organization_id=organization_id,
                title=scenario.auto_incident.title,
                description=(
                    f"Scenario {scenario.id}: {scenario.description} (SIMULATED — generated against recorded assets only)."
                ),
                category=scenario.auto_incident.category,
                severity=scenario.auto_incident.severity,
                mitre_tactics=sorted({e.mitre_tactic for e in new_events if e.mitre_tactic}),
                now=now,
                run_id=run_id,
                scenario_id=scenario.id,
                asset_ids=event_assets,
            )
            incidents_created.append(auto_incident)
            if chain_incident is None:
                for alert in run_alerts:
                    if alert.incident_id is None:
                        alert.incident_id = auto_incident.id

    # Asset degradation for high/critical simulated events.
    repo = AssetRepository(session, organization_id)
    severe_assets = {
        e.asset_id
        for e in new_events
        if e.asset_id is not None and _val(e.severity) in {"critical", "high"}
    }
    for asset_id in severe_assets:
        asset = await repo.get_active(asset_id)
        if asset is None:
            continue
        if _val(asset.status) in {"active", "inactive"}:
            before = _val(asset.status)
            asset.status = AssetStatus.degraded
            session.add(asset)
            repo.add_change(
                asset_id=asset.id,
                change_type="simulated_status_change",
                changed_by=None,
                changes={"from": before, "to": "degraded", "run_id": str(run_id), "is_simulated": True},
            )
            degraded_assets.append(asset)

    await session.flush()

    for alert in alerts_created:
        await publish_event(
            organization_id, "alerts", "alert.created", _alert_dict(alert)
        )
    for incident in incidents_created:
        await publish_event(
            organization_id, "incidents", "incident.created", _incident_dict(incident)
        )
    for asset in degraded_assets:
        await publish_event(
            organization_id,
            "assets",
            "asset.status_changed",
            {
                "id": str(asset.id),
                "hostname": asset.hostname,
                "status": _val(asset.status),
                "is_simulated": True,
                "reason": "simulator",
            },
        )

    return {
        "alerts_created": len(alerts_created),
        "incidents_created": len(incidents_created),
        "incident_ids": [str(i.id) for i in incidents_created],
        "degraded_asset_ids": [str(a.id) for a in degraded_assets],
    }
