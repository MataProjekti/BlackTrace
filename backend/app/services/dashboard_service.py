"""Dashboard overview + Security Score snapshots (Phase 5)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.asset_vulnerability import AssetVulnerability
from app.models.cve import Cve
from app.models.incident import Incident
from app.models.incident_asset import IncidentAsset
from app.models.incident_event import IncidentEvent
from app.models.lab import SimulationSession
from app.models.sync_run import SyncRun
from app.models.score_snapshot import ConfigFinding, SecurityScoreSnapshot
from app.models.security_event import SecurityEvent
from app.repositories.asset_repository import AssetRepository
from app.services.authz import Principal, authorize
from app.services.priority import is_sla_overdue
from app.services.scoring import ConfigFindingInput, FindingInput, IncidentInput, ScoreInput, compute_security_score

RANGE_DELTAS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
}

OPEN_STATUSES = {"needs_review", "new", "reviewed"}
ACTIVE_INCIDENT_STATUSES = {"open", "investigating", "contained"}
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


@dataclass(frozen=True)
class RangeWindow:
    key: str
    start: datetime
    end: datetime


def parse_range(range_key: str | None, from_: datetime | None, to: datetime | None, *, now: datetime | None = None) -> RangeWindow:
    now = now or datetime.now(UTC)
    key = (range_key or "30d").lower()
    if key == "custom":
        if from_ is None or to is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="custom range requires 'from' and 'to'"
            )
        start, end = from_, to
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
        if end <= start:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="'to' must be after 'from'")
        return RangeWindow("custom", start, end)
    if key not in RANGE_DELTAS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="range must be one of 24h, 7d, 30d, 90d, custom",
        )
    return RangeWindow(key, now - RANGE_DELTAS[key], now)


def _avg_hours(values: list[float]) -> float | None:
    if not values:
        return None
    return round(sum(values) / len(values), 2)


def _hours_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return max(0.0, (end - start).total_seconds() / 3600.0)


async def _collect_org_state(session: AsyncSession, organization_id: uuid.UUID, now: datetime) -> dict[str, Any]:
    asset_repo = AssetRepository(session, organization_id)
    assets = await asset_repo.list_all_active()
    assets_by_id = {a.id: a for a in assets}

    rows = list(
        (
            await session.execute(
                select(AssetVulnerability, Cve)
                .join(Cve, Cve.id == AssetVulnerability.cve_id)
                .where(AssetVulnerability.organization_id == organization_id)
            )
        ).all()
    )
    incidents = list(
        (
            await session.execute(
                select(Incident).where(Incident.organization_id == organization_id, Incident.is_deleted.is_(False))
            )
        )
        .scalars()
        .all()
    )
    config_findings = await asset_repo.list_config_findings()

    finding_inputs: list[FindingInput] = []
    severity_counters = {s: 0 for s in SEVERITIES}
    remediation_counts = {"needs_review": 0, "new": 0, "reviewed": 0, "accepted": 0, "remediated": 0}
    open_count = 0
    kev_open = 0
    sla_tracked = 0
    sla_overdue = 0
    for finding, cve in rows:
        f_status = _val(finding.status)
        remediation_counts[f_status] = remediation_counts.get(f_status, 0) + 1
        asset = assets_by_id.get(finding.asset_id)
        criticality = _val(asset.criticality) if asset else "medium"
        internet = bool(asset.is_internet_facing) if asset else False
        overdue = is_sla_overdue(f_status, finding.sla_due_at, now, finding.accepted_until)
        if f_status in OPEN_STATUSES:
            open_count += 1
            severity_counters[_val(cve.severity)] = severity_counters.get(_val(cve.severity), 0) + 1
            if cve.is_kev:
                kev_open += 1
            if finding.sla_due_at is not None:
                sla_tracked += 1
                if overdue:
                    sla_overdue += 1
        finding_inputs.append(
            FindingInput(
                severity=_val(cve.severity),
                asset_criticality=criticality,
                internet_facing=internet,
                is_kev=bool(cve.is_kev),
                sla_overdue=overdue,
                status=f_status,
            )
        )

    score_result = compute_security_score(
        ScoreInput(
            findings=finding_inputs,
            incidents=[IncidentInput(severity=_val(i.severity), status=_val(i.status)) for i in incidents],
            config_findings=[ConfigFindingInput(severity=_val(c.severity), status=_val(c.status)) for c in config_findings],
        )
    )
    return {
        "assets": assets,
        "assets_by_id": assets_by_id,
        "findings": rows,
        "incidents": incidents,
        "config_findings": config_findings,
        "score_result": score_result,
        "severity_counters": severity_counters,
        "remediation_counts": remediation_counts,
        "open_count": open_count,
        "kev_open": kev_open,
        "sla_tracked": sla_tracked,
        "sla_overdue": sla_overdue,
    }


def _top_risky_assets(state: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    assets_by_id: dict[uuid.UUID, Asset] = state["assets_by_id"]
    per_asset: dict[uuid.UUID, dict[str, Any]] = {}

    def entry_for(asset_id: uuid.UUID) -> dict[str, Any]:
        data = per_asset.setdefault(
            asset_id,
            {"priority_sum": 0.0, "open": 0, "critical": 0, "kev": 0, "config_open": 0, "incidents": 0, "overdue": 0},
        )
        return data

    for finding, cve in state["findings"]:
        if finding.asset_id not in assets_by_id:
            continue
        if _val(finding.status) not in OPEN_STATUSES:
            continue
        e = entry_for(finding.asset_id)
        e["open"] += 1
        e["priority_sum"] += float(finding.priority_score or 0.0)
        if _val(cve.severity) == "critical":
            e["critical"] += 1
        if cve.is_kev:
            e["kev"] += 1
        if is_sla_overdue(_val(finding.status), finding.sla_due_at, now, finding.accepted_until):
            e["overdue"] += 1
    for cf in state["config_findings"]:
        if cf.asset_id in assets_by_id and _val(cf.status) == "open":
            entry_for(cf.asset_id)["config_open"] += 1
    for inc in state["incidents"]:
        if _val(inc.status) not in ACTIVE_INCIDENT_STATUSES:
            continue
        # linked assets are loaded lazily below by caller; handled via state["incident_assets"]
        for asset_id in state.get("incident_assets", {}).get(inc.id, []):
            if asset_id in assets_by_id:
                entry_for(asset_id)["incidents"] += 1

    result: list[dict[str, Any]] = []
    for asset_id, e in per_asset.items():
        asset = assets_by_id[asset_id]
        reasons: list[str] = []
        if e["open"]:
            reasons.append(f"{e['open']} open finding(s)" + (f", {e['critical']} critical" if e["critical"] else ""))
        if e["kev"]:
            reasons.append(f"{e['kev']} KEV-listed finding(s)")
        if e["overdue"]:
            reasons.append(f"{e['overdue']} finding(s) past SLA")
        if asset.is_internet_facing:
            reasons.append("Internet-facing asset")
        if e["incidents"]:
            reasons.append(f"{e['incidents']} active incident(s) linked")
        if e["config_open"]:
            reasons.append(f"{e['config_open']} open configuration finding(s)")
        if not reasons:
            continue
        risk = e["priority_sum"] + 25.0 * e["incidents"] + (10.0 if asset.is_internet_facing else 0.0) + 5.0 * e["config_open"]
        result.append(
            {
                "asset_id": str(asset.id),
                "hostname": asset.hostname,
                "asset_type": asset.asset_type,
                "criticality": _val(asset.criticality),
                "status": _val(asset.status),
                "is_internet_facing": asset.is_internet_facing,
                "risk_score": round(risk, 1),
                "open_findings": e["open"],
                "kev_findings": e["kev"],
                "reasons": reasons,
            }
        )
    result.sort(key=lambda r: (-r["risk_score"], r["hostname"]))
    return result[:10]


def _compute_metrics(incidents: list[Incident], events: list[IncidentEvent]) -> dict[str, Any]:
    investigating_at: dict[uuid.UUID, datetime] = {}
    sorted_events = sorted(events, key=lambda e: e.occurred_at if e.occurred_at.tzinfo else e.occurred_at.replace(tzinfo=UTC))
    for ev in sorted_events:
        payload = ev.payload or {}
        if ev.event_type == "status_changed" and payload.get("to") == "investigating":
            investigating_at.setdefault(ev.incident_id, ev.occurred_at if ev.occurred_at.tzinfo else ev.occurred_at.replace(tzinfo=UTC))

    def build(values_by_sev: dict[str, list[float]]) -> dict[str, Any]:
        all_values = [v for vals in values_by_sev.values() for v in vals]
        return {
            "overall_hours": _avg_hours(all_values),
            "sample_size": len(all_values),
            "by_severity": {
                sev: {"avg_hours": _avg_hours(vals), "count": len(vals)}
                for sev, vals in sorted(values_by_sev.items())
                if vals
            },
        }

    mtta: dict[str, list[float]] = {}
    mttc: dict[str, list[float]] = {}
    mttr: dict[str, list[float]] = {}
    for inc in incidents:
        sev = _val(inc.severity)
        ack = investigating_at.get(inc.id) or inc.contained_at or inc.resolved_at
        ack_hours = _hours_between(inc.detected_at, ack)
        if ack_hours is not None:
            mtta.setdefault(sev, []).append(ack_hours)
        contained_hours = _hours_between(inc.detected_at, inc.contained_at)
        if contained_hours is not None:
            mttc.setdefault(sev, []).append(contained_hours)
        resolved_hours = _hours_between(inc.detected_at, inc.resolved_at)
        if resolved_hours is not None:
            mttr.setdefault(sev, []).append(resolved_hours)
    return {"mtta": build(mtta), "mttc": build(mttc), "mttr": build(mttr)}


def _snapshot_point(snapshot: SecurityScoreSnapshot) -> dict[str, Any]:
    counters = snapshot.counters or {}
    return {
        "date": snapshot.snapshot_date.isoformat(),
        "score": snapshot.score,
        "critical": counters.get("critical", 0),
        "high": counters.get("high", 0),
        "medium": counters.get("medium", 0),
        "low": counters.get("low", 0),
        "open": counters.get("open", 0),
        "kev": counters.get("kev", 0),
        "overdue": counters.get("overdue", 0),
    }


class DashboardService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def overview(
        self,
        principal: Principal,
        *,
        range_key: str | None = None,
        from_: datetime | None = None,
        to: datetime | None = None,
    ) -> dict[str, Any]:
        authorize(principal, "dashboard:read")
        now = datetime.now(UTC)
        window = parse_range(range_key, from_, to, now=now)
        org_id = principal.organization_id

        state = await _collect_org_state(self.session, org_id, now)
        asset_ids = [a.id for a in state["assets"]]

        # Active incident -> linked assets map (tenant filtered).
        incident_ids = [i.id for i in state["incidents"]]
        state["incident_assets"] = {}
        if incident_ids:
            links = list(
                (
                    await self.session.execute(
                        select(IncidentAsset).where(
                            IncidentAsset.organization_id == org_id, IncidentAsset.incident_id.in_(incident_ids)
                        )
                    )
                )
                .scalars()
                .all()
            )
            for link in links:
                state["incident_assets"].setdefault(link.incident_id, []).append(link.asset_id)

        incidents_in_range = [
            i
            for i in state["incidents"]
            if (i.detected_at if i.detected_at.tzinfo else i.detected_at.replace(tzinfo=UTC)) >= window.start
            and (i.detected_at if i.detected_at.tzinfo else i.detected_at.replace(tzinfo=UTC)) <= window.end
        ]
        range_incident_ids = [i.id for i in incidents_in_range]
        range_events: list[IncidentEvent] = []
        if range_incident_ids:
            range_events = list(
                (
                    await self.session.execute(
                        select(IncidentEvent).where(
                            IncidentEvent.organization_id == org_id, IncidentEvent.incident_id.in_(range_incident_ids)
                        )
                    )
                )
                .scalars()
                .all()
            )
        metrics = _compute_metrics(incidents_in_range, range_events)

        snapshots = list(
            (
                await self.session.execute(
                    select(SecurityScoreSnapshot)
                    .where(
                        SecurityScoreSnapshot.organization_id == org_id,
                        SecurityScoreSnapshot.snapshot_date >= window.start.date(),
                        SecurityScoreSnapshot.snapshot_date <= window.end.date(),
                    )
                    .order_by(SecurityScoreSnapshot.snapshot_date.asc())
                )
            )
            .scalars()
            .all()
        )

        raw_events = int(
            (
                await self.session.execute(
                    select(func.count())
                    .select_from(SecurityEvent)
                    .where(
                        SecurityEvent.organization_id == org_id,
                        SecurityEvent.occurred_at >= window.start,
                        SecurityEvent.occurred_at <= window.end,
                    )
                )
            ).scalar_one()
            or 0
        )
        alert_rows = list(
            (
                await self.session.execute(
                    select(Alert)
                    .where(
                        Alert.organization_id == org_id,
                        Alert.triggered_at >= window.start,
                        Alert.triggered_at <= window.end,
                    )
                    .order_by(Alert.triggered_at.desc())
                )
            )
            .scalars()
            .all()
        )
        alerts_count = len(alert_rows)
        correlated_cases = sum(1 for a in alert_rows if a.incident_id is not None)

        tactic_rows = (
            await self.session.execute(
                select(SecurityEvent.mitre_tactic, SecurityEvent.is_simulated, func.count())
                .where(
                    SecurityEvent.organization_id == org_id,
                    SecurityEvent.occurred_at >= window.start,
                    SecurityEvent.occurred_at <= window.end,
                    SecurityEvent.mitre_tactic.is_not(None),
                )
                .group_by(SecurityEvent.mitre_tactic, SecurityEvent.is_simulated)
                .order_by(func.count().desc())
            )
        ).all()
        top_tactics = [
            {"tactic": tactic, "count": int(count), "is_simulated": bool(sim)}
            for tactic, sim, count in tactic_rows
        ]

        score_result = state["score_result"]
        sla_percent = (
            round(((state["sla_tracked"] - state["sla_overdue"]) / state["sla_tracked"]) * 100.0, 1)
            if state["sla_tracked"]
            else 100.0
        )
        active_incidents = sum(1 for i in state["incidents"] if _val(i.status) in ACTIVE_INCIDENT_STATUSES)

        # ---- advanced Command Center sections (all tenant-scoped) ----
        asset_host_by_id = {a.id: a.hostname for a in state["assets"]}
        recent_event_rows = list(
            (
                await self.session.execute(
                    select(SecurityEvent)
                    .where(SecurityEvent.organization_id == org_id)
                    .order_by(SecurityEvent.occurred_at.desc())
                    .limit(15)
                )
            )
            .scalars()
            .all()
        )
        recent_events = [
            {
                "id": str(ev.id),
                "event_type": ev.event_type,
                "severity": _val(ev.severity),
                "message": (ev.payload or {}).get("message") if isinstance(ev.payload, dict) else None,
                "asset_hostname": asset_host_by_id.get(ev.asset_id) if ev.asset_id else None,
                "mitre_tactic": ev.mitre_tactic,
                "mitre_technique": ev.mitre_technique,
                "scenario_id": ev.scenario_id,
                "is_simulated": bool(ev.is_simulated),
                "source": ev.source,
                "occurred_at": ev.occurred_at,
            }
            for ev in recent_event_rows
        ]
        # Completed lab/website simulations are shown on the timeline too, always labeled SIMULATED.
        sim_timeline_rows = list(
            (
                await self.session.execute(
                    select(SimulationSession)
                    .where(
                        SimulationSession.organization_id == org_id,
                        SimulationSession.status == "completed",
                    )
                    .order_by(SimulationSession.created_at.desc())
                    .limit(8)
                )
            )
            .scalars()
            .all()
        )
        module_labels = {"malware": "Malware Lab", "exercise": "Exercise", "website_attack": "Website Attack"}
        for row in sim_timeline_rows:
            result_payload = row.result if isinstance(row.result, dict) else {}
            percent = result_payload.get("percent")
            recent_events.append(
                {
                    "id": f"sim-{row.id}",
                    "event_type": f"simulated_{row.module}_completed",
                    "severity": str(result_payload.get("risk_level") or result_payload.get("severity") or "info"),
                    "message": f"Simulated {module_labels.get(row.module, row.module)} run completed: {row.title}" + (f" ({percent}%)" if percent is not None else ""),
                    "asset_hostname": None,
                    "mitre_tactic": None,
                    "mitre_technique": None,
                    "scenario_id": row.scenario_id,
                    "is_simulated": True,
                    "source": "simulator",
                    "occurred_at": row.completed_at or row.created_at,
                }
            )
        recent_events.sort(
            key=lambda item: item["occurred_at"].timestamp() if item["occurred_at"] is not None else 0.0,
            reverse=True,
        )
        recent_events = recent_events[:15]

        enterprise_tactics = [
            "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
            "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact",
        ]
        tactic_map: dict[str, dict[str, int]] = {}
        for tactic, sim, count in tactic_rows:
            key = str(tactic).strip().lower()
            bucket = tactic_map.setdefault(key, {"real_events": 0, "simulated_events": 0})
            if sim:
                bucket["simulated_events"] += int(count)
            else:
                bucket["real_events"] += int(count)
        mitre_tactics = []
        for name in enterprise_tactics:
            bucket = tactic_map.get(name.lower(), {"real_events": 0, "simulated_events": 0})
            mitre_tactics.append(
                {
                    "tactic": name,
                    "real_events": bucket["real_events"],
                    "simulated_events": bucket["simulated_events"],
                    "covered": (bucket["real_events"] + bucket["simulated_events"]) > 0,
                }
            )
        technique_rows = (
            await self.session.execute(
                select(SecurityEvent.mitre_technique, SecurityEvent.is_simulated, func.count())
                .where(
                    SecurityEvent.organization_id == org_id,
                    SecurityEvent.occurred_at >= window.start,
                    SecurityEvent.occurred_at <= window.end,
                    SecurityEvent.mitre_technique.is_not(None),
                )
                .group_by(SecurityEvent.mitre_technique, SecurityEvent.is_simulated)
                .order_by(func.count().desc())
                .limit(20)
            )
        ).all()
        mitre_coverage = {
            "tactics": mitre_tactics,
            "techniques": [
                {"technique": technique, "count": int(count), "is_simulated": bool(sim)}
                for technique, sim, count in technique_rows
            ],
            "covered_tactics": sum(1 for item in mitre_tactics if item["covered"]),
            "total_tactics": len(enterprise_tactics),
            "note": "Derived from recorded organization security events in the selected range. Simulated events are counted separately.",
        }

        sim_rows = list(
            (
                await self.session.execute(
                    select(SimulationSession)
                    .where(SimulationSession.organization_id == org_id)
                    .order_by(SimulationSession.created_at.desc())
                    .limit(100)
                )
            )
            .scalars()
            .all()
        )
        by_module: dict[str, int] = {}
        for row in sim_rows:
            by_module[row.module] = by_module.get(row.module, 0) + 1
        completed_rows = [row for row in sim_rows if row.status == "completed"]
        percents = [float((row.result or {}).get("percent") or 0) for row in completed_rows if isinstance(row.result, dict)]
        simulation_activity = {
            "total": len(sim_rows),
            "completed": len(completed_rows),
            "by_module": by_module,
            "average_percent": round(sum(percents) / len(percents), 1) if percents else None,
            "recent": [
                {
                    "id": str(row.id),
                    "module": row.module,
                    "scenario_id": row.scenario_id,
                    "title": row.title,
                    "difficulty": row.difficulty,
                    "status": row.status,
                    "score": row.score,
                    "max_score": row.max_score,
                    "percent": (row.result or {}).get("percent") if isinstance(row.result, dict) else None,
                    "completed_at": row.completed_at,
                    "created_at": row.created_at,
                    "is_simulated": True,
                }
                for row in sim_rows[:5]
            ],
            "is_simulated": True,
        }

        total_cves = int((await self.session.execute(select(func.count()).select_from(Cve))).scalar_one() or 0)
        kev_count = int(
            (await self.session.execute(select(func.count()).select_from(Cve).where(Cve.is_kev.is_(True)))).scalar_one() or 0
        )
        sync_rows = list(
            (
                await self.session.execute(
                    select(SyncRun)
                    .where((SyncRun.organization_id == org_id) | (SyncRun.organization_id.is_(None)))
                    .order_by(SyncRun.started_at.desc())
                    .limit(5)
                )
            )
            .scalars()
            .all()
        )
        threat_intel = {
            "total_cves": total_cves,
            "kev_count": kev_count,
            "last_sync_at": max((s.started_at for s in sync_rows if s.status == "success"), default=None),
            "recent_syncs": [
                {
                    "source": s.source,
                    "status": _val(s.status),
                    "started_at": s.started_at,
                    "finished_at": s.finished_at,
                    "records_processed": s.records_processed,
                    "created_count": s.created_count,
                }
                for s in sync_rows
            ],
            "source": "NVD CVE API 2.0 and CISA KEV",
        }

        open_statuses = {"needs_review", "new", "reviewed"}
        crit_high_open = sum(
            1
            for finding, cve in state["findings"]
            if _val(finding.status) in open_statuses and _val(cve.severity) in {"critical", "high"}
        )
        open_config = [c for c in state["config_findings"] if not c.is_simulated and c.status == "open"]
        recommendations: list[dict[str, Any]] = []
        if state["kev_open"] > 0:
            recommendations.append({"id": "remediate_kev", "priority": "critical", "title": f"Remediate {state['kev_open']} open CISA KEV finding(s)", "detail": "Known exploited vulnerabilities carry the highest real-world risk and have accelerated SLA deadlines.", "link": "/vulnerabilities", "basis": "real"})
        if state["sla_overdue"] > 0:
            recommendations.append({"id": "sla_overdue", "priority": "high", "title": f"{state['sla_overdue']} finding(s) are past their remediation SLA", "detail": "Review overdue findings and either remediate or formally accept the risk with a justification.", "link": "/vulnerabilities", "basis": "real"})
        if crit_high_open > 0 and state["kev_open"] == 0:
            recommendations.append({"id": "crit_high", "priority": "high", "title": f"{crit_high_open} open critical/high finding(s)", "detail": "Prioritise critical and high severity findings by priority score and asset exposure.", "link": "/vulnerabilities", "basis": "real"})
        if open_config:
            recommendations.append({"id": "config_findings", "priority": "medium", "title": f"Resolve {len(open_config)} open configuration finding(s)", "detail": "Configuration findings reduce the security score and are often quick to fix.", "link": "/assets", "basis": "real"})
        if active_incidents > 0:
            recommendations.append({"id": "active_incidents", "priority": "high", "title": f"{active_incidents} incident(s) still active", "detail": "Keep incident owners assigned and drive containment and resolution.", "link": "/incidents", "basis": "real"})
        if len(state["assets"]) == 0:
            recommendations.append({"id": "add_assets", "priority": "info", "title": "Add your first assets", "detail": "The Security Score and vulnerability correlation need your recorded asset inventory.", "link": "/assets", "basis": "real"})
        if simulation_activity["completed"] == 0:
            recommendations.append({"id": "start_training", "priority": "info", "title": "Run a simulation exercise", "detail": "Practice detection and response in the Malware Lab, Website Attack Simulator or Exercises.", "link": "/malware-lab", "basis": "simulation"})

        return {
            "generated_at": now.isoformat(),
            "is_simulated": False,
            "range": {
                "key": window.key,
                "from": window.start.isoformat(),
                "to": window.end.isoformat(),
            },
            "score": score_result["score"],
            "score_band": score_result["band"],
            "score_breakdown": score_result["breakdown"],
            "score_methodology": "docs/SCORING.md",
            "severity_counters": state["severity_counters"],
            "open_vulnerabilities": state["open_count"],
            "total_vulnerabilities": len(state["findings"]),
            "kev_open": state["kev_open"],
            "active_incidents": active_incidents,
            "incidents_in_range": len(incidents_in_range),
            "asset_count": len(state["assets"]),
            "top_risky_assets": _top_risky_assets(state, now),
            "vulnerability_trend": [_snapshot_point(s) for s in snapshots],
            "mttr": metrics["mttr"],
            "mtta": metrics["mtta"],
            "mttc": metrics["mttc"],
            "sla_compliance": {
                "tracked": state["sla_tracked"],
                "overdue": state["sla_overdue"],
                "compliant": state["sla_tracked"] - state["sla_overdue"],
                "percent": sla_percent,
            },
            "remediation_status_counts": state["remediation_counts"],
            "alert_funnel": [
                {"stage": "raw_events", "label": "Raw events", "count": raw_events},
                {"stage": "alerts", "label": "Alerts", "count": alerts_count},
                {"stage": "correlated_cases", "label": "Correlated cases", "count": correlated_cases},
                {"stage": "incidents", "label": "Incidents", "count": len(incidents_in_range)},
            ],
            "top_tactics": top_tactics,
            "recommendations": recommendations,
            "mitre_coverage": mitre_coverage,
            "recent_events": recent_events,
            "simulation_activity": simulation_activity,
            "threat_intel": threat_intel,
        }

    async def recent_alerts(self, principal: Principal, *, limit: int = 50, severity: str | None = None) -> list[dict[str, Any]]:
        authorize(principal, "dashboard:read")
        stmt = select(Alert).where(Alert.organization_id == principal.organization_id)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        stmt = stmt.order_by(Alert.triggered_at.desc()).limit(max(1, min(limit, 200)))
        alerts = list((await self.session.execute(stmt)).scalars().all())
        return [
            {
                "id": str(a.id),
                "title": a.title,
                "description": a.description,
                "rule": a.rule,
                "severity": _val(a.severity),
                "status": _val(a.status),
                "asset_id": str(a.asset_id) if a.asset_id else None,
                "incident_id": str(a.incident_id) if a.incident_id else None,
                "mitre_tactic": a.mitre_tactic,
                "is_simulated": a.is_simulated,
                "source": a.source,
                "scenario_id": a.scenario_id,
                "triggered_at": a.triggered_at,
            }
            for a in alerts
        ]


async def store_score_snapshot(
    session: AsyncSession,
    organization_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compute the current score and upsert today's snapshot row (unique per org + date)."""
    now = now or datetime.now(UTC)
    state = await _collect_org_state(session, organization_id, now)
    today: date = now.date()
    existing = (
        await session.execute(
            select(SecurityScoreSnapshot).where(
                SecurityScoreSnapshot.organization_id == organization_id,
                SecurityScoreSnapshot.snapshot_date == today,
            )
        )
    ).scalar_one_or_none()
    counters = {
        "critical": state["severity_counters"].get("critical", 0),
        "high": state["severity_counters"].get("high", 0),
        "medium": state["severity_counters"].get("medium", 0),
        "low": state["severity_counters"].get("low", 0),
        "info": state["severity_counters"].get("info", 0),
        "open": state["open_count"],
        "kev": state["kev_open"],
        "overdue": state["sla_overdue"],
        "assets": len(state["assets"]),
        "active_incidents": sum(1 for i in state["incidents"] if _val(i.status) in ACTIVE_INCIDENT_STATUSES),
    }
    if existing is None:
        existing = SecurityScoreSnapshot(
            organization_id=organization_id,
            snapshot_date=today,
            score=state["score_result"]["score"],
            breakdown=state["score_result"]["breakdown"],
            counters=counters,
        )
        session.add(existing)
    else:
        existing.score = state["score_result"]["score"]
        existing.breakdown = state["score_result"]["breakdown"]
        existing.counters = counters
    await session.commit()
    return {"snapshot_date": today.isoformat(), "score": existing.score, "counters": counters}


async def run_daily_snapshots(session: AsyncSession, *, now: datetime | None = None) -> dict[str, Any]:
    from app.models.organization import Organization

    org_ids = list((await session.execute(select(Organization.id).where(Organization.is_active.is_(True)))).scalars().all())
    results = []
    for org_id in org_ids:
        results.append(await store_score_snapshot(session, org_id, now=now))
    return {"organizations": len(results), "snapshots": results}


_ = get_settings
