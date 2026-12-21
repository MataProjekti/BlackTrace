"""Simulator control service: run lifecycle, detection wiring, reset (Phase 7)."""

from __future__ import annotations

import asyncio
import logging
import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.config import get_settings
from app.core.events import publish_event
from app.models.alert import Alert, SimulatorRun
from app.models.asset import Asset
from app.models.asset_change_history import AssetChangeHistory
from app.models.asset_vulnerability import AssetVulnerability
from app.models.comment import Comment
from app.models.cve import Cve
from app.models.enums import (
    AssetStatus,
    IncidentCategory,
    IncidentStatus,
    Severity,
    SimulatorRunStatus,
)
from app.models.incident import Incident
from app.models.incident_asset import IncidentAsset, IncidentVulnerability
from app.models.incident_event import IncidentEvent
from app.models.score_snapshot import ConfigFinding
from app.models.security_event import SecurityEvent
from app.repositories.asset_repository import AssetRepository
from app.simulator.detection import evaluate_detections
from app.simulator.engine import Scenario, get_scenario, load_scenarios, plan_events
from app.services.authz import Principal, authorize
from app.services.correlation_service import correlate_organization
from app.services.dashboard_service import store_score_snapshot

logger = logging.getLogger("blacktrace.simulator")


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def _run_dict(run: SimulatorRun) -> dict[str, Any]:
    return {
        "id": str(run.id),
        "scenario": run.scenario,
        "speed_multiplier": run.speed_multiplier,
        "duration_seconds": run.duration_seconds,
        "seed": run.seed,
        "status": run.status,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "current_stage": run.current_stage,
        "events_emitted": run.events_emitted,
        "created_incidents": run.created_incidents,
        "is_simulated": True,
        "source": "simulator",
        "attack_path": (run.config or {}).get("attack_path", []),
        "config": run.config,
    }


def _asset_plan_dict(asset: Asset) -> dict[str, Any]:
    return {
        "id": str(asset.id),
        "hostname": asset.hostname,
        "asset_type": asset.asset_type,
        "criticality": _val(asset.criticality),
        "internet_facing": bool(asset.is_internet_facing),
        "environment": asset.environment,
    }


class SimulatorService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def list_scenarios(self, principal: Principal) -> list[dict[str, Any]]:
        authorize(principal, "simulator:read")
        return [
            {
                "id": s.id,
                "name": s.name,
                "description": s.description,
                "duration_seconds": s.duration_seconds,
                "auto_incident": (
                    {"title": s.auto_incident.title, "category": s.auto_incident.category, "severity": s.auto_incident.severity}
                    if s.auto_incident
                    else None
                ),
                "stages": [
                    {
                        "name": st.name,
                        "at": st.at,
                        "event_type": st.event_type,
                        "severity": st.severity,
                        "mitre_tactic": st.mitre_tactic,
                        "mitre_technique": st.mitre_technique,
                        "count": st.count,
                        "message": st.message,
                    }
                    for st in s.stages
                ],
                "is_simulated": True,
            }
            for s in load_scenarios().values()
        ]

    async def _kev_findings_map(self, organization_id: uuid.UUID) -> dict[str, str]:
        rows = (
            await self.session.execute(
                select(AssetVulnerability.asset_id, Cve.cve_id)
                .join(Cve, Cve.id == AssetVulnerability.cve_id)
                .where(
                    AssetVulnerability.organization_id == organization_id,
                    AssetVulnerability.status.in_(["needs_review", "new", "reviewed"]),
                    Cve.is_kev.is_(True),
                )
            )
        ).all()
        out: dict[str, str] = {}
        for asset_id, cve_code in rows:
            out.setdefault(str(asset_id), cve_code)
        return out

    async def start_run(self, principal: Principal, *, scenario: str, speed_multiplier: float, duration_seconds: int | None, seed: int | None, request: Any = None) -> dict[str, Any]:
        authorize(principal, "simulator:write")
        settings = get_settings()
        scenario_def = get_scenario(scenario)
        if scenario_def is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scenario not found")
        speed = max(1.0, min(float(speed_multiplier or 1.0), 50.0))
        duration = int(duration_seconds or scenario_def.duration_seconds)
        duration = max(5, min(duration, settings.simulator_max_duration_seconds))
        run_seed = int(seed) if seed is not None else random.SystemRandom().randint(1, 2**31 - 1)
        now = datetime.now(UTC)
        run = SimulatorRun(
            organization_id=principal.organization_id,
            scenario=scenario_def.id,
            speed_multiplier=speed,
            duration_seconds=duration,
            seed=run_seed,
            status=SimulatorRunStatus.running.value,
            started_at=now,
            created_by=principal.user_id,
            config={"attack_path": [], "speed_multiplier": speed, "duration_seconds": duration, "is_simulated": True},
        )
        self.session.add(run)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="simulator_run_started",
            resource_type="simulator_run",
            resource_id=run.id,
            changes={"scenario": scenario_def.id, "speed_multiplier": speed, "duration_seconds": duration, "seed": run_seed},
            request=request,
        )
        await self.session.commit()
        await publish_event(
            principal.organization_id,
            "events",
            "simulator.run_started",
            {"run_id": str(run.id), "scenario": scenario_def.id, "is_simulated": True, "seed": run_seed},
        )

        if settings.inline_tasks:
            await self.execute_run(run.id, session=self.session, fast=True)
            fresh = await self.session.get(SimulatorRun, run.id)
            return _run_dict(fresh or run)
        self._dispatch(run.id)
        return _run_dict(run)

    def _dispatch(self, run_id: uuid.UUID) -> None:
        try:
            from app.simulator.tasks import execute_simulator_run

            execute_simulator_run.delay(str(run_id))
        except Exception:  # pragma: no cover - broker unavailable fallback
            logger.warning("simulator_enqueue_failed_fallback_inline")
            asyncio.get_running_loop().create_task(self._background_execute(run_id))

    async def _background_execute(self, run_id: uuid.UUID) -> None:
        from app.core.database import AsyncSessionLocal

        async with AsyncSessionLocal() as session:
            await SimulatorService(session).execute_run(run_id)

    async def execute_run(self, run_id: uuid.UUID, *, session: AsyncSession | None = None, fast: bool = False) -> dict[str, Any]:
        session = session or self.session
        run = (await session.execute(select(SimulatorRun).where(SimulatorRun.id == run_id))).scalar_one_or_none()
        if run is None:
            return {"run_id": str(run_id), "status": "not_found"}
        scenario = get_scenario(run.scenario)
        if scenario is None:
            run.status = SimulatorRunStatus.failed.value
            run.finished_at = datetime.now(UTC)
            await session.commit()
            return _run_dict(run)
        org_id = run.organization_id
        assets = await AssetRepository(session, org_id).list_all_active()
        kev_map = await self._kev_findings_map(org_id)
        plan, attack_path = plan_events(
            scenario,
            [_asset_plan_dict(a) for a in assets],
            seed=run.seed,
            duration_seconds=run.duration_seconds,
            speed_multiplier=run.speed_multiplier,
            kev_findings_by_asset=kev_map,
        )
        run.config = {
            **(run.config or {}),
            "attack_path": attack_path,
            "planned_events": len(plan),
            "assets_targeted": sorted({p.asset_id for p in plan if p.asset_id}),
            "is_simulated": True,
        }
        await session.commit()
        await publish_event(
            org_id,
            "events",
            "simulator.attack_path",
            {
                "run_id": str(run.id),
                "scenario_id": scenario.id,
                "attack_path": attack_path,
                "is_simulated": True,
            },
        )

        started_monotonic = asyncio.get_running_loop().time()
        total_incidents = 0
        try:
            for planned in plan:
                if not fast:
                    wait_for = planned.offset_seconds - (asyncio.get_running_loop().time() - started_monotonic)
                    if wait_for > 0:
                        await asyncio.sleep(min(wait_for, 5.0))
                    # Stop check: worker polls DB status.
                    fresh = (
                        await session.execute(select(SimulatorRun.status).where(SimulatorRun.id == run.id))
                    ).scalar_one_or_none()
                    if fresh != SimulatorRunStatus.running.value:
                        break
                now = datetime.now(UTC)
                event = SecurityEvent(
                    organization_id=org_id,
                    asset_id=uuid.UUID(planned.asset_id) if planned.asset_id else None,
                    is_simulated=True,
                    source="simulator",
                    scenario_id=scenario.id,
                    run_id=run.id,
                    event_type=planned.event_type,
                    severity=Severity(planned.severity),
                    mitre_tactic=planned.mitre_tactic,
                    mitre_technique=planned.mitre_technique,
                    payload=planned.payload,
                    occurred_at=now,
                )
                session.add(event)
                await session.flush()
                run.events_emitted = int(run.events_emitted or 0) + 1
                detection = await evaluate_detections(
                    session,
                    organization_id=org_id,
                    run_id=run.id,
                    scenario=scenario,
                    new_events=[event],
                    now=now,
                )
                total_incidents += int(detection["incidents_created"])
                await session.commit()
                await publish_event(
                    org_id,
                    "events",
                    "event.created",
                    {
                        "id": str(event.id),
                        "event_type": event.event_type,
                        "severity": _val(event.severity),
                        "asset_id": str(event.asset_id) if event.asset_id else None,
                        "asset_hostname": planned.asset_hostname,
                        "scenario_id": scenario.id,
                        "run_id": str(run.id),
                        "mitre_tactic": event.mitre_tactic,
                        "mitre_technique": event.mitre_technique,
                        "message": planned.message,
                        "is_simulated": True,
                        "source": "simulator",
                        "occurred_at": now.isoformat(),
                    },
                )

            fresh_run = (await session.execute(select(SimulatorRun).where(SimulatorRun.id == run.id))).scalar_one_or_none()
            if fresh_run is None:
                return {"run_id": str(run.id), "status": "deleted"}
            if fresh_run.status == SimulatorRunStatus.running.value:
                fresh_run.status = SimulatorRunStatus.completed.value
                fresh_run.finished_at = datetime.now(UTC)
            fresh_run.created_incidents = max(int(fresh_run.created_incidents or 0), total_incidents)
            await session.commit()

            # Real score recomputation through the documented function + daily snapshot.
            correlation = await correlate_organization(session, org_id, commit=True)
            snapshot = await store_score_snapshot(session, org_id)
            _ = correlation
            await publish_event(
                org_id,
                "score",
                "score.changed",
                {"reason": "simulator_run", "score": snapshot["score"], "run_id": str(fresh_run.id), "is_simulated": True},
            )
            await publish_event(
                org_id,
                "events",
                "simulator.run_completed",
                {
                    "run_id": str(fresh_run.id),
                    "scenario": scenario.id,
                    "status": fresh_run.status,
                    "events_emitted": fresh_run.events_emitted,
                    "created_incidents": fresh_run.created_incidents,
                    "is_simulated": True,
                },
            )
            return _run_dict(fresh_run)
        except Exception as exc:  # noqa: BLE001 - record failure state
            logger.exception("simulator_run_failed", extra={"run_id": str(run_id)})
            await session.rollback()
            failed = (await session.execute(select(SimulatorRun).where(SimulatorRun.id == run.id))).scalar_one_or_none()
            if failed is not None:
                failed.status = SimulatorRunStatus.failed.value
                failed.finished_at = datetime.now(UTC)
                failed.config = {**(failed.config or {}), "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
                await session.commit()
                return _run_dict(failed)
            return {"run_id": str(run_id), "status": "failed"}

    async def stop_run(self, principal: Principal, run_id: uuid.UUID, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "simulator:write")
        run = (
            await self.session.execute(
                select(SimulatorRun).where(
                    SimulatorRun.organization_id == principal.organization_id, SimulatorRun.id == run_id
                )
            )
        ).scalar_one_or_none()
        if run is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulator run not found")
        if run.status == SimulatorRunStatus.running.value:
            run.status = SimulatorRunStatus.stopped.value
            run.finished_at = datetime.now(UTC)
            await record_audit(
                self.session,
                organization_id=principal.organization_id,
                actor_id=principal.user_id,
                action="simulator_run_stopped",
                resource_type="simulator_run",
                resource_id=run.id,
                changes=None,
                request=request,
            )
            await self.session.commit()
            await publish_event(
                principal.organization_id,
                "events",
                "simulator.run_stopped",
                {"run_id": str(run.id), "status": run.status, "is_simulated": True},
            )
        return _run_dict(run)

    async def list_runs(self, principal: Principal, *, limit: int = 50) -> list[dict[str, Any]]:
        authorize(principal, "simulator:read")
        runs = list(
            (
                await self.session.execute(
                    select(SimulatorRun)
                    .where(SimulatorRun.organization_id == principal.organization_id)
                    .order_by(SimulatorRun.started_at.desc())
                    .limit(max(1, min(limit, 200)))
                )
            )
            .scalars()
            .all()
        )
        return [_run_dict(r) for r in runs]

    async def reset_simulated_data(self, principal: Principal, *, request: Any = None) -> dict[str, Any]:
        """Delete ONLY simulated data for the caller's organization."""
        authorize(principal, "simulator:reset")
        org_id = principal.organization_id
        sim_incident_ids = list(
            (
                await self.session.execute(
                    select(Incident.id).where(Incident.organization_id == org_id, Incident.is_simulated.is_(True))
                )
            )
            .scalars()
            .all()
        )
        deleted_incidents = len(sim_incident_ids)
        if sim_incident_ids:
            await self.session.execute(
                delete(IncidentEvent).where(
                    IncidentEvent.organization_id == org_id, IncidentEvent.incident_id.in_(sim_incident_ids)
                )
            )
            await self.session.execute(
                delete(IncidentAsset).where(
                    IncidentAsset.organization_id == org_id, IncidentAsset.incident_id.in_(sim_incident_ids)
                )
            )
            await self.session.execute(
                delete(IncidentVulnerability).where(
                    IncidentVulnerability.organization_id == org_id,
                    IncidentVulnerability.incident_id.in_(sim_incident_ids),
                )
            )
            await self.session.execute(
                delete(Comment).where(Comment.organization_id == org_id, Comment.incident_id.in_(sim_incident_ids))
            )
            await self.session.execute(delete(Incident).where(Incident.id.in_(sim_incident_ids)))
        await self.session.execute(
            delete(Alert).where(Alert.organization_id == org_id, Alert.is_simulated.is_(True))
        )
        await self.session.execute(
            delete(SecurityEvent).where(
                SecurityEvent.organization_id == org_id,
                (SecurityEvent.is_simulated.is_(True)) | (SecurityEvent.source == "simulator"),
            )
        )
        await self.session.execute(delete(SimulatorRun).where(SimulatorRun.organization_id == org_id))
        await self.session.execute(
            delete(ConfigFinding).where(ConfigFinding.organization_id == org_id, ConfigFinding.is_simulated.is_(True))
        )
        # Restore assets degraded by simulator runs.
        degraded = list(
            (
                await self.session.execute(
                    select(Asset).where(
                        Asset.organization_id == org_id,
                        Asset.status == AssetStatus.degraded,
                        Asset.is_simulated.is_(False),
                    )
                )
            )
            .scalars()
            .all()
        )
        restored: list[Asset] = []
        repo = AssetRepository(self.session, org_id)
        for asset in degraded:
            history = list(
                (
                    await self.session.execute(
                        select(AssetChangeHistory)
                        .where(
                            AssetChangeHistory.organization_id == org_id,
                            AssetChangeHistory.asset_id == asset.id,
                            AssetChangeHistory.change_type == "simulated_status_change",
                        )
                        .order_by(AssetChangeHistory.created_at.desc())
                    )
                )
                .scalars()
                .all()
            )
            if not history:
                continue
            asset.status = AssetStatus.active
            self.session.add(asset)
            repo.add_change(
                asset_id=asset.id,
                change_type="simulated_status_reset",
                changed_by=principal.user_id,
                changes={"from": "degraded", "to": "active", "reason": "simulated_data_reset"},
            )
            restored.append(asset)
        await record_audit(
            self.session,
            organization_id=org_id,
            actor_id=principal.user_id,
            action="simulator_reset",
            resource_type="simulator",
            changes={"deleted_incidents": deleted_incidents, "restored_assets": len(restored)},
            request=request,
        )
        await self.session.commit()
        snapshot = await store_score_snapshot(self.session, org_id)
        for channel, event_type, data in [
            ("alerts", "alerts.reset", {"is_simulated": True}),
            ("incidents", "incidents.reset", {"is_simulated": True}),
            ("score", "score.changed", {"reason": "simulator_reset", "score": snapshot["score"]}),
        ]:
            await publish_event(org_id, channel, event_type, data)
        for asset in restored:
            await publish_event(
                org_id, "assets", "asset.updated", {"id": str(asset.id), "hostname": asset.hostname, "status": "active"}
            )
        return {
            "deleted_incidents": deleted_incidents,
            "restored_assets": len(restored),
            "simulated_data_removed": True,
            "organization_id": str(org_id),
        }


_ = (Scenario, timedelta)
