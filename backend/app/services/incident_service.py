"""Incident management service (Phase 6): state machine, events, timeline, metrics, RBAC."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.events import publish_event
from app.models.asset import Asset
from app.models.asset_vulnerability import AssetVulnerability
from app.models.comment import Comment
from app.models.cve import Cve
from app.models.enums import IncidentEventType, IncidentStatus, MembershipRole
from app.models.incident import Incident
from app.models.incident_asset import IncidentAsset, IncidentVulnerability
from app.models.incident_event import IncidentEvent
from app.models.membership import Membership
from app.models.user import User
from app.repositories.asset_repository import AssetRepository
from app.services.authz import Principal, authorize
from app.services.permissions import has_permission

# Explicit incident workflow state machine.
ALLOWED_TRANSITIONS: dict[str, list[str]] = {
    "open": ["investigating"],
    "investigating": ["contained"],
    "contained": ["resolved"],
    "resolved": ["open"],
}
REQUIRED_FOR_RESOLVE = "resolution_summary"
DETECT_SOURCE = ("manual", "simulator", "detection")


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def allowed_next_states(current: str) -> list[str]:
    return list(ALLOWED_TRANSITIONS.get(current, []))


def illegal_transition(current: str, target: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "message": f"Illegal status transition: {current} -> {target}",
            "current_status": current,
            "allowed_next_states": allowed_next_states(current),
        },
    )


def _hours_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return max(0.0, (end - start).total_seconds() / 3600.0)


def _avg(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 2) if values else None


def compute_metrics(incidents: list[Incident], events: list[IncidentEvent]) -> dict[str, Any]:
    investigating_at: dict[uuid.UUID, datetime] = {}
    def _aware(dt: datetime) -> datetime:
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)

    for ev in sorted(events, key=lambda e: _aware(e.occurred_at)):
        if ev.event_type == "status_changed" and (ev.payload or {}).get("to") == "investigating":
            investigating_at.setdefault(ev.incident_id, _aware(ev.occurred_at))

    def build(values: dict[str, list[float]]) -> dict[str, Any]:
        all_values = [v for vals in values.values() for v in vals]
        return {
            "overall_hours": _avg(all_values),
            "sample_size": len(all_values),
            "by_severity": {
                sev: {"avg_hours": _avg(vals), "count": len(vals)} for sev, vals in sorted(values.items()) if vals
            },
        }

    mtta: dict[str, list[float]] = {}
    mttc: dict[str, list[float]] = {}
    mttr: dict[str, list[float]] = {}
    for inc in incidents:
        sev = _val(inc.severity)
        ack = investigating_at.get(inc.id) or inc.contained_at or inc.resolved_at
        h = _hours_between(inc.detected_at, ack)
        if h is not None:
            mtta.setdefault(sev, []).append(h)
        h = _hours_between(inc.detected_at, inc.contained_at)
        if h is not None:
            mttc.setdefault(sev, []).append(h)
        h = _hours_between(inc.detected_at, inc.resolved_at)
        if h is not None:
            mttr.setdefault(sev, []).append(h)
    return {"mtta": build(mtta), "mttc": build(mttc), "mttr": build(mttr)}


class IncidentRepository:
    """Tenant-scoped incident data access."""

    def __init__(self, session: AsyncSession, organization_id: uuid.UUID) -> None:
        self.session = session
        self.organization_id = organization_id

    async def get(self, incident_id: uuid.UUID) -> Incident | None:
        stmt = select(Incident).where(
            Incident.organization_id == self.organization_id,
            Incident.id == incident_id,
            Incident.is_deleted.is_(False),
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list(
        self,
        *,
        status_filter: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        assignee_id: uuid.UUID | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        q: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Incident], int]:
        clauses: list[Any] = [Incident.organization_id == self.organization_id, Incident.is_deleted.is_(False)]
        if status_filter:
            clauses.append(Incident.status == status_filter)
        if severity:
            clauses.append(Incident.severity == severity)
        if category:
            clauses.append(Incident.category == category)
        if assignee_id is not None:
            clauses.append(Incident.assignee_id == assignee_id)
        if date_from is not None:
            clauses.append(Incident.detected_at >= date_from)
        if date_to is not None:
            clauses.append(Incident.detected_at <= date_to)
        if q:
            pattern = f"%{q.strip()}%"
            clauses.append(or_(Incident.title.ilike(pattern), Incident.description.ilike(pattern)))
        total = int(
            (await self.session.execute(select(func.count()).select_from(Incident).where(*clauses))).scalar_one() or 0
        )
        stmt = (
            select(Incident)
            .where(*clauses)
            .order_by(Incident.detected_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list((await self.session.execute(stmt)).scalars().all()), total

    async def list_all_active(self) -> list[Incident]:
        stmt = select(Incident).where(
            Incident.organization_id == self.organization_id, Incident.is_deleted.is_(False)
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def events(self, incident_id: uuid.UUID) -> list[IncidentEvent]:
        stmt = (
            select(IncidentEvent)
            .where(
                IncidentEvent.organization_id == self.organization_id,
                IncidentEvent.incident_id == incident_id,
            )
            .order_by(IncidentEvent.occurred_at.asc(), IncidentEvent.created_at.asc())
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def comments(self, incident_id: uuid.UUID) -> list[Comment]:
        stmt = (
            select(Comment)
            .where(
                Comment.organization_id == self.organization_id,
                Comment.incident_id == incident_id,
            )
            .order_by(Comment.created_at.asc())
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def linked_assets(self, incident_id: uuid.UUID) -> list[IncidentAsset]:
        stmt = select(IncidentAsset).where(
            IncidentAsset.organization_id == self.organization_id, IncidentAsset.incident_id == incident_id
        )
        return list((await self.session.execute(stmt)).scalars().all())

    async def linked_vulnerabilities(self, incident_id: uuid.UUID) -> list[IncidentVulnerability]:
        stmt = select(IncidentVulnerability).where(
            IncidentVulnerability.organization_id == self.organization_id,
            IncidentVulnerability.incident_id == incident_id,
        )
        return list((await self.session.execute(stmt)).scalars().all())


class IncidentService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _repo(self, principal: Principal) -> IncidentRepository:
        return IncidentRepository(self.session, principal.organization_id)

    async def _user_name(self, user_id: uuid.UUID | None) -> str | None:
        if user_id is None:
            return None
        user = (await self.session.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        return user.full_name or user.email if user else None

    async def _assert_member(self, organization_id: uuid.UUID, user_id: uuid.UUID) -> None:
        membership = (
            await self.session.execute(
                select(Membership).where(
                    Membership.organization_id == organization_id, Membership.user_id == user_id
                )
            )
        ).scalar_one_or_none()
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Assignee must be a member of this organization",
            )

    async def _add_event(
        self,
        principal_org: uuid.UUID,
        incident_id: uuid.UUID,
        *,
        event_type: str,
        actor_id: uuid.UUID | None,
        message: str,
        payload: dict[str, Any] | None = None,
        severity: Any | None = None,
        occurred_at: datetime | None = None,
    ) -> IncidentEvent:
        event = IncidentEvent(
            organization_id=principal_org,
            incident_id=incident_id,
            actor_id=actor_id,
            event_type=event_type,
            severity=severity,
            message=message,
            payload=payload,
            occurred_at=occurred_at or datetime.now(UTC),
        )
        self.session.add(event)
        return event

    def _incident_dict(self, inc: Incident, *, detail: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": str(inc.id),
            "title": inc.title,
            "description": inc.description,
            "severity": _val(inc.severity),
            "category": _val(inc.category),
            "status": _val(inc.status),
            "allowed_next_states": allowed_next_states(_val(inc.status)),
            "assignee_id": str(inc.assignee_id) if inc.assignee_id else None,
            "reporter_id": str(inc.reporter_id) if inc.reporter_id else None,
            "mitre_tactics": inc.mitre_tactics or [],
            "resolution_summary": inc.resolution_summary,
            "detected_at": inc.detected_at.isoformat() if inc.detected_at else None,
            "contained_at": inc.contained_at.isoformat() if inc.contained_at else None,
            "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
            "created_at": inc.created_at.isoformat() if inc.created_at else None,
            "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
            "is_simulated": inc.is_simulated,
            "source": inc.source,
        }
        if detail:
            data["allowed_next_states"] = allowed_next_states(_val(inc.status))
        return data

    async def list_incidents(
        self,
        principal: Principal,
        *,
        status_filter: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        assignee_id: uuid.UUID | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        q: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        authorize(principal, "incidents:read")
        page = max(1, page)
        page_size = max(1, min(page_size, 200))
        items, total = await self._repo(principal).list(
            status_filter=status_filter,
            severity=severity,
            category=category,
            assignee_id=assignee_id,
            date_from=date_from,
            date_to=date_to,
            q=q,
            limit=page_size,
            offset=(page - 1) * page_size,
        )
        return {
            "items": [self._incident_dict(i) for i in items],
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": (total + page_size - 1) // page_size if page_size else 0,
        }

    async def create_incident(
        self, principal: Principal, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "incidents:write")
        assignee_id = getattr(payload, "assignee_id", None)
        if assignee_id is not None:
            if assignee_id != principal.user_id and not has_permission(principal.role, "incidents:assign_any"):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only admins can assign incidents to other users")
            await self._assert_member(principal.organization_id, assignee_id)
        now = datetime.now(UTC)
        detected_at = getattr(payload, "detected_at", None) or now
        if detected_at.tzinfo is None:
            detected_at = detected_at.replace(tzinfo=UTC)
        incident = Incident(
            organization_id=principal.organization_id,
            title=payload.title.strip(),
            description=payload.description,
            severity=payload.severity,
            category=payload.category,
            status=IncidentStatus.open,
            assignee_id=assignee_id,
            reporter_id=principal.user_id,
            mitre_tactics=payload.mitre_tactics,
            detected_at=detected_at,
            is_simulated=False,
            source="manual",
        )
        self.session.add(incident)
        await self.session.flush()
        await self._add_event(
            principal.organization_id,
            incident.id,
            event_type=IncidentEventType.created.value,
            actor_id=principal.user_id,
            message=f"Incident created: {incident.title}",
            payload={"severity": _val(incident.severity), "category": _val(incident.category), "source": "manual"},
            severity=incident.severity,
            occurred_at=now,
        )
        if assignee_id:
            await self._add_event(
                principal.organization_id,
                incident.id,
                event_type=IncidentEventType.assigned.value,
                actor_id=principal.user_id,
                message="Incident assigned",
                payload={"assignee_id": str(assignee_id)},
                occurred_at=now,
            )
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="create",
            resource_type="incident",
            resource_id=incident.id,
            changes={"after": self._incident_dict(incident)},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(incident)
        await self._publish(principal.organization_id, "incident.created", incident)
        if assignee_id:
            await self._publish(principal.organization_id, "incident.assigned", incident)
        return self._incident_dict(incident)

    async def get_incident(self, principal: Principal, incident_id: uuid.UUID) -> dict[str, Any]:
        authorize(principal, "incidents:read")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        assets = await repo.linked_assets(incident_id)
        vulns = await repo.linked_vulnerabilities(incident_id)
        asset_rows: list[dict[str, Any]] = []
        if assets:
            rows = (
                await self.session.execute(
                    select(Asset).where(
                        Asset.organization_id == principal.organization_id,
                        Asset.id.in_([a.asset_id for a in assets]),
                    )
                )
            ).scalars().all()
            asset_rows = [
                {"id": str(a.id), "hostname": a.hostname, "asset_type": a.asset_type, "criticality": _val(a.criticality)}
                for a in rows
            ]
        vuln_rows: list[dict[str, Any]] = []
        if vulns:
            cves = (
                await self.session.execute(
                    select(Cve).where(Cve.id.in_([v.cve_id for v in vulns]))
                )
            ).scalars().all()
            cve_by_id = {c.id: c for c in cves}
            vuln_rows = [
                {
                    "cve_id": cve_by_id[v.cve_id].cve_id,
                    "severity": _val(cve_by_id[v.cve_id].severity),
                    "cvss_score": cve_by_id[v.cve_id].cvss_score,
                    "is_kev": cve_by_id[v.cve_id].is_kev,
                }
                for v in vulns
                if v.cve_id in cve_by_id
            ]
        data = self._incident_dict(inc, detail=True)
        data["assignee_name"] = await self._user_name(inc.assignee_id)
        data["reporter_name"] = await self._user_name(inc.reporter_id)
        data["linked_assets"] = asset_rows
        data["linked_vulnerabilities"] = vuln_rows
        data["timeline"] = await self._timeline(principal, repo, incident_id)
        return data

    async def _timeline(self, principal: Principal, repo: IncidentRepository, incident_id: uuid.UUID) -> list[dict[str, Any]]:
        events = await repo.events(incident_id)
        comments = await repo.comments(incident_id)
        entries: list[dict[str, Any]] = []
        for ev in events:
            if ev.event_type == "comment_added":
                continue
            entries.append(
                {
                    "entry_type": "event",
                    "id": str(ev.id),
                    "at": ev.occurred_at,
                    "actor_id": str(ev.actor_id) if ev.actor_id else None,
                    "event_type": ev.event_type,
                    "message": ev.message,
                    "payload": ev.payload,
                    "severity": _val(ev.severity) if ev.severity else None,
                }
            )
        for c in comments:
            entries.append(
                {
                    "entry_type": "comment",
                    "id": str(c.id),
                    "at": c.created_at,
                    "actor_id": str(c.author_id) if c.author_id else None,
                    "event_type": "comment_added",
                    "message": c.body,
                    "payload": None,
                    "severity": None,
                }
            )
        entries.sort(key=lambda e: (e["at"].replace(tzinfo=UTC) if e["at"].tzinfo is None else e["at"], e["id"]))
        return entries

    async def get_timeline(self, principal: Principal, incident_id: uuid.UUID) -> list[dict[str, Any]]:
        authorize(principal, "incidents:read")
        repo = self._repo(principal)
        if await repo.get(incident_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        return await self._timeline(principal, repo, incident_id)

    async def update_incident(
        self, principal: Principal, incident_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "incidents:write")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        before = self._incident_dict(inc)
        now = datetime.now(UTC)
        fields_set = set(getattr(payload, "model_fields_set", set()))
        notifications: list[str] = []

        if "title" in fields_set and payload.title is not None:
            inc.title = payload.title.strip()
        if "description" in fields_set:
            inc.description = payload.description
        if "category" in fields_set and payload.category is not None:
            inc.category = payload.category
        if "mitre_tactics" in fields_set:
            inc.mitre_tactics = payload.mitre_tactics

        if "assignee_id" in fields_set:
            new_assignee = payload.assignee_id
            if new_assignee != inc.assignee_id:
                if new_assignee is not None:
                    if new_assignee != principal.user_id and not has_permission(principal.role, "incidents:assign_any"):
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only admins can reassign incidents to other users",
                        )
                    await self._assert_member(principal.organization_id, new_assignee)
                elif not has_permission(principal.role, "incidents:assign_any") and inc.assignee_id != principal.user_id:
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only admins can unassign incidents")
                old_assignee = inc.assignee_id
                inc.assignee_id = new_assignee
                await self._add_event(
                    principal.organization_id,
                    inc.id,
                    event_type=IncidentEventType.assigned.value,
                    actor_id=principal.user_id,
                    message="Incident assigned" if new_assignee else "Incident unassigned",
                    payload={
                        "from_assignee_id": str(old_assignee) if old_assignee else None,
                        "to_assignee_id": str(new_assignee) if new_assignee else None,
                    },
                    occurred_at=now,
                )
                notifications.append("incident.assigned")

        if "severity" in fields_set and payload.severity is not None and payload.severity != inc.severity:
            old_sev = inc.severity
            inc.severity = payload.severity
            await self._add_event(
                principal.organization_id,
                inc.id,
                event_type=IncidentEventType.severity_changed.value,
                actor_id=principal.user_id,
                message=f"Severity changed from {_val(old_sev)} to {_val(payload.severity)}",
                payload={"from": _val(old_sev), "to": _val(payload.severity)},
                severity=payload.severity,
                occurred_at=now,
            )

        if "status" in fields_set and payload.status is not None:
            await self._apply_status_change(
                principal,
                inc,
                payload.status,
                reason=getattr(payload, "reason", None),
                resolution_summary=getattr(payload, "resolution_summary", None),
                now=now,
            )
            notifications.append("incident.status_changed")

        after = self._incident_dict(inc)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="incident",
            resource_id=inc.id,
            changes={"before": before, "after": after},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(inc)
        for event in notifications:
            await self._publish(principal.organization_id, event, inc)
        return self._incident_dict(inc)

    async def _apply_status_change(
        self,
        principal: Principal,
        inc: Incident,
        target: IncidentStatus | str,
        *,
        reason: str | None,
        resolution_summary: str | None,
        now: datetime,
    ) -> None:
        current = _val(inc.status)
        target_value = _val(target)
        if target_value == current:
            raise illegal_transition(current, target_value)
        allowed = ALLOWED_TRANSITIONS.get(current, [])
        if target_value not in allowed:
            raise illegal_transition(current, target_value)
        if target_value == "resolved":
            summary = (resolution_summary or "").strip()
            if not summary:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Resolving an incident requires a resolution_summary",
                )
            inc.resolution_summary = summary
            inc.resolved_at = now
        elif target_value == "contained":
            inc.contained_at = now
        elif target_value == "open" and current == "resolved":
            reopen_reason = (reason or "").strip()
            if not reopen_reason:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Reopening a resolved incident requires a reason",
                )
            inc.resolved_at = None
            inc.contained_at = None
            inc.resolution_summary = None
        inc.status = IncidentStatus(target_value)
        self.session.add(inc)
        payload: dict[str, Any] = {"from": current, "to": target_value}
        if reason:
            payload["reason"] = reason
        if target_value == "resolved" and resolution_summary:
            payload["resolution_summary"] = resolution_summary
        await self._add_event(
            principal.organization_id,
            inc.id,
            event_type=IncidentEventType.status_changed.value,
            actor_id=principal.user_id,
            message=f"Status changed from {current} to {target_value}",
            payload=payload,
            severity=inc.severity,
            occurred_at=now,
        )

    async def add_event(
        self, principal: Principal, incident_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "incidents:write")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        ev = await self._add_event(
            principal.organization_id,
            incident_id,
            event_type=payload.event_type,
            actor_id=principal.user_id,
            message=payload.message.strip(),
            payload=payload.payload,
        )
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="create",
            resource_type="incident_event",
            resource_id=ev.id,
            changes={"incident_id": str(incident_id), "event_type": payload.event_type},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(inc)
        await self._publish(principal.organization_id, "incident.event_added", inc, extra={"event_type": payload.event_type})
        return {"id": str(ev.id), "event_type": ev.event_type, "message": ev.message, "occurred_at": ev.occurred_at}

    async def add_comment(
        self, principal: Principal, incident_id: uuid.UUID, body: str, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "incidents:write")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        clean = body.strip()
        if not clean:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Comment body is required")
        now = datetime.now(UTC)
        comment = Comment(
            organization_id=principal.organization_id,
            incident_id=incident_id,
            author_id=principal.user_id,
            body=clean,
        )
        self.session.add(comment)
        await self.session.flush()
        await self._add_event(
            principal.organization_id,
            incident_id,
            event_type=IncidentEventType.comment_added.value,
            actor_id=principal.user_id,
            message="Comment added",
            payload={"comment_id": str(comment.id)},
            occurred_at=now,
        )
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="create",
            resource_type="incident_comment",
            resource_id=comment.id,
            changes={"incident_id": str(incident_id)},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(inc)
        await self._publish(principal.organization_id, "incident.comment_added", inc)
        return {
            "id": str(comment.id),
            "incident_id": str(incident_id),
            "author_id": str(principal.user_id),
            "body": comment.body,
            "created_at": comment.created_at,
        }

    async def link_asset(
        self, principal: Principal, incident_id: uuid.UUID, asset_id: uuid.UUID, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "incidents:write")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        asset = await AssetRepository(self.session, principal.organization_id).get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        existing = await repo.linked_assets(incident_id)
        if any(link.asset_id == asset_id for link in existing):
            return {"incident_id": str(incident_id), "asset_id": str(asset_id), "already_linked": True}
        self.session.add(IncidentAsset(organization_id=principal.organization_id, incident_id=incident_id, asset_id=asset_id))
        await self._add_event(
            principal.organization_id,
            incident_id,
            event_type=IncidentEventType.asset_linked.value,
            actor_id=principal.user_id,
            message=f"Asset linked: {asset.hostname}",
            payload={"asset_id": str(asset_id), "hostname": asset.hostname},
        )
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="incident",
            resource_id=incident_id,
            changes={"linked_asset_id": str(asset_id)},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(inc)
        await self._publish(principal.organization_id, "incident.updated", inc)
        return {"incident_id": str(incident_id), "asset_id": str(asset_id), "already_linked": False}

    async def link_vulnerability(
        self, principal: Principal, incident_id: uuid.UUID, cve_code: str, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "incidents:write")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        cve = (await self.session.execute(select(Cve).where(Cve.cve_id == cve_code.upper()))).scalar_one_or_none()
        if cve is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="CVE not found")
        existing = await repo.linked_vulnerabilities(incident_id)
        if any(link.cve_id == cve.id for link in existing):
            return {"incident_id": str(incident_id), "cve_id": cve.cve_id, "already_linked": True}
        self.session.add(
            IncidentVulnerability(organization_id=principal.organization_id, incident_id=incident_id, cve_id=cve.id)
        )
        await self._add_event(
            principal.organization_id,
            incident_id,
            event_type=IncidentEventType.vulnerability_linked.value,
            actor_id=principal.user_id,
            message=f"Vulnerability linked: {cve.cve_id}",
            payload={"cve_id": cve.cve_id, "cve_row_id": str(cve.id)},
        )
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="incident",
            resource_id=incident_id,
            changes={"linked_cve": cve.cve_id},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(inc)
        await self._publish(principal.organization_id, "incident.updated", inc)
        return {"incident_id": str(incident_id), "cve_id": cve.cve_id, "already_linked": False}

    async def delete_incident(self, principal: Principal, incident_id: uuid.UUID, *, request: Any = None) -> None:
        authorize(principal, "incidents:delete")
        repo = self._repo(principal)
        inc = await repo.get(incident_id)
        if inc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        inc.is_deleted = True
        inc.deleted_at = datetime.now(UTC)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="delete",
            resource_type="incident",
            resource_id=incident_id,
            changes={"soft_deleted": True},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(inc)
        await self._publish(principal.organization_id, "incident.deleted", inc)

    async def metrics(self, principal: Principal, *, date_from: datetime | None = None, date_to: datetime | None = None) -> dict[str, Any]:
        authorize(principal, "incidents:read")
        incidents = await self._repo(principal).list_all_active()
        if date_from is not None:
            incidents = [i for i in incidents if _aware(i.detected_at) >= (date_from if date_from.tzinfo else date_from.replace(tzinfo=UTC))]
        if date_to is not None:
            incidents = [i for i in incidents if _aware(i.detected_at) <= (date_to if date_to.tzinfo else date_to.replace(tzinfo=UTC))]
        events: list[IncidentEvent] = []
        if incidents:
            events = list(
                (
                    await self.session.execute(
                        select(IncidentEvent).where(
                            IncidentEvent.organization_id == principal.organization_id,
                            IncidentEvent.incident_id.in_([i.id for i in incidents]),
                        )
                    )
                )
                .scalars()
                .all()
            )
        return compute_metrics(incidents, events)

    async def _publish(self, organization_id: uuid.UUID, event_type: str, inc: Incident, extra: dict | None = None) -> None:
        data = self._incident_dict(inc)
        if extra:
            data.update(extra)
        await publish_event(organization_id, "incidents", event_type, data)


_ = (MembershipRole, AssetVulnerability)
