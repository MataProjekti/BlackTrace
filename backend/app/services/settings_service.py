"""Organization settings service (SLA days, KEV SLA) + audit log queries."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.models.audit_log import AuditLog
from app.models.organization import Organization
from app.services.authz import Principal, authorize
from app.services.priority import DEFAULT_KEV_SLA_DAYS, DEFAULT_SLA_DAYS


class SettingsService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_org_settings(self, principal: Principal) -> dict[str, Any]:
        authorize(principal, "settings:read")
        org = (
            await self.session.execute(select(Organization).where(Organization.id == principal.organization_id))
        ).scalar_one_or_none()
        if org is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
        stored = org.settings or {}
        sla = {**DEFAULT_SLA_DAYS, **(stored.get("sla_days") or {})}
        security_settings = {"session_timeout_minutes": 30, "default_difficulty": "beginner", "allow_member_invites": True}
        security_settings.update(stored.get("security_settings") or {})
        return {
            "organization_id": str(org.id),
            "name": org.name,
            "slug": org.slug,
            "description": org.description,
            "logo_url": org.logo_url,
            "sla_days": sla,
            "kev_sla_days": int(stored.get("kev_sla_days", DEFAULT_KEV_SLA_DAYS)),
            "default_sla_days": DEFAULT_SLA_DAYS,
            "default_kev_sla_days": DEFAULT_KEV_SLA_DAYS,
            "security_settings": security_settings,
            "scoring_methodology": "docs/SCORING.md",
        }

    async def update_org_settings(self, principal: Principal, payload: Any, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "settings:write")
        org = (
            await self.session.execute(select(Organization).where(Organization.id == principal.organization_id))
        ).scalar_one_or_none()
        if org is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
        stored = dict(org.settings or {})
        before = {
            "sla_days": stored.get("sla_days"),
            "kev_sla_days": stored.get("kev_sla_days"),
            "security_settings": stored.get("security_settings"),
        }
        if payload.sla_days is not None:
            sla = dict(stored.get("sla_days") or {})
            for sev, days in payload.sla_days.items():
                if days < 1 or days > 365:
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"SLA for {sev} must be 1..365 days")
                sla[sev] = days
            stored["sla_days"] = sla
        if payload.kev_sla_days is not None:
            if payload.kev_sla_days < 1 or payload.kev_sla_days > 90:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="KEV SLA must be 1..90 days")
            stored["kev_sla_days"] = payload.kev_sla_days
        if payload.security_settings is not None:
            current_security = {"session_timeout_minutes": 30, "default_difficulty": "beginner", "allow_member_invites": True}
            current_security.update(stored.get("security_settings") or {})
            incoming = payload.security_settings.model_dump(exclude_none=True)
            if "session_timeout_minutes" in incoming and not (5 <= incoming["session_timeout_minutes"] <= 480):
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Session timeout must be 5..480 minutes")
            if "default_difficulty" in incoming and incoming["default_difficulty"] not in {"beginner", "intermediate", "advanced", "expert"}:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid default difficulty")
            current_security.update(incoming)
            stored["security_settings"] = current_security
        org.settings = stored
        self.session.add(org)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="organization_settings",
            resource_id=org.id,
            changes={"before": before, "after": {"sla_days": stored.get("sla_days"), "kev_sla_days": stored.get("kev_sla_days"), "security_settings": stored.get("security_settings")}},
            request=request,
        )
        await self.session.commit()
        return await self.get_org_settings(principal)


class AuditService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def list_logs(
        self,
        principal: Principal,
        *,
        action: str | None = None,
        resource_type: str | None = None,
        actor_id: uuid.UUID | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        authorize(principal, "audit:read")
        clauses: list[Any] = [AuditLog.organization_id == principal.organization_id]
        if action:
            clauses.append(AuditLog.action == action)
        if resource_type:
            clauses.append(AuditLog.resource_type == resource_type)
        if actor_id:
            clauses.append(AuditLog.actor_id == actor_id)
        if date_from:
            clauses.append(AuditLog.created_at >= date_from)
        if date_to:
            clauses.append(AuditLog.created_at <= date_to)
        total = int(
            (await self.session.execute(select(func.count()).select_from(AuditLog).where(*clauses))).scalar_one() or 0
        )
        rows = list(
            (
                await self.session.execute(
                    select(AuditLog)
                    .where(*clauses)
                    .order_by(AuditLog.created_at.desc())
                    .limit(max(1, min(limit, 500)))
                    .offset(max(0, offset))
                )
            )
            .scalars()
            .all()
        )
        return {
            "items": [
                {
                    "id": str(r.id),
                    "actor_id": str(r.actor_id) if r.actor_id else None,
                    "action": r.action,
                    "resource_type": r.resource_type,
                    "resource_id": str(r.resource_id) if r.resource_id else None,
                    "changes": r.changes,
                    "ip_address": r.ip_address,
                    "user_agent": r.user_agent,
                    "request_id": r.request_id,
                    "created_at": r.created_at,
                }
                for r in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    async def export_csv(self, principal: Principal, **filters: Any) -> str:
        authorize(principal, "audit:export")
        data = await self.list_logs(principal, limit=500, **filters)
        import csv
        import io
        import json

        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "created_at", "actor_id", "action", "resource_type", "resource_id", "ip_address", "request_id", "changes"])
        for item in data["items"]:
            writer.writerow(
                [
                    item["id"],
                    item["created_at"].isoformat() if item["created_at"] else "",
                    item["actor_id"] or "",
                    item["action"],
                    item["resource_type"],
                    item["resource_id"] or "",
                    item["ip_address"] or "",
                    item["request_id"] or "",
                    json.dumps(item["changes"], default=str) if item["changes"] else "",
                ]
            )
        return buffer.getvalue()
