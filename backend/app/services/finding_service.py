"""Finding (asset_vulnerability) workflow, priority queue and remediation status transitions."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.events import publish_event
from app.models.asset import Asset
from app.models.asset_vulnerability import AssetVulnerability
from app.models.cve import Cve
from app.models.enums import VulnerabilityStatus
from app.repositories.finding_repository import FindingRepository
from app.services.authz import Principal, authorize
from app.services.priority import is_sla_overdue

# Explicit remediation workflow: new -> reviewed -> accepted -> remediated (reopen paths included).
ALLOWED_FINDING_TRANSITIONS: dict[str, list[str]] = {
    "needs_review": ["new", "reviewed", "remediated"],
    "new": ["reviewed", "remediated"],
    "reviewed": ["accepted", "remediated"],
    "accepted": ["remediated", "reviewed"],
    "remediated": ["new"],
}
OPEN_STATUSES = {"needs_review", "new", "reviewed"}


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def allowed_next_statuses(current: str) -> list[str]:
    return list(ALLOWED_FINDING_TRANSITIONS.get(current, []))


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


class FindingService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _load_finding(self, principal: Principal, finding_id: uuid.UUID) -> AssetVulnerability:
        repo = FindingRepository(self.session, principal.organization_id)
        finding = await repo.get_finding(finding_id)
        if finding is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
        return finding

    async def finding_dict(self, principal: Principal, finding: AssetVulnerability) -> dict[str, Any]:
        cve = (await self.session.execute(select(Cve).where(Cve.id == finding.cve_id))).scalar_one_or_none()
        asset = (
            await self.session.execute(
                select(Asset).where(
                    Asset.organization_id == principal.organization_id, Asset.id == finding.asset_id
                )
            )
        ).scalar_one_or_none()
        now = datetime.now(UTC)
        status_value = _val(finding.status)
        repo = FindingRepository(self.session, principal.organization_id)
        history = await repo.list_history(finding.id)
        return {
            "id": str(finding.id),
            "organization_id": str(finding.organization_id),
            "asset_id": str(finding.asset_id),
            "asset_hostname": asset.hostname if asset else None,
            "asset_criticality": _val(asset.criticality) if asset else None,
            "is_internet_facing": bool(asset.is_internet_facing) if asset else False,
            "cve_id": cve.cve_id if cve else None,
            "cve_row_id": str(finding.cve_id),
            "severity": _val(cve.severity) if cve else None,
            "cvss_score": cve.cvss_score if cve else None,
            "is_kev": bool(cve.is_kev) if cve else False,
            "description": cve.description if cve else None,
            "status": status_value,
            "allowed_next_statuses": allowed_next_statuses(status_value),
            "match_confidence": finding.match_confidence,
            "match_reason": finding.match_reason,
            "source_software_id": str(finding.source_software_id) if finding.source_software_id else None,
            "priority_score": finding.priority_score,
            "priority": finding.priority_components,
            "sla_due_at": finding.sla_due_at,
            "sla_overdue": is_sla_overdue(status_value, finding.sla_due_at, now, finding.accepted_until),
            "first_seen": finding.first_seen,
            "last_seen": finding.last_seen,
            "reviewed_at": finding.reviewed_at,
            "remediated_at": finding.remediated_at,
            "accepted_justification": finding.accepted_justification,
            "accepted_until": finding.accepted_until,
            "notes": finding.notes,
            "history": [
                {
                    "id": str(h.id),
                    "from_status": h.from_status,
                    "to_status": h.to_status,
                    "note": h.note,
                    "actor_id": str(h.actor_id) if h.actor_id else None,
                    "created_at": h.created_at,
                }
                for h in history
            ],
        }

    async def _apply_transition(
        self,
        principal: Principal,
        finding: AssetVulnerability,
        *,
        target: str,
        justification: str | None,
        accepted_until: datetime | None,
        note: str | None,
        now: datetime,
    ) -> None:
        repo = FindingRepository(self.session, principal.organization_id)
        current = _val(finding.status)
        if target == current:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": f"Finding is already in status {current}",
                    "current_status": current,
                    "allowed_next_statuses": allowed_next_statuses(current),
                },
            )
        allowed = ALLOWED_FINDING_TRANSITIONS.get(current, [])
        if target not in allowed:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": f"Illegal finding status transition: {current} -> {target}",
                    "current_status": current,
                    "allowed_next_statuses": allowed,
                },
            )
        if target == "accepted":
            if not (justification or "").strip():
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Accepting a risk requires a justification",
                )
            if accepted_until is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Accepting a risk requires an expiry date (accepted_until)",
                )
            until = _utc(accepted_until)
            if until is not None and until <= now:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="accepted_until must be in the future",
                )
            finding.accepted_justification = justification.strip()
            finding.accepted_until = until
        else:
            if current == "accepted":
                finding.accepted_justification = None
                finding.accepted_until = None
        if target == "reviewed":
            finding.reviewed_at = now
        if target == "remediated":
            finding.remediated_at = now
        if target == "new":
            finding.remediated_at = None
        finding.status = VulnerabilityStatus(target)
        self.session.add(finding)
        repo.add_history(
            finding_id=finding.id,
            from_status=current,
            to_status=target,
            actor_id=principal.user_id,
            note=note or justification,
        )
        await self.session.flush()

    async def _publish_score(self, principal: Principal, reason: str, extra: dict | None = None) -> None:
        from app.services.dashboard_service import store_score_snapshot

        snapshot = await store_score_snapshot(self.session, principal.organization_id)
        await publish_event(
            principal.organization_id,
            "score",
            "score.changed",
            {"reason": reason, "score": snapshot["score"], **(extra or {})},
        )

    async def transition(
        self, principal: Principal, finding_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "vulnerabilities:write")
        finding = await self._load_finding(principal, finding_id)
        before = _val(finding.status)
        now = datetime.now(UTC)
        await self._apply_transition(
            principal,
            finding,
            target=payload.status,
            justification=payload.justification,
            accepted_until=payload.accepted_until,
            note=payload.note,
            now=now,
        )
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="asset_vulnerability",
            resource_id=finding.id,
            changes={
                "before": {"status": before},
                "after": {
                    "status": payload.status,
                    "justification": finding.accepted_justification,
                    "accepted_until": finding.accepted_until.isoformat() if finding.accepted_until else None,
                },
            },
            request=request,
        )
        await self.session.commit()
        await self._publish_score(principal, "finding_status_changed", {"finding_id": str(finding.id), "status": payload.status})
        return await self.finding_dict(principal, finding)

    async def bulk_transition(self, principal: Principal, payload: Any, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "vulnerabilities:write")
        now = datetime.now(UTC)
        updated: list[str] = []
        errors: list[dict[str, str]] = []
        for raw_id in payload.finding_ids:
            try:
                finding = await self._load_finding(principal, raw_id)
                await self._apply_transition(
                    principal,
                    finding,
                    target=payload.status,
                    justification=payload.justification,
                    accepted_until=payload.accepted_until,
                    note=payload.note,
                    now=now,
                )
                updated.append(str(finding.id))
            except HTTPException as exc:
                detail = exc.detail
                if isinstance(detail, dict):
                    detail = detail.get("message", str(detail))
                errors.append({"finding_id": str(raw_id), "error": str(detail)})
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="bulk_update",
            resource_type="asset_vulnerability",
            changes={"status": payload.status, "updated": len(updated), "failed": len(errors)},
            request=request,
        )
        await self.session.commit()
        if updated:
            await self._publish_score(principal, "findings_bulk_status_changed", {"updated": len(updated)})
        return {"updated": updated, "errors": errors}

    async def priority_queue(
        self,
        principal: Principal,
        *,
        status_filter: str | None = None,
        asset_id: uuid.UUID | None = None,
        cve_id: uuid.UUID | None = None,
        overdue_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        authorize(principal, "vulnerabilities:read")
        now = datetime.now(UTC)
        clauses: list[Any] = [AssetVulnerability.organization_id == principal.organization_id]
        if status_filter:
            clauses.append(AssetVulnerability.status == status_filter)
        if asset_id:
            clauses.append(AssetVulnerability.asset_id == asset_id)
        if cve_id:
            clauses.append(AssetVulnerability.cve_id == cve_id)
        rows = list(
            (
                await self.session.execute(
                    select(AssetVulnerability, Cve, Asset)
                    .join(Cve, Cve.id == AssetVulnerability.cve_id)
                    .join(Asset, Asset.id == AssetVulnerability.asset_id)
                    .where(*clauses, Asset.organization_id == principal.organization_id, Asset.is_deleted.is_(False))
                    .order_by(AssetVulnerability.priority_score.desc(), AssetVulnerability.created_at.desc())
                )
            ).all()
        )
        items: list[dict[str, Any]] = []
        for finding, cve, asset in rows:
            f_status = _val(finding.status)
            overdue = is_sla_overdue(f_status, finding.sla_due_at, now, finding.accepted_until)
            if overdue_only and not overdue:
                continue
            items.append(
                {
                    "id": str(finding.id),
                    "asset_id": str(asset.id),
                    "asset_hostname": asset.hostname,
                    "asset_criticality": _val(asset.criticality),
                    "is_internet_facing": asset.is_internet_facing,
                    "cve_id": cve.cve_id,
                    "severity": _val(cve.severity),
                    "cvss_score": cve.cvss_score,
                    "is_kev": cve.is_kev,
                    "status": f_status,
                    "allowed_next_statuses": allowed_next_statuses(f_status),
                    "match_confidence": finding.match_confidence,
                    "match_reason": finding.match_reason,
                    "priority_score": finding.priority_score,
                    "priority": finding.priority_components,
                    "sla_due_at": finding.sla_due_at,
                    "sla_overdue": overdue,
                    "first_seen": finding.first_seen,
                }
            )
        total = len(items)
        page_items = items[max(0, offset) : max(0, offset) + max(1, min(limit, 200))]
        return {"items": page_items, "total": total, "limit": limit, "offset": offset}

    async def remediate_for_asset(self, principal: Principal, asset_id: uuid.UUID) -> int:
        """Mark open findings as remediated for a deleted/retired asset's software change is NOT automatic.

        Kept for explicit admin action only; returns number of findings still open.
        """
        authorize(principal, "vulnerabilities:read")
        count = int(
            (
                await self.session.execute(
                    select(func.count())
                    .select_from(AssetVulnerability)
                    .where(
                        AssetVulnerability.organization_id == principal.organization_id,
                        AssetVulnerability.asset_id == asset_id,
                        AssetVulnerability.status.in_([VulnerabilityStatus.needs_review, VulnerabilityStatus.new, VulnerabilityStatus.reviewed]),
                    )
                )
            ).scalar_one()
            or 0
        )
        return count


_ = timedelta
