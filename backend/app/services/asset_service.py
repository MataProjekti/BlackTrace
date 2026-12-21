"""Asset inventory service with tenant isolation, history, software rescan and relationships."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.config import get_settings
from app.core.events import publish_event
from app.models.asset import Asset
from app.models.asset_relationship import AssetRelationship
from app.models.asset_software import AssetSoftware
from app.models.asset_vulnerability import AssetVulnerability
from app.models.cve import Cve
from app.models.cve_affected_product import CveAffectedProduct
from app.models.enums import AssetCriticality, AssetStatus, RelationshipType
from app.models.incident import Incident
from app.models.incident_asset import IncidentAsset
from app.models.score_snapshot import ConfigFinding
from app.repositories.asset_repository import AssetRepository
from app.repositories.finding_repository import FindingRepository
from app.services.authz import Principal, authorize
from app.services.correlation_service import correlate_organization

logger = logging.getLogger("blacktrace.assets")


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def _asset_dict(asset: Asset) -> dict[str, Any]:
    return {
        "id": str(asset.id),
        "hostname": asset.hostname,
        "ip_address": asset.ip_address,
        "asset_type": asset.asset_type,
        "os": asset.os,
        "environment": asset.environment,
        "status": _val(asset.status),
        "criticality": _val(asset.criticality),
        "owner_team": asset.owner_team,
        "is_internet_facing": asset.is_internet_facing,
        "description": asset.description,
        "is_simulated": asset.is_simulated,
        "created_at": asset.created_at.isoformat() if asset.created_at else None,
        "updated_at": asset.updated_at.isoformat() if asset.updated_at else None,
    }


async def schedule_correlation(session: AsyncSession, organization_id: uuid.UUID) -> dict | None:
    """Run correlation inline in tests/dev; enqueue a Celery task in production."""
    settings = get_settings()
    if settings.inline_tasks:
        return await correlate_organization(session, organization_id, commit=True)
    try:
        from app.workers.tasks import correlate_organization_task

        correlate_organization_task.delay(str(organization_id))
        return None
    except Exception:  # pragma: no cover - broker unavailable fallback
        logger.warning("correlation_enqueue_failed_fallback_inline")
        asyncio.get_running_loop().create_task(
            _correlate_background(organization_id)
        )
        return None


async def _correlate_background(organization_id: uuid.UUID) -> None:
    from app.core.database import AsyncSessionLocal

    async with AsyncSessionLocal() as session:
        await correlate_organization(session, organization_id, commit=True)


class AssetService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def _repo(self, principal: Principal) -> AssetRepository:
        return AssetRepository(self.session, principal.organization_id)

    async def _publish(self, principal: Principal, event_type: str, asset: Asset) -> None:
        await publish_event(principal.organization_id, "assets", event_type, _asset_dict(asset))

    async def list_assets(
        self,
        principal: Principal,
        *,
        q: str | None = None,
        status_filter: str | None = None,
        criticality: str | None = None,
        asset_type: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        authorize(principal, "assets:read")
        page = max(1, page)
        page_size = max(1, min(page_size, 200))
        assets, total = await self._repo(principal).list_assets(
            q=q,
            status=status_filter,
            criticality=criticality,
            asset_type=asset_type,
            limit=page_size,
            offset=(page - 1) * page_size,
        )
        return {
            "items": [_asset_dict(a) for a in assets],
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": (total + page_size - 1) // page_size if page_size else 0,
        }

    async def create_asset(self, principal: Principal, payload: Any, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "assets:write")
        repo = self._repo(principal)
        if await repo.get_by_hostname(payload.hostname) is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An asset with this hostname already exists")
        asset = Asset(
            organization_id=principal.organization_id,
            hostname=payload.hostname.strip(),
            asset_type=payload.asset_type,
            ip_address=payload.ip_address,
            os=payload.os,
            environment=payload.environment,
            status=payload.status,
            criticality=payload.criticality,
            owner_team=payload.owner_team,
            is_internet_facing=payload.is_internet_facing,
            description=payload.description,
            is_simulated=False,
        )
        repo.add(asset)
        await self.session.flush()
        if getattr(payload, "software", None):
            await repo.replace_software(asset.id, [s.model_dump() for s in payload.software])
        repo.add_change(asset_id=asset.id, change_type="created", changed_by=principal.user_id, changes={"hostname": asset.hostname})
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="create",
            resource_type="asset",
            resource_id=asset.id,
            changes={"after": _asset_dict(asset)},
            request=request,
        )
        await self.session.commit()
        if getattr(payload, "software", None):
            await schedule_correlation(self.session, principal.organization_id)
        await self._publish(principal, "asset.created", asset)
        return await self.get_asset(principal, asset.id)

    async def get_asset(self, principal: Principal, asset_id: uuid.UUID) -> dict[str, Any]:
        authorize(principal, "assets:read")
        repo = self._repo(principal)
        asset = await repo.get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

        software = await repo.list_software(asset_id)
        finding_repo = FindingRepository(self.session, principal.organization_id)
        findings = await finding_repo.list_for_asset(asset_id)
        finding_rows: list[dict[str, Any]] = []
        if findings:
            cves = list(
                (await self.session.execute(select(Cve).where(Cve.id.in_([f.cve_id for f in findings])))).scalars().all()
            )
            cve_by_id = {c.id: c for c in cves}
            for f in findings:
                cve = cve_by_id.get(f.cve_id)
                finding_rows.append(
                    {
                        "id": str(f.id),
                        "cve_id": cve.cve_id if cve else None,
                        "severity": _val(cve.severity) if cve else None,
                        "cvss_score": cve.cvss_score if cve else None,
                        "is_kev": bool(cve.is_kev) if cve else False,
                        "status": _val(f.status),
                        "match_confidence": f.match_confidence,
                        "match_reason": f.match_reason,
                        "priority_score": f.priority_score,
                        "sla_due_at": f.sla_due_at,
                    }
                )

        relationships = await repo.list_relationships()
        all_assets = {a.id: a for a in await repo.list_all_active()}
        rel_rows: list[dict[str, Any]] = []
        for rel in relationships:
            if rel.source_asset_id != asset_id and rel.target_asset_id != asset_id:
                continue
            source = all_assets.get(rel.source_asset_id)
            target = all_assets.get(rel.target_asset_id)
            rel_rows.append(
                {
                    "id": str(rel.id),
                    "source_asset_id": str(rel.source_asset_id),
                    "target_asset_id": str(rel.target_asset_id),
                    "source_hostname": source.hostname if source else None,
                    "target_hostname": target.hostname if target else None,
                    "relation_type": _val(rel.relation_type),
                    "protocol": rel.protocol,
                    "port": rel.port,
                    "notes": rel.notes,
                    "direction": "outgoing" if rel.source_asset_id == asset_id else "incoming",
                    "recorded": True,
                }
            )

        config_findings = await repo.list_config_findings(asset_id)
        history = await repo.list_change_history(asset_id)

        links = list(
            (
                await self.session.execute(
                    select(IncidentAsset).where(
                        IncidentAsset.organization_id == principal.organization_id,
                        IncidentAsset.asset_id == asset_id,
                    )
                )
            ).scalars().all()
        )
        incidents: list[dict[str, Any]] = []
        if links:
            inc_rows = list(
                (
                    await self.session.execute(
                        select(Incident).where(
                            Incident.organization_id == principal.organization_id,
                            Incident.id.in_([link.incident_id for link in links]),
                            Incident.is_deleted.is_(False),
                        )
                    )
                ).scalars().all()
            )
            incidents = [
                {
                    "id": str(i.id),
                    "title": i.title,
                    "severity": _val(i.severity),
                    "status": _val(i.status),
                    "is_simulated": i.is_simulated,
                    "detected_at": i.detected_at,
                }
                for i in inc_rows
            ]

        return {
            **_asset_dict(asset),
            "software": [
                {
                    "id": str(s.id),
                    "name": s.name,
                    "version": s.version,
                    "vendor": s.vendor,
                    "cpe": s.cpe,
                    "part": s.part,
                    "detected_at": s.detected_at,
                }
                for s in software
            ],
            "vulnerabilities": finding_rows,
            "relationships": rel_rows,
            "config_findings": [
                {
                    "id": str(c.id),
                    "title": c.title,
                    "description": c.description,
                    "severity": _val(c.severity),
                    "status": _val(c.status),
                    "is_simulated": c.is_simulated,
                    "source": c.source,
                    "created_at": c.created_at,
                }
                for c in config_findings
            ],
            "history": [
                {
                    "id": str(h.id),
                    "change_type": h.change_type,
                    "changes": h.changes,
                    "changed_by": str(h.changed_by) if h.changed_by else None,
                    "created_at": h.created_at,
                }
                for h in history
            ],
            "incidents": incidents,
        }

    async def update_asset(
        self, principal: Principal, asset_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "assets:write")
        repo = self._repo(principal)
        asset = await repo.get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        before = _asset_dict(asset)
        fields = set(getattr(payload, "model_fields_set", set()))
        if "hostname" in fields and payload.hostname is not None:
            normalized = payload.hostname.strip()
            if normalized.lower() != asset.hostname.lower():
                existing = await repo.get_by_hostname(normalized)
                if existing is not None and existing.id != asset.id:
                    raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An asset with this hostname already exists")
            asset.hostname = normalized
        for field in ["asset_type", "ip_address", "os", "environment", "status", "criticality", "owner_team", "is_internet_facing", "description"]:
            if field in fields:
                value = getattr(payload, field)
                if field in {"asset_type", "status", "criticality", "is_internet_facing"} and value is None:
                    continue
                setattr(asset, field, value)
        after = _asset_dict(asset)
        repo.add_change(asset_id=asset.id, change_type="updated", changed_by=principal.user_id, changes={"before": before, "after": after})
        self.session.add(asset)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="asset",
            resource_id=asset.id,
            changes={"before": before, "after": after},
            request=request,
        )
        await self.session.commit()
        await self._publish(principal, "asset.updated", asset)
        return await self.get_asset(principal, asset.id)

    async def delete_asset(self, principal: Principal, asset_id: uuid.UUID, *, request: Any = None) -> None:
        authorize(principal, "assets:delete")
        repo = self._repo(principal)
        asset = await repo.get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        asset.is_deleted = True
        asset.deleted_at = datetime.now(UTC)
        repo.add_change(asset_id=asset.id, change_type="deleted", changed_by=principal.user_id, changes=None)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="delete",
            resource_type="asset",
            resource_id=asset.id,
            changes={"soft_deleted": True},
            request=request,
        )
        await self.session.commit()
        await self._publish(principal, "asset.deleted", asset)

    async def replace_software(
        self, principal: Principal, asset_id: uuid.UUID, items: list[dict[str, Any]], *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "assets:write")
        repo = self._repo(principal)
        asset = await repo.get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        before = [{"name": s.name, "version": s.version, "vendor": s.vendor, "cpe": s.cpe} for s in await repo.list_software(asset_id)]
        rows = await repo.replace_software(asset_id, items)
        after = [{"name": s.name, "version": s.version, "vendor": s.vendor, "cpe": s.cpe} for s in rows]
        repo.add_change(asset_id=asset_id, change_type="software_changed", changed_by=principal.user_id, changes={"before": before, "after": after})
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="asset_software",
            resource_id=asset_id,
            changes={"before": before, "after": after},
            request=request,
        )
        await self.session.commit()
        correlation = await schedule_correlation(self.session, principal.organization_id)
        if correlation is not None:
            await publish_event(principal.organization_id, "score", "score.changed", {"reason": "software_changed", "asset_id": str(asset_id)})
        return await self.get_asset(principal, asset_id)

    async def rescan(self, principal: Principal, asset_id: uuid.UUID, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "assets:write")
        repo = self._repo(principal)
        asset = await repo.get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="rescan_requested",
            resource_type="asset",
            resource_id=asset.id,
            changes=None,
            request=request,
        )
        await self.session.commit()
        correlation = await schedule_correlation(self.session, principal.organization_id)
        await publish_event(principal.organization_id, "score", "score.changed", {"reason": "asset_rescan", "asset_id": str(asset_id)})
        return {"asset_id": str(asset_id), "status": "completed" if correlation is not None else "queued", "correlation": correlation}

    # ------------------------------------------------------------- relationships
    async def list_relationships(self, principal: Principal) -> list[dict[str, Any]]:
        authorize(principal, "assets:read")
        repo = self._repo(principal)
        relations = await repo.list_relationships()
        assets = {a.id: a for a in await repo.list_all_active()}
        out: list[dict[str, Any]] = []
        for rel in relations:
            source = assets.get(rel.source_asset_id)
            target = assets.get(rel.target_asset_id)
            if source is None or target is None:
                continue
            out.append(
                {
                    "id": str(rel.id),
                    "source_asset_id": str(rel.source_asset_id),
                    "target_asset_id": str(rel.target_asset_id),
                    "source_hostname": source.hostname,
                    "target_hostname": target.hostname,
                    "relation_type": _val(rel.relation_type),
                    "protocol": rel.protocol,
                    "port": rel.port,
                    "notes": rel.notes,
                    "recorded": True,
                }
            )
        return out

    async def create_relationship(
        self, principal: Principal, source_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "assets:write")
        repo = self._repo(principal)
        source = await repo.get_active(source_id)
        target = await repo.get_active(payload.target_asset_id)
        if source is None or target is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        if source.id == target.id:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="An asset cannot relate to itself")
        existing = (
            await self.session.execute(
                select(AssetRelationship).where(
                    AssetRelationship.organization_id == principal.organization_id,
                    AssetRelationship.source_asset_id == source.id,
                    AssetRelationship.target_asset_id == target.id,
                    AssetRelationship.relation_type == payload.relation_type,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Relationship already recorded")
        rel = AssetRelationship(
            organization_id=principal.organization_id,
            source_asset_id=source.id,
            target_asset_id=target.id,
            relation_type=RelationshipType(payload.relation_type),
            protocol=payload.protocol,
            port=payload.port,
            notes=payload.notes,
        )
        self.session.add(rel)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="create",
            resource_type="asset_relationship",
            resource_id=rel.id,
            changes={"source": source.hostname, "target": target.hostname, "type": _val(rel.relation_type)},
            request=request,
        )
        await self.session.commit()
        return {
            "id": str(rel.id),
            "source_asset_id": str(source.id),
            "target_asset_id": str(target.id),
            "source_hostname": source.hostname,
            "target_hostname": target.hostname,
            "relation_type": _val(rel.relation_type),
            "protocol": rel.protocol,
            "port": rel.port,
            "notes": rel.notes,
            "recorded": True,
        }

    async def delete_relationship(self, principal: Principal, relationship_id: uuid.UUID, *, request: Any = None) -> None:
        authorize(principal, "assets:write")
        rel = (
            await self.session.execute(
                select(AssetRelationship).where(
                    AssetRelationship.organization_id == principal.organization_id,
                    AssetRelationship.id == relationship_id,
                )
            )
        ).scalar_one_or_none()
        if rel is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Relationship not found")
        await self.session.delete(rel)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="delete",
            resource_type="asset_relationship",
            resource_id=relationship_id,
            changes=None,
            request=request,
        )
        await self.session.commit()

    # ------------------------------------------------------------- config findings
    async def create_config_finding(
        self, principal: Principal, asset_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "assets:write")
        asset = await self._repo(principal).get_active(asset_id)
        if asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        finding = ConfigFinding(
            organization_id=principal.organization_id,
            asset_id=asset_id,
            title=payload.title.strip(),
            description=payload.description,
            severity=payload.severity,
            status=payload.status,
            is_simulated=False,
            source="manual",
        )
        self.session.add(finding)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="create",
            resource_type="config_finding",
            resource_id=finding.id,
            changes={"asset_id": str(asset_id), "title": finding.title, "severity": finding.severity},
            request=request,
        )
        await self.session.commit()
        return {
            "id": str(finding.id),
            "asset_id": str(asset_id),
            "title": finding.title,
            "severity": finding.severity,
            "status": finding.status,
            "is_simulated": finding.is_simulated,
        }

    async def update_config_finding(
        self, principal: Principal, finding_id: uuid.UUID, payload: Any, *, request: Any = None
    ) -> dict[str, Any]:
        authorize(principal, "assets:write")
        finding = (
            await self.session.execute(
                select(ConfigFinding).where(
                    ConfigFinding.organization_id == principal.organization_id, ConfigFinding.id == finding_id
                )
            )
        ).scalar_one_or_none()
        if finding is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Configuration finding not found")
        before = finding.status
        finding.status = payload.status
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="update",
            resource_type="config_finding",
            resource_id=finding.id,
            changes={"before": {"status": before}, "after": {"status": finding.status}},
            request=request,
        )
        await self.session.commit()
        return {
            "id": str(finding.id),
            "asset_id": str(finding.asset_id) if finding.asset_id else None,
            "title": finding.title,
            "severity": finding.severity,
            "status": finding.status,
            "is_simulated": finding.is_simulated,
        }

    # ------------------------------------------------------------- autocomplete / import
    async def known_products(self, principal: Principal, *, q: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        authorize(principal, "assets:read")
        stmt = select(CveAffectedProduct.vendor, CveAffectedProduct.product).distinct()
        if q:
            pattern = f"%{q.strip()}%"
            stmt = stmt.where(
                func.lower(CveAffectedProduct.product).like(pattern.lower())
                | func.lower(CveAffectedProduct.vendor).like(pattern.lower())
            )
        stmt = stmt.order_by(CveAffectedProduct.vendor.asc(), CveAffectedProduct.product.asc()).limit(max(1, min(limit, 100)))
        rows = (await self.session.execute(stmt)).all()
        return [{"vendor": vendor, "product": product, "label": f"{vendor} {product}".strip()} for vendor, product in rows]

    async def import_assets(self, principal: Principal, rows: list[Any], *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "assets:write")
        repo = self._repo(principal)
        created: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        seen: set[str] = set()
        for index, row in enumerate(rows, start=1):
            hostname = (row.hostname or "").strip()
            if not hostname:
                errors.append({"row": index, "error": "hostname is required"})
                continue
            key = hostname.lower()
            if key in seen:
                errors.append({"row": index, "hostname": hostname, "error": "duplicate hostname in import file"})
                continue
            seen.add(key)
            if await repo.get_by_hostname(hostname) is not None:
                errors.append({"row": index, "hostname": hostname, "error": "asset with this hostname already exists"})
                continue
            try:
                asset = Asset(
                    organization_id=principal.organization_id,
                    hostname=hostname,
                    asset_type=row.asset_type or "server",
                    ip_address=row.ip_address,
                    os=row.os,
                    criticality=AssetCriticality(row.criticality),
                    status=AssetStatus(row.status),
                    owner_team=row.owner_team,
                    is_internet_facing=bool(row.is_internet_facing),
                    is_simulated=False,
                )
                repo.add(asset)
                await self.session.flush()
                repo.add_change(asset_id=asset.id, change_type="created", changed_by=principal.user_id, changes={"source": "csv_import"})
                created.append(_asset_dict(asset))
            except Exception as exc:  # noqa: BLE001 - per-row error surface
                errors.append({"row": index, "hostname": hostname, "error": str(exc)[:200]})
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="import",
            resource_type="asset",
            changes={"created": len(created), "failed": len(errors)},
            request=request,
        )
        await self.session.commit()
        return {"created": created, "errors": errors, "created_count": len(created), "error_count": len(errors)}


_ = AssetSoftware
