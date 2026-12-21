from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.asset_change_history import AssetChangeHistory
from app.models.asset_relationship import AssetRelationship
from app.models.asset_software import AssetSoftware
from app.models.score_snapshot import ConfigFinding
from app.repositories.base import TenantRepository


class AssetRepository(TenantRepository[Asset]):
    model = Asset

    async def get_active(self, asset_id: uuid.UUID) -> Asset | None:
        stmt = self._base_query().where(Asset.id == asset_id, Asset.is_deleted.is_(False))
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def get_by_hostname(self, hostname: str) -> Asset | None:
        stmt = self._base_query().where(func.lower(Asset.hostname) == hostname.lower(), Asset.is_deleted.is_(False))
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_assets(
        self,
        *,
        q: str | None = None,
        status: str | None = None,
        criticality: str | None = None,
        asset_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[Asset], int]:
        clauses: list[Any] = [Asset.organization_id == self.organization_id, Asset.is_deleted.is_(False)]
        if q:
            pattern = f"%{q.strip()}%"
            clauses.append(
                or_(Asset.hostname.ilike(pattern), Asset.ip_address.ilike(pattern), Asset.owner_team.ilike(pattern))
            )
        if status:
            clauses.append(Asset.status == status)
        if criticality:
            clauses.append(Asset.criticality == criticality)
        if asset_type:
            clauses.append(Asset.asset_type == asset_type)
        total = int(
            (await self.session.execute(select(func.count()).select_from(Asset).where(*clauses))).scalar_one() or 0
        )
        stmt = (
            select(Asset)
            .where(*clauses)
            .order_by(Asset.criticality.asc(), Asset.hostname.asc())
            .limit(limit)
            .offset(offset)
        )
        return list((await self.session.execute(stmt)).scalars().all()), total

    async def list_all_active(self) -> list[Asset]:
        stmt = self._base_query().where(Asset.is_deleted.is_(False)).order_by(Asset.hostname.asc())
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_software(self, asset_id: uuid.UUID | None = None) -> list[AssetSoftware]:
        stmt = select(AssetSoftware).where(AssetSoftware.organization_id == self.organization_id)
        if asset_id is not None:
            stmt = stmt.where(AssetSoftware.asset_id == asset_id)
        stmt = stmt.order_by(AssetSoftware.name.asc())
        return list((await self.session.execute(stmt)).scalars().all())

    async def replace_software(self, asset_id: uuid.UUID, items: list[dict[str, Any]]) -> list[AssetSoftware]:
        await self.session.execute(
            delete(AssetSoftware).where(
                AssetSoftware.organization_id == self.organization_id, AssetSoftware.asset_id == asset_id
            )
        )
        rows: list[AssetSoftware] = []
        seen: set[tuple] = set()
        for item in items:
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            key = (name.lower(), str(item.get("version") or "").strip().lower(), str(item.get("vendor") or "").strip().lower())
            if key in seen:
                continue
            seen.add(key)
            row = AssetSoftware(
                organization_id=self.organization_id,
                asset_id=asset_id,
                name=name[:255],
                version=(str(item["version"]).strip()[:128] if item.get("version") else None),
                vendor=(str(item["vendor"]).strip()[:255] if item.get("vendor") else None),
                cpe=(str(item["cpe"]).strip()[:512] if item.get("cpe") else None),
                part=(str(item["part"]).strip()[:8] if item.get("part") else None),
                detected_at=datetime.now(UTC),
            )
            self.session.add(row)
            rows.append(row)
        await self.session.flush()
        return rows

    async def list_relationships(self) -> list[AssetRelationship]:
        stmt = select(AssetRelationship).where(AssetRelationship.organization_id == self.organization_id)
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_config_findings(self, asset_id: uuid.UUID | None = None) -> list[ConfigFinding]:
        stmt = select(ConfigFinding).where(ConfigFinding.organization_id == self.organization_id)
        if asset_id is not None:
            stmt = stmt.where(ConfigFinding.asset_id == asset_id)
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_change_history(self, asset_id: uuid.UUID, limit: int = 100) -> list[AssetChangeHistory]:
        stmt = (
            select(AssetChangeHistory)
            .where(
                AssetChangeHistory.organization_id == self.organization_id,
                AssetChangeHistory.asset_id == asset_id,
            )
            .order_by(AssetChangeHistory.created_at.desc())
            .limit(limit)
        )
        return list((await self.session.execute(stmt)).scalars().all())

    def add_change(self, *, asset_id: uuid.UUID, change_type: str, changed_by: uuid.UUID | None, changes: dict | None) -> AssetChangeHistory:
        entry = AssetChangeHistory(
            organization_id=self.organization_id,
            asset_id=asset_id,
            changed_by=changed_by,
            change_type=change_type,
            changes=changes,
        )
        self.session.add(entry)
        return entry
