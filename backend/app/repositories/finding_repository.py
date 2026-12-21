from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset_vulnerability import AssetVulnerability, AssetVulnerabilityHistory
from app.repositories.base import TenantRepository


class FindingRepository(TenantRepository[AssetVulnerability]):
    model = AssetVulnerability

    async def get_finding(self, finding_id: uuid.UUID) -> AssetVulnerability | None:
        stmt = self._base_query().where(AssetVulnerability.id == finding_id)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def get_by_asset_and_cve(self, asset_id: uuid.UUID, cve_id: uuid.UUID) -> AssetVulnerability | None:
        stmt = self._base_query().where(
            AssetVulnerability.asset_id == asset_id, AssetVulnerability.cve_id == cve_id
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_all(self) -> list[AssetVulnerability]:
        stmt = self._base_query()
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_for_asset(self, asset_id: uuid.UUID) -> list[AssetVulnerability]:
        stmt = self._base_query().where(AssetVulnerability.asset_id == asset_id)
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_for_cve(self, cve_id: uuid.UUID) -> list[AssetVulnerability]:
        stmt = self._base_query().where(AssetVulnerability.cve_id == cve_id)
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_paginated(
        self,
        *,
        status: str | None = None,
        asset_id: uuid.UUID | None = None,
        limit: int = 100,
        offset: int = 0,
        order_by_priority: bool = False,
    ) -> tuple[list[AssetVulnerability], int]:
        clauses: list[Any] = [AssetVulnerability.organization_id == self.organization_id]
        if status:
            clauses.append(AssetVulnerability.status == status)
        if asset_id:
            clauses.append(AssetVulnerability.asset_id == asset_id)
        total = int(
            (
                await self.session.execute(
                    select(func.count()).select_from(AssetVulnerability).where(*clauses)
                )
            ).scalar_one()
            or 0
        )
        stmt = select(AssetVulnerability).where(*clauses)
        if order_by_priority:
            stmt = stmt.order_by(AssetVulnerability.priority_score.desc(), AssetVulnerability.created_at.desc())
        else:
            stmt = stmt.order_by(AssetVulnerability.created_at.desc())
        stmt = stmt.limit(limit).offset(offset)
        return list((await self.session.execute(stmt)).scalars().all()), total

    def add_history(
        self,
        *,
        finding_id: uuid.UUID,
        from_status: str | None,
        to_status: str,
        actor_id: uuid.UUID | None,
        note: str | None = None,
    ) -> AssetVulnerabilityHistory:
        entry = AssetVulnerabilityHistory(
            organization_id=self.organization_id,
            asset_vulnerability_id=finding_id,
            from_status=from_status,
            to_status=to_status,
            actor_id=actor_id,
            note=note,
        )
        self.session.add(entry)
        return entry

    async def list_history(self, finding_id: uuid.UUID) -> list[AssetVulnerabilityHistory]:
        stmt = (
            select(AssetVulnerabilityHistory)
            .where(
                AssetVulnerabilityHistory.organization_id == self.organization_id,
                AssetVulnerabilityHistory.asset_vulnerability_id == finding_id,
            )
            .order_by(AssetVulnerabilityHistory.created_at.asc())
        )
        return list((await self.session.execute(stmt)).scalars().all())
