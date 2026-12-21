from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from app.models.enums import SyncStatus
from app.models.sync_run import SyncRun
from app.repositories.base import TenantRepository


class SyncRunRepository:
    """Sync runs are global (organization_id NULL) or tenant-scoped for manual triggers."""

    def __init__(self, session) -> None:
        self.session = session

    async def get_by_id(self, run_id: uuid.UUID) -> SyncRun | None:
        return (await self.session.execute(select(SyncRun).where(SyncRun.id == run_id))).scalar_one_or_none()

    async def create(self, *, source: str, organization_id: uuid.UUID | None = None, raw_source: dict | None = None) -> SyncRun:
        run = SyncRun(
            organization_id=organization_id,
            source=source,
            status=SyncStatus.running,
            started_at=datetime.now(UTC),
            raw_source=raw_source,
        )
        self.session.add(run)
        await self.session.flush()
        return run

    async def latest_for_source(self, source: str, *, status: SyncStatus | None = SyncStatus.success) -> SyncRun | None:
        stmt = select(SyncRun).where(SyncRun.source == source, SyncRun.organization_id.is_(None))
        if status is not None:
            stmt = stmt.where(SyncRun.status == status)
        stmt = stmt.order_by(SyncRun.started_at.desc()).limit(1)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_recent(self, *, organization_id: uuid.UUID | None = None, limit: int = 20) -> list[SyncRun]:
        stmt = select(SyncRun)
        if organization_id is not None:
            stmt = stmt.where(
                (SyncRun.organization_id == organization_id) | (SyncRun.organization_id.is_(None))
            )
        stmt = stmt.order_by(SyncRun.started_at.desc()).limit(limit)
        return list((await self.session.execute(stmt)).scalars().all())


class TenantSyncRunRepository(TenantRepository[SyncRun]):
    model = SyncRun
