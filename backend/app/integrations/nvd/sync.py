"""NVD sync orchestration: background run rows, resumable progress, correlation trigger."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.events import publish_event
from app.core.redis_client import get_redis
from app.integrations.ingest import IngestCounts, upsert_nvd_items
from app.integrations.nvd.client import NvdClient
from app.models.enums import SyncStatus
from app.models.organization import Organization
from app.models.sync_run import SyncRun
from app.repositories.sync_run_repository import SyncRunRepository
from app.services.correlation_service import correlate_all_organizations

logger = logging.getLogger("blacktrace.integrations.nvd")

BATCH_SIZE = 200


async def _publish_sync(session: AsyncSession, run: SyncRun, event_type: str) -> None:
    data = {
        "sync_run_id": str(run.id),
        "source": run.source,
        "status": run.status.value if hasattr(run.status, "value") else str(run.status),
        "processed": run.records_processed,
        "created": run.created_count,
        "updated": run.updated_count,
        "failed": run.failed_count,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }
    if run.organization_id:
        await publish_event(run.organization_id, "sync", event_type, data)
        return
    org_ids = list((await session.execute(select(Organization.id).where(Organization.is_active.is_(True)))).scalars().all())
    for org_id in org_ids:
        await publish_event(org_id, "sync", event_type, data)


async def execute_nvd_sync(
    session: AsyncSession,
    run: SyncRun,
    *,
    days: int | None = None,
    backfill: bool = False,
    client: NvdClient | None = None,
    correlate: bool = True,
) -> SyncRun:
    settings = get_settings()
    repo = SyncRunRepository(session)
    run.status = SyncStatus.running
    run.started_at = run.started_at or datetime.now(UTC)
    run.finished_at = None
    await session.commit()
    await _publish_sync(session, run, "sync.started")

    owns_client = client is None
    nvd = client or NvdClient()
    counts = IngestCounts()
    processed_items = 0
    backfill_days = max(1, min(int(days or settings.nvd_backfill_days), 120))
    try:
        now = datetime.now(UTC)
        prev = None if (backfill or days) else await repo.latest_for_source("nvd", status=SyncStatus.success)
        if prev is not None and prev.finished_at is not None:
            since = prev.finished_at
            if since.tzinfo is None:
                since = since.replace(tzinfo=UTC)
            since -= timedelta(minutes=settings.nvd_incremental_overlap_minutes)
            iterator = nvd.iter_cves(start=since, end=now, incremental=True)
            mode = "incremental"
            raw_meta = {"mode": mode, "since": since.isoformat(), "until": now.isoformat()}
        else:
            iterator = nvd.backfill(days=backfill_days, until=now)
            mode = "backfill"
            raw_meta = {"mode": mode, "days": backfill_days, "until": now.isoformat()}
        run.raw_source = raw_meta
        await session.commit()

        buffer: list[dict] = []
        async for item in iterator:
            buffer.append(item)
            if len(buffer) >= BATCH_SIZE:
                batch = await upsert_nvd_items(session, buffer)
                counts.add(batch)
                processed_items += len(buffer)
                buffer = []
                run.created_count = counts.created
                run.updated_count = counts.updated
                run.failed_count = counts.failed
                run.records_processed = counts.created + counts.updated
                await session.commit()
                await _publish_sync(session, run, "sync.progress")
        if buffer:
            batch = await upsert_nvd_items(session, buffer)
            counts.add(batch)
            processed_items += len(buffer)
            run.created_count = counts.created
            run.updated_count = counts.updated
            run.failed_count = counts.failed
            run.records_processed = counts.created + counts.updated
            await session.commit()

        correlation_result = None
        if correlate:
            correlation_result = await correlate_all_organizations(session, commit=False)
            run.raw_source = {**raw_meta, "correlation": correlation_result}

        run.status = SyncStatus.success
        run.finished_at = datetime.now(UTC)
        run.error_message = None
        await session.commit()
        await _publish_sync(session, run, "sync.completed")
        logger.info(
            "nvd_sync_completed",
            extra={"run_id": str(run.id), "created_count": counts.created, "updated_count": counts.updated, "failed_count": counts.failed},
        )
    except Exception as exc:  # noqa: BLE001 - error summary must be persisted for operators
        await session.rollback()
        fresh = await repo.get_by_id(run.id)
        if fresh is not None:
            fresh.status = SyncStatus.failed
            fresh.finished_at = datetime.now(UTC)
            fresh.error_message = f"{type(exc).__name__}: {str(exc)[:500]}"
            fresh.created_count = counts.created
            fresh.updated_count = counts.updated
            fresh.failed_count = counts.failed
            fresh.records_processed = counts.created + counts.updated
            await session.commit()
            await _publish_sync(session, fresh, "sync.failed")
            logger.error("nvd_sync_failed", extra={"run_id": str(fresh.id), "error": fresh.error_message})
            return fresh
    finally:
        if owns_client:
            await nvd.aclose()
    return run


async def run_nvd_sync(
    *,
    sync_run_id: str | None = None,
    days: int | None = None,
    backfill: bool = False,
    organization_id: uuid.UUID | None = None,
    client: NvdClient | None = None,
    session: AsyncSession | None = None,
) -> dict:
    """Entry point for Celery tasks and CLI. Owns its session unless one is passed (tests)."""
    if session is not None:
        return await _run_with_session(session, sync_run_id, days, backfill, organization_id, client)
    from app.core.database import AsyncSessionLocal

    async with AsyncSessionLocal() as new_session:
        return await _run_with_session(new_session, sync_run_id, days, backfill, organization_id, client)


async def _run_with_session(
    session: AsyncSession,
    sync_run_id: str | None,
    days: int | None,
    backfill: bool,
    organization_id: uuid.UUID | None,
    client: NvdClient | None,
) -> dict:
    repo = SyncRunRepository(session)
    run: SyncRun | None = None
    if sync_run_id:
        try:
            run = await repo.get_by_id(uuid.UUID(str(sync_run_id)))
        except ValueError:
            run = None
    if run is None:
        run = await repo.create(source="nvd", organization_id=organization_id)
        await session.commit()
    result = await execute_nvd_sync(session, run, days=days, backfill=backfill, client=client)
    return {
        "sync_run_id": str(result.id),
        "source": result.source,
        "status": result.status.value if hasattr(result.status, "value") else str(result.status),
        "created": result.created_count,
        "updated": result.updated_count,
        "failed": result.failed_count,
        "error": result.error_message,
    }


_ = get_redis  # Redis is reached through publish_event; kept for dependency visibility.
