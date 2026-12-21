"""CISA KEV sync orchestration."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import publish_event
from app.integrations.cisa.client import CisaKevClient
from app.integrations.ingest import IngestCounts, apply_kev_entries
from app.integrations.nvd.sync import _publish_sync
from app.models.enums import SyncStatus
from app.models.sync_run import SyncRun
from app.repositories.sync_run_repository import SyncRunRepository
from app.services.correlation_service import correlate_all_organizations

logger = logging.getLogger("blacktrace.integrations.cisa")


async def execute_kev_sync(
    session: AsyncSession,
    run: SyncRun,
    *,
    client: CisaKevClient | None = None,
    correlate: bool = True,
) -> SyncRun:
    repo = SyncRunRepository(session)
    run.status = SyncStatus.running
    run.started_at = run.started_at or datetime.now(UTC)
    run.finished_at = None
    await session.commit()
    await _publish_sync(session, run, "sync.started")

    owns_client = client is None
    kev = client or CisaKevClient()
    counts = IngestCounts()
    try:
        entries = await kev.fetch_catalog()
        batch_size = 500
        for start in range(0, len(entries), batch_size):
            batch = await apply_kev_entries(session, entries[start : start + batch_size])
            counts.add(batch)
        run.created_count = counts.created
        run.updated_count = counts.updated
        run.failed_count = counts.failed
        run.records_processed = counts.created + counts.updated
        run.raw_source = {"entries": len(entries)}

        correlation_result = None
        if correlate:
            correlation_result = await correlate_all_organizations(session, commit=False)
            run.raw_source = {"entries": len(entries), "correlation": correlation_result}

        run.status = SyncStatus.success
        run.finished_at = datetime.now(UTC)
        run.error_message = None
        await session.commit()
        await _publish_sync(session, run, "sync.completed")
        logger.info("kev_sync_completed", extra={"run_id": str(run.id), "entries": len(entries)})
    except Exception as exc:  # noqa: BLE001 - persist error summary for operators
        await session.rollback()
        fresh = await repo.get_by_id(run.id)
        if fresh is not None:
            fresh.status = SyncStatus.failed
            fresh.finished_at = datetime.now(UTC)
            fresh.error_message = f"{type(exc).__name__}: {str(exc)[:500]}"
            await session.commit()
            await _publish_sync(session, fresh, "sync.failed")
            logger.error("kev_sync_failed", extra={"run_id": str(fresh.id), "error": fresh.error_message})
            return fresh
    finally:
        if owns_client:
            await kev.aclose()
    return run


async def run_kev_sync(
    *,
    sync_run_id: str | None = None,
    organization_id: uuid.UUID | None = None,
    client: CisaKevClient | None = None,
    session: AsyncSession | None = None,
    correlate: bool = True,
) -> dict:
    if session is not None:
        return await _run_with_session(session, sync_run_id, organization_id, client, correlate)
    from app.core.database import AsyncSessionLocal

    async with AsyncSessionLocal() as new_session:
        return await _run_with_session(new_session, sync_run_id, organization_id, client, correlate)


async def _run_with_session(
    session: AsyncSession,
    sync_run_id: str | None,
    organization_id: uuid.UUID | None,
    client: CisaKevClient | None,
    correlate: bool,
) -> dict:
    repo = SyncRunRepository(session)
    run: SyncRun | None = None
    if sync_run_id:
        try:
            run = await repo.get_by_id(uuid.UUID(str(sync_run_id)))
        except ValueError:
            run = None
    if run is None:
        run = await repo.create(source="cisa_kev", organization_id=organization_id)
        await session.commit()
    result = await execute_kev_sync(session, run, client=client, correlate=correlate)
    return {
        "sync_run_id": str(result.id),
        "source": result.source,
        "status": result.status.value if hasattr(result.status, "value") else str(result.status),
        "created": result.created_count,
        "updated": result.updated_count,
        "failed": result.failed_count,
        "error": result.error_message,
    }


_ = publish_event
