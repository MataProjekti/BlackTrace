"""Celery tasks for the NVD sync. Also re-exported by the legacy path
`app.integrations.nvd.tasks.incremental_sync` referenced in docs."""

from __future__ import annotations

import asyncio
import logging

from app.workers.celery_app import celery_app

logger = logging.getLogger("blacktrace.integrations.nvd")


@celery_app.task(name="app.integrations.nvd.tasks.incremental_sync")
def incremental_sync(days: int | None = None, sync_run_id: str | None = None) -> dict:
    from app.integrations.nvd.sync import run_nvd_sync

    return asyncio.run(run_nvd_sync(sync_run_id=sync_run_id, days=days))


@celery_app.task(name="app.integrations.nvd.tasks.backfill")
def backfill(days: int = 120, sync_run_id: str | None = None) -> dict:
    from app.integrations.nvd.sync import run_nvd_sync

    return asyncio.run(run_nvd_sync(sync_run_id=sync_run_id, days=days, backfill=True))
