from __future__ import annotations

import asyncio

from app.workers.celery_app import celery_app


@celery_app.task(name="app.integrations.cisa.tasks.sync_kev")
def sync_kev(sync_run_id: str | None = None) -> dict:
    from app.integrations.cisa.sync import run_kev_sync

    return asyncio.run(run_kev_sync(sync_run_id=sync_run_id))
