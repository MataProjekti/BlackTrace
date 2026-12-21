from __future__ import annotations

import asyncio
import uuid

from app.workers.celery_app import celery_app


@celery_app.task(name="app.workers.tasks.correlate_organization_task")
def correlate_organization_task(organization_id: str) -> dict:
    from app.core.database import AsyncSessionLocal
    from app.services.correlation_service import correlate_organization

    async def _run() -> dict:
        async with AsyncSessionLocal() as session:
            result = await correlate_organization(session, uuid.UUID(str(organization_id)), commit=True)
            await session.commit()
            return result

    return asyncio.run(_run())


@celery_app.task(name="app.workers.tasks.store_daily_score_snapshots")
def store_daily_score_snapshots() -> dict:
    from app.core.database import AsyncSessionLocal
    from app.services.dashboard_service import run_daily_snapshots

    async def _run() -> dict:
        async with AsyncSessionLocal() as session:
            return await run_daily_snapshots(session)

    return asyncio.run(_run())


@celery_app.task(name="app.workers.tasks.generate_weekly_reports")
def generate_weekly_reports() -> dict:
    from app.core.database import AsyncSessionLocal
    from app.services.report_service import generate_scheduled_reports

    async def _run() -> dict:
        async with AsyncSessionLocal() as session:
            return await generate_scheduled_reports(session, "weekly")

    return asyncio.run(_run())


@celery_app.task(name="app.workers.tasks.generate_monthly_reports")
def generate_monthly_reports() -> dict:
    from app.core.database import AsyncSessionLocal
    from app.services.report_service import generate_scheduled_reports

    async def _run() -> dict:
        async with AsyncSessionLocal() as session:
            return await generate_scheduled_reports(session, "monthly")

    return asyncio.run(_run())
