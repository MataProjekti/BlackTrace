from __future__ import annotations

import asyncio
import uuid

from app.workers.celery_app import celery_app


@celery_app.task(name="app.simulator.tasks.execute_simulator_run")
def execute_simulator_run(run_id: str) -> dict:
    from app.core.database import AsyncSessionLocal
    from app.simulator.service import SimulatorService

    async def _run() -> dict:
        async with AsyncSessionLocal() as session:
            return await SimulatorService(session).execute_run(uuid.UUID(str(run_id)))

    return asyncio.run(_run())
