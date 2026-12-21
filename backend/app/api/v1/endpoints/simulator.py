from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.simulator.service import SimulatorService

router = APIRouter(prefix="/simulator", tags=["simulator"])


class SimulatorRunRequest(BaseModel):
    scenario: str = Field(min_length=1, max_length=100)
    speed_multiplier: float = Field(default=1.0, ge=1, le=50)
    duration_seconds: int | None = Field(default=None, ge=5, le=1800)
    seed: int | None = Field(default=None, ge=0, le=2**31 - 1)


@router.get("/scenarios")
async def list_scenarios(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict]:
    return SimulatorService(session).list_scenarios(principal)


@router.post("/runs", status_code=201)
async def start_run(
    payload: SimulatorRunRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await SimulatorService(session).start_run(
        principal,
        scenario=payload.scenario,
        speed_multiplier=payload.speed_multiplier,
        duration_seconds=payload.duration_seconds,
        seed=payload.seed,
        request=request,
    )


@router.get("/runs")
async def list_runs(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict]:
    return await SimulatorService(session).list_runs(principal)


@router.post("/runs/{run_id}/stop")
async def stop_run(
    run_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await SimulatorService(session).stop_run(principal, run_id, request=request)


@router.delete("/data")
async def reset_simulated_data(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await SimulatorService(session).reset_simulated_data(principal, request=request)
