from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.services.authz import authorize
from app.services.dashboard_service import DashboardService, store_score_snapshot

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
async def overview(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    range_key: str = Query(default="30d", alias="range", pattern="^(24h|7d|30d|90d|custom)$"),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None, alias="to"),
) -> dict:
    return await DashboardService(session).overview(principal, range_key=range_key, from_=from_, to=to)


@router.get("/alerts")
async def recent_alerts(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
) -> list[dict]:
    return await DashboardService(session).recent_alerts(principal, limit=limit, severity=severity)


@router.post("/snapshots")
async def take_snapshot(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    authorize(principal, "settings:write")
    return await store_score_snapshot(session, principal.organization_id)
