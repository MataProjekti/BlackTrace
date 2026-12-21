from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.models.lab import WebsiteAnalysis
from app.services.authz import authorize
from app.services.website_service import WebsiteService

router = APIRouter(prefix="/website", tags=["website-attack-simulator"])


class AnalyzeRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class SimulateRequest(BaseModel):
    url: str | None = Field(default=None, max_length=2048)
    analysis_id: str | None = Field(default=None, max_length=64)
    sandbox: bool = False


@router.post("/analyze")
async def analyze_website(
    payload: AnalyzeRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteService(session).analyze(principal, url=payload.url, request=request)


@router.post("/sandbox")
async def sandbox_analysis(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteService(session).sandbox(principal)


@router.post("/simulate")
async def simulate_attack(
    payload: SimulateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteService(session).simulate(
        principal,
        url=payload.url,
        analysis_id=payload.analysis_id,
        sandbox=payload.sandbox,
        request=request,
    )


@router.get("/analyses")
async def list_analyses(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[dict[str, Any]]:
    authorize(principal, "simulator:read")
    rows = list(
        (
            await session.execute(
                select(WebsiteAnalysis)
                .where(WebsiteAnalysis.organization_id == principal.organization_id)
                .order_by(WebsiteAnalysis.created_at.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": str(row.id),
            "url": row.url,
            "hostname": row.hostname,
            "scheme": row.scheme,
            "risk_level": row.risk_level,
            "risk_score": row.risk_score,
            "is_simulated": row.is_simulated,
            "source": row.source,
            "created_at": row.created_at,
        }
        for row in rows
    ]
