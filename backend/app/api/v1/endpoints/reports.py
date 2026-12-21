from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.services.report_service import ReportService

router = APIRouter(prefix="/reports", tags=["reports"])


def _period(period_type: str, from_: datetime | None, to: datetime | None) -> tuple[str, datetime | None, datetime | None]:
    return period_type, from_, to


@router.get("/security")
async def security_report(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    period_type: str = Query(default="weekly", alias="type", pattern="^(weekly|monthly|custom)$"),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None, alias="to"),
) -> dict:
    return await ReportService(session).get_report_data(
        principal, report_type="security", period_type=period_type, from_=from_, to=to
    )


@router.get("/vulnerability")
async def vulnerability_report(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    period_type: str = Query(default="weekly", alias="type", pattern="^(weekly|monthly|custom)$"),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None, alias="to"),
) -> dict:
    return await ReportService(session).get_report_data(
        principal, report_type="vulnerability", period_type=period_type, from_=from_, to=to
    )


@router.get("/asset-risk")
async def asset_risk_report(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    period_type: str = Query(default="weekly", alias="type", pattern="^(weekly|monthly|custom)$"),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None, alias="to"),
) -> dict:
    return await ReportService(session).get_report_data(
        principal, report_type="asset_risk", period_type=period_type, from_=from_, to=to
    )


@router.get("/incident")
async def incident_report(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    period_type: str = Query(default="weekly", alias="type", pattern="^(weekly|monthly|custom)$"),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None, alias="to"),
) -> dict:
    return await ReportService(session).get_report_data(
        principal, report_type="incident", period_type=period_type, from_=from_, to=to
    )


class ReportGenerateRequest(BaseModel):
    report_type: Literal["security", "vulnerability", "asset_risk", "incident"] = "security"
    format: Literal["pdf", "csv"] = "pdf"
    period_type: Literal["weekly", "monthly", "custom"] = "weekly"
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None

    model_config = {"populate_by_name": True}


@router.post("/generate")
async def generate_report(
    payload: ReportGenerateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await ReportService(session).generate(
        principal,
        report_type=payload.report_type,
        period_type=payload.period_type,
        fmt=payload.format,
        from_=payload.from_,
        to=payload.to,
        request=request,
    )


@router.get("/history")
async def report_history(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict]:
    return await ReportService(session).history(principal)


@router.get("/{report_id}/download")
async def download_report(
    report_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    filename, mime, content = await ReportService(session).get_file(principal, report_id)
    return Response(
        content=content,
        media_type=mime,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
