from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import get_request_id
from app.core.database import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict[str, str | None]:
    return {"status": "ok", "request_id": get_request_id()}


@router.get("/ready")
async def ready(session: Annotated[AsyncSession, Depends(get_db)]) -> JSONResponse:
    try:
        await session.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unavailable",
                "database": "disconnected",
                "request_id": get_request_id(),
            },
        )

    return JSONResponse(
        status_code=200,
        content={
            "status": "ready",
            "database": "connected",
            "request_id": get_request_id(),
        },
    )
