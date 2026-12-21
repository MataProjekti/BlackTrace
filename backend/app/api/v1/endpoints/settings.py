from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.services.settings_service import SettingsService

router = APIRouter(prefix="/settings", tags=["settings"])


class SecuritySettingsUpdate(BaseModel):
    session_timeout_minutes: int | None = Field(default=None, ge=5, le=480)
    default_difficulty: Literal["beginner", "intermediate", "advanced", "expert"] | None = None
    allow_member_invites: bool | None = None


class OrgSettingsUpdate(BaseModel):
    sla_days: dict[str, int] | None = None
    kev_sla_days: int | None = Field(default=None, ge=1, le=90)
    security_settings: SecuritySettingsUpdate | None = None


@router.get("/org")
async def get_org_settings(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await SettingsService(session).get_org_settings(principal)


@router.patch("/org")
async def update_org_settings(
    payload: OrgSettingsUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await SettingsService(session).update_org_settings(principal, payload, request=request)
