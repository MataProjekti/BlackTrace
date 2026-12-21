from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, require_permission
from app.core.database import get_db
from app.schemas.auth import MemberInviteRequest, MemberResponse, MemberRoleUpdate
from app.services.auth_service import AuthService

router = APIRouter(prefix="/organizations", tags=["members"])


@router.get("/{organization_id}/members", response_model=list[MemberResponse])
async def list_members(
    organization_id: uuid.UUID,
    principal: Annotated[Principal, Depends(require_permission("members:read"))],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[MemberResponse]:
    rows = await AuthService(session).list_members(principal, organization_id)
    return [MemberResponse(**row) for row in rows]


@router.post(
    "/{organization_id}/members/invitations",
    response_model=MemberResponse,
    status_code=status.HTTP_201_CREATED,
)
async def invite_member(
    organization_id: uuid.UUID,
    payload: MemberInviteRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_permission("members:invite"))],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MemberResponse:
    row = await AuthService(session).invite_member(
        principal,
        organization_id,
        email=payload.email,
        role=payload.role,
        full_name=payload.full_name,
        request_ip=request.client.host if request.client else None,
    )
    return MemberResponse(**row)


@router.delete("/{organization_id}/members/{membership_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    organization_id: uuid.UUID,
    membership_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_permission("members:write"))],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> None:
    await AuthService(session).remove_member(
        principal, organization_id, membership_id, request_ip=request.client.host if request.client else None
    )


@router.patch("/{organization_id}/members/{membership_id}", response_model=MemberResponse)
async def change_role(
    organization_id: uuid.UUID,
    membership_id: uuid.UUID,
    payload: MemberRoleUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require_permission("members:write"))],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MemberResponse:
    row = await AuthService(session).change_role(
        principal,
        organization_id,
        membership_id,
        new_role=payload.role,
        request_ip=request.client.host if request.client else None,
    )
    return MemberResponse(**row)
