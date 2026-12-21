from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.repositories.membership_repository import MembershipLookupRepository
from app.repositories.organization_repository import OrganizationRepository
from app.schemas.auth import TokenResponse
from app.api.v1.endpoints.auth import _set_refresh_cookie
from app.services.auth_service import AuthService
from app.services.organization_service import OrganizationService

router = APIRouter(prefix="/organizations", tags=["organizations"])


class OrgCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    description: str | None = Field(default=None, max_length=1000)
    logo_url: str | None = None


class OrgUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    description: str | None = Field(default=None, max_length=1000)
    logo_url: str | None = None


@router.get("/mine")
async def my_organizations(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict]:
    memberships = await MembershipLookupRepository(session).list_by_user_id(principal.user_id)
    org_repo = OrganizationRepository(session)
    rows: list[dict] = []
    for membership in memberships:
        org = await org_repo.get_by_id(membership.organization_id)
        if org is None:
            continue
        rows.append(
            {
                "organization_id": str(org.id),
                "name": org.name,
                "slug": org.slug,
                "description": org.description,
                "logo_url": org.logo_url,
                "role": membership.role.value,
                "is_current": org.id == principal.organization_id,
            }
        )
    return rows


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrgCreateRequest,
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    service = OrganizationService(session)
    org = await service.create(
        principal, name=payload.name, description=payload.description, logo_url=payload.logo_url, request=request
    )
    bundle = await AuthService(session).switch_org(
        principal, uuid.UUID(org["organization_id"]), request_ip=request.client.host if request.client else None
    )
    _set_refresh_cookie(response, bundle.refresh_token)
    return {"organization": org, "access_token": bundle.access_token, "token_type": bundle.token_type, "expires_in": bundle.expires_in}


@router.get("/current")
async def current_organization(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await OrganizationService(session).get_current(principal)


@router.patch("/current")
async def update_current_organization(
    payload: OrgUpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await OrganizationService(session).update_current(
        principal,
        name=payload.name,
        description=payload.description,
        logo_url=payload.logo_url,
        logo_url_set="logo_url" in payload.model_fields_set,
        request=request,
    )


@router.delete("/current")
async def delete_current_organization(
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    result = await OrganizationService(session).delete_current(principal, request=request)
    bundle = await AuthService(session).switch_org(
        principal,
        uuid.UUID(result["next_organization_id"]),
        request_ip=request.client.host if request.client else None,
    )
    _set_refresh_cookie(response, bundle.refresh_token)
    result["access_token"] = bundle.access_token
    result["expires_in"] = bundle.expires_in
    return result


_ = TokenResponse
