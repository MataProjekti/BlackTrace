from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal, require_permission
from app.core.database import get_db
from app.schemas.vulnerability import SyncRunResponse, SyncTriggerRequest
from app.services.vulnerability_service import VulnerabilityService

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get("")
async def search_vulnerabilities(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    min_cvss: float | None = Query(default=None, ge=0, le=10),
    max_cvss: float | None = Query(default=None, ge=0, le=10),
    kev: bool | None = Query(default=None),
    published_from: datetime | None = Query(default=None),
    published_to: datetime | None = Query(default=None),
    modified_from: datetime | None = Query(default=None),
    modified_to: datetime | None = Query(default=None),
    product: str | None = Query(default=None, max_length=200),
    affects_org: bool = Query(default=False),
    remediation_status: str | None = Query(default=None, pattern="^(needs_review|new|reviewed|accepted|remediated)$"),
    sort: str = Query(default="published_at"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> dict:
    return await VulnerabilityService(session).search(
        principal,
        q=q,
        severity=severity,
        min_cvss=min_cvss,
        max_cvss=max_cvss,
        kev=kev,
        published_from=published_from,
        published_to=published_to,
        modified_from=modified_from,
        modified_to=modified_to,
        product=product,
        affects_org=affects_org,
        remediation_status=remediation_status,
        sort=sort,
        order=order,
        page=page,
        page_size=page_size,
    )


@router.get("/sync/status")
async def sync_status(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await VulnerabilityService(session).sync_status(principal)


@router.post("/sync", response_model=SyncRunResponse, status_code=status.HTTP_202_ACCEPTED)
async def trigger_sync(
    payload: SyncTriggerRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_permission("vulnerabilities:sync"))],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await VulnerabilityService(session).create_sync_run(
        principal, source=payload.source, days=payload.days, request=request
    )


@router.get("/sync/{sync_run_id}", response_model=SyncRunResponse)
async def get_sync_run(
    sync_run_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await VulnerabilityService(session).get_sync_run(principal, sync_run_id)


@router.get("/{cve_id}")
async def get_vulnerability(
    cve_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await VulnerabilityService(session).detail(principal, cve_id)
