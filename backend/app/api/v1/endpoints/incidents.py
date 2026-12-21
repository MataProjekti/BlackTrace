from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.schemas.incident import (
    IncidentAssetLink,
    IncidentCommentCreate,
    IncidentCreate,
    IncidentEventCreate,
    IncidentUpdate,
    IncidentVulnerabilityLink,
)
from app.services.incident_service import IncidentService

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("")
async def list_incidents(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    status_filter: str | None = Query(default=None, alias="status", pattern="^(open|investigating|contained|resolved)$"),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    category: str | None = Query(
        default=None,
        pattern="^(malware|phishing|unauthorized_access|data_exposure|vulnerability_exploitation|dos|policy_violation|other)$",
    ),
    assignee: uuid.UUID | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> dict:
    return await IncidentService(session).list_incidents(
        principal,
        status_filter=status_filter,
        severity=severity,
        category=category,
        assignee_id=assignee,
        date_from=date_from,
        date_to=date_to,
        q=q,
        page=page,
        page_size=page_size,
    )


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_incident(
    payload: IncidentCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await IncidentService(session).create_incident(principal, payload, request=request)


@router.get("/metrics")
async def incident_metrics(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
) -> dict:
    return await IncidentService(session).metrics(principal, date_from=date_from, date_to=date_to)


@router.get("/{incident_id}")
async def get_incident(
    incident_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await IncidentService(session).get_incident(principal, incident_id)


@router.patch("/{incident_id}")
async def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await IncidentService(session).update_incident(principal, incident_id, payload, request=request)


@router.delete("/{incident_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_incident(
    incident_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    await IncidentService(session).delete_incident(principal, incident_id, request=request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{incident_id}/timeline")
async def get_timeline(
    incident_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict]:
    return await IncidentService(session).get_timeline(principal, incident_id)


@router.post("/{incident_id}/events", status_code=status.HTTP_201_CREATED)
async def add_event(
    incident_id: uuid.UUID,
    payload: IncidentEventCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await IncidentService(session).add_event(principal, incident_id, payload, request=request)


@router.post("/{incident_id}/comments", status_code=status.HTTP_201_CREATED)
async def add_comment(
    incident_id: uuid.UUID,
    payload: IncidentCommentCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    from app.core.sanitize import sanitize_markdown

    return await IncidentService(session).add_comment(
        principal, incident_id, sanitize_markdown(payload.body), request=request
    )


@router.post("/{incident_id}/assets", status_code=status.HTTP_201_CREATED)
async def link_asset(
    incident_id: uuid.UUID,
    payload: IncidentAssetLink,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await IncidentService(session).link_asset(principal, incident_id, payload.asset_id, request=request)


@router.post("/{incident_id}/vulnerabilities", status_code=status.HTTP_201_CREATED)
async def link_vulnerability(
    incident_id: uuid.UUID,
    payload: IncidentVulnerabilityLink,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await IncidentService(session).link_vulnerability(principal, incident_id, payload.cve_id, request=request)
