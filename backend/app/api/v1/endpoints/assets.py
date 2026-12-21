from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.schemas.asset import (
    AssetCreate,
    AssetImportRequest,
    AssetUpdate,
    ConfigFindingCreate,
    ConfigFindingUpdate,
    RelationshipCreate,
    SoftwareReplaceRequest,
)
from app.schemas.finding import FindingBulkTransitionRequest, FindingTransitionRequest
from app.services.asset_service import AssetService
from app.services.authz import authorize
from app.services.finding_service import FindingService

router = APIRouter(prefix="/assets", tags=["assets"])
findings_router = APIRouter(prefix="/asset-vulnerabilities", tags=["findings"])


@router.get("")
async def list_assets(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    q: str | None = Query(default=None, max_length=200),
    status_filter: str | None = Query(default=None, alias="status", pattern="^(active|degraded|inactive|maintenance|retired)$"),
    criticality: str | None = Query(default=None, pattern="^(critical|high|medium|low)$"),
    asset_type: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> dict:
    return await AssetService(session).list_assets(
        principal, q=q, status_filter=status_filter, criticality=criticality, asset_type=asset_type, page=page, page_size=page_size
    )


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).create_asset(principal, payload, request=request)


@router.get("/products")
async def known_products(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    q: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=20, ge=1, le=100),
) -> list[dict]:
    return await AssetService(session).known_products(principal, q=q, limit=limit)


@router.post("/import")
async def import_assets(
    payload: AssetImportRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).import_assets(principal, payload.rows, request=request)


@router.get("/relationships")
async def list_all_relationships(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict]:
    return await AssetService(session).list_relationships(principal)


@router.delete("/relationships/{relationship_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_relationship(
    relationship_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    await AssetService(session).delete_relationship(principal, relationship_id, request=request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{asset_id}")
async def get_asset(
    asset_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).get_asset(principal, asset_id)


@router.patch("/{asset_id}")
async def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).update_asset(principal, asset_id, payload, request=request)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    await AssetService(session).delete_asset(principal, asset_id, request=request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/{asset_id}/software")
async def replace_software(
    asset_id: uuid.UUID,
    payload: SoftwareReplaceRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).replace_software(
        principal, asset_id, [item.model_dump() for item in payload.software], request=request
    )


@router.post("/{asset_id}/rescan")
async def rescan_asset(
    asset_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).rescan(principal, asset_id, request=request)


@router.post("/{asset_id}/relationships", status_code=status.HTTP_201_CREATED)
async def create_relationship(
    asset_id: uuid.UUID,
    payload: RelationshipCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).create_relationship(principal, asset_id, payload, request=request)


@router.post("/{asset_id}/config-findings", status_code=status.HTTP_201_CREATED)
async def create_config_finding(
    asset_id: uuid.UUID,
    payload: ConfigFindingCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).create_config_finding(principal, asset_id, payload, request=request)


@router.patch("/config-findings/{finding_id}")
async def update_config_finding(
    finding_id: uuid.UUID,
    payload: ConfigFindingUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await AssetService(session).update_config_finding(principal, finding_id, payload, request=request)


# ------------------------------------------------------------------ findings


@findings_router.get("/queue")
async def remediation_queue(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    status_filter: str | None = Query(default=None, alias="status", pattern="^(needs_review|new|reviewed|accepted|remediated)$"),
    asset_id: uuid.UUID | None = Query(default=None),
    overdue_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict:
    return await FindingService(session).priority_queue(
        principal, status_filter=status_filter, asset_id=asset_id, overdue_only=overdue_only, limit=limit, offset=offset
    )


@findings_router.post("/bulk")
async def bulk_transition(
    payload: FindingBulkTransitionRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await FindingService(session).bulk_transition(principal, payload, request=request)


@findings_router.get("/{finding_id}")
async def get_finding(
    finding_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    authorize(principal, "vulnerabilities:read")
    service = FindingService(session)
    finding = await service._load_finding(principal, finding_id)
    return await service.finding_dict(principal, finding)


@findings_router.patch("/{finding_id}")
async def transition_finding(
    finding_id: uuid.UUID,
    payload: FindingTransitionRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    return await FindingService(session).transition(principal, finding_id, payload, request=request)


_ = datetime
