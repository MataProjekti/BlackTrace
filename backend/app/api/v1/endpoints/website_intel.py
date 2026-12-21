from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.schemas.website_intel import (
    DestinationUpdateRequest,
    InvestigationCreate,
    ProviderUpdateRequest,
    ReportPrepareRequest,
    ReportUpdateRequest,
)
from app.services.website_intel_service import WebsiteIntelService

router = APIRouter(prefix="/website-intel", tags=["website-threat-intelligence"])


@router.post("/investigations", status_code=status.HTTP_201_CREATED)
async def create_investigation(
    payload: InvestigationCreate,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).investigate(
        principal,
        url=payload.url,
        external_intel_consent=payload.external_intel_consent,
        request=request,
    )


@router.get("/investigations")
async def list_investigations(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    search: str | None = Query(default=None, max_length=255),
    category: str | None = Query(default=None, max_length=64),
    risk_level: str | None = Query(default=None, max_length=20),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    return await WebsiteIntelService(session).list_investigations(
        principal, search=search, category=category, risk_level=risk_level, limit=limit, offset=offset
    )


@router.get("/investigations/compare")
async def compare_investigations(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    ids: str = Query(..., max_length=300),
) -> dict[str, Any]:
    parsed = [part.strip() for part in ids.split(",") if part.strip()]
    return await WebsiteIntelService(session).compare(principal, parsed)


@router.get("/investigations/{investigation_id}")
async def get_investigation(
    investigation_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).get_investigation(principal, investigation_id)


@router.delete("/investigations/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_investigation(
    investigation_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    await WebsiteIntelService(session).delete_investigation(principal, investigation_id, request=request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/investigations/{investigation_id}/pdf")
async def investigation_pdf(
    investigation_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    content, filename = await WebsiteIntelService(session).investigation_pdf(principal, investigation_id)
    return Response(content=content, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.post("/investigations/{investigation_id}/reports/prepare", status_code=status.HTTP_201_CREATED)
async def prepare_report(
    investigation_id: str,
    payload: ReportPrepareRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).prepare_report(
        principal,
        investigation_id=investigation_id,
        abuse_type=payload.abuse_type,
        destination_key=payload.destination_key,
        request=request,
    )


@router.get("/reports")
async def list_reports(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    investigation_id: str | None = Query(default=None, max_length=64),
) -> list[dict[str, Any]]:
    return await WebsiteIntelService(session).list_reports(principal, investigation_id=investigation_id)


@router.get("/reports/{report_id}")
async def get_report(
    report_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).get_report(principal, report_id)


@router.patch("/reports/{report_id}")
async def update_report(
    report_id: str,
    payload: ReportUpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).update_report(principal, report_id, payload.model_dump(exclude_unset=True), request=request)


@router.delete("/reports/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_report(
    report_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    await WebsiteIntelService(session).delete_report(principal, report_id, request=request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/reports/{report_id}/pdf")
async def report_pdf(
    report_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    content, filename = await WebsiteIntelService(session).report_pdf(principal, report_id)
    return Response(content=content, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/map")
async def threat_map(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    category: str | None = Query(default=None, max_length=64),
    risk_level: str | None = Query(default=None, max_length=20),
) -> dict[str, Any]:
    return await WebsiteIntelService(session).map_data(principal, category=category, risk_level=risk_level)


@router.get("/providers")
async def get_providers(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).get_providers(principal)


@router.put("/providers/{provider}")
async def update_provider(
    provider: str,
    payload: ProviderUpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).update_provider(principal, provider, payload.model_dump(exclude_unset=True), request=request)


@router.get("/destinations")
async def get_destinations(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).get_destinations(principal)


@router.put("/destinations/{key}")
async def update_destination(
    key: str,
    payload: DestinationUpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await WebsiteIntelService(session).update_destination(principal, key, payload.model_dump(exclude_unset=True), request=request)
