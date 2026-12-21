from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.database import get_db
from app.services.lab_service import LabService

router = APIRouter(prefix="/lab", tags=["simulation-lab"])


class SessionStartRequest(BaseModel):
    difficulty: str = Field(default="beginner", pattern="^(beginner|intermediate|advanced|expert)$")


class TaskAnswer(BaseModel):
    task_id: str = Field(min_length=1, max_length=120)
    selected: list[int] = Field(default_factory=list)


class SessionSubmitRequest(BaseModel):
    answers: list[TaskAnswer] = Field(default_factory=list)
    containment: list[str] = Field(default_factory=list)
    elapsed_seconds: int | None = Field(default=None, ge=0, le=86_400)


@router.get("/malware")
async def list_malware(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict[str, Any]]:
    return LabService(session).malware_catalog(principal)


@router.get("/malware/{malware_id}")
async def get_malware_scenario(
    malware_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    difficulty: str = Query(default="beginner", pattern="^(beginner|intermediate|advanced|expert)$"),
) -> dict[str, Any]:
    return LabService(session).malware_detail(principal, malware_id, difficulty=difficulty)


@router.post("/malware/{malware_id}/sessions", status_code=201)
async def start_malware_session(
    malware_id: str,
    payload: SessionStartRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await LabService(session).start_session(
        principal, module="malware", scenario_id=malware_id, difficulty=payload.difficulty, request=request
    )


@router.get("/exercises")
async def list_exercises(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[dict[str, Any]]:
    return LabService(session).exercise_catalog(principal)


@router.get("/exercises/{exercise_id}")
async def get_exercise_scenario(
    exercise_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    difficulty: str = Query(default="beginner", pattern="^(beginner|intermediate|advanced|expert)$"),
) -> dict[str, Any]:
    return LabService(session).exercise_detail(principal, exercise_id, difficulty=difficulty)


@router.post("/exercises/{exercise_id}/sessions", status_code=201)
async def start_exercise_session(
    exercise_id: str,
    payload: SessionStartRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await LabService(session).start_session(
        principal, module="exercise", scenario_id=exercise_id, difficulty=payload.difficulty, request=request
    )


@router.get("/sessions")
async def list_sessions(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    module: str | None = Query(default=None, pattern="^(malware|exercise|website_attack)$"),
    limit: int = Query(default=100, ge=1, le=300),
) -> list[dict[str, Any]]:
    return await LabService(session).list_sessions(principal, module=module, limit=limit)


@router.delete("/sessions")
async def delete_all_sessions(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    module: str | None = Query(default=None, pattern="^(malware|exercise|website_attack)$"),
) -> dict[str, Any]:
    return await LabService(session).delete_all(principal, module=module, request=request)


@router.get("/sessions/compare")
async def compare_sessions(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
    ids: str = Query(min_length=1, max_length=200),
) -> dict[str, Any]:
    parsed: list[uuid.UUID] = []
    for raw in ids.split(","):
        raw = raw.strip()
        if not raw:
            continue
        try:
            parsed.append(uuid.UUID(raw))
        except ValueError:
            from fastapi import HTTPException, status

            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid session id") from None
    return await LabService(session).compare(principal, parsed)


@router.get("/sessions/{session_id}")
async def get_session(
    session_id: uuid.UUID,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await LabService(session).get_session(principal, session_id)


@router.post("/sessions/{session_id}/submit")
async def submit_session(
    session_id: uuid.UUID,
    payload: SessionSubmitRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, Any]:
    return await LabService(session).submit_session(
        principal,
        session_id,
        answers=[answer.model_dump() for answer in payload.answers],
        containment=payload.containment,
        elapsed_seconds=payload.elapsed_seconds,
        request=request,
    )


@router.delete("/sessions/{session_id}", status_code=204)
async def delete_session(
    session_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    await LabService(session).delete_session(principal, session_id, request=request)
    return Response(status_code=204)


@router.get("/sessions/{session_id}/report.pdf")
async def download_session_report(
    session_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    filename, content = await LabService(session).get_pdf(principal, session_id, request=request)
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
