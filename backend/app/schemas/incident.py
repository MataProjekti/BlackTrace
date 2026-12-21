from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.models.enums import IncidentCategory, IncidentStatus, Severity


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=20000)
    severity: Severity = Severity.medium
    category: IncidentCategory = IncidentCategory.other
    assignee_id: uuid.UUID | None = None
    detected_at: datetime | None = None
    mitre_tactics: list[str] | None = None


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=20000)
    severity: Severity | None = None
    category: IncidentCategory | None = None
    assignee_id: uuid.UUID | None = None
    mitre_tactics: list[str] | None = None
    status: IncidentStatus | None = None
    reason: str | None = Field(default=None, max_length=2000)
    resolution_summary: str | None = Field(default=None, max_length=10000)


class IncidentEventCreate(BaseModel):
    event_type: Literal["note", "evidence_added"] = "note"
    message: str = Field(min_length=1, max_length=10000)
    payload: dict[str, Any] | None = None


class IncidentCommentCreate(BaseModel):
    body: str = Field(min_length=1, max_length=10000)


class IncidentAssetLink(BaseModel):
    asset_id: uuid.UUID


class IncidentVulnerabilityLink(BaseModel):
    cve_id: str = Field(min_length=4, max_length=32)
