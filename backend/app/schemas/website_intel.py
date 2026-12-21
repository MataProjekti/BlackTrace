from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class InvestigationCreate(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    external_intel_consent: bool = False


class ReportPrepareRequest(BaseModel):
    abuse_type: str | None = Field(default=None, max_length=64)
    destination_key: str | None = Field(default=None, max_length=80)


class ReportUpdateRequest(BaseModel):
    description: str | None = Field(default=None, max_length=8000)
    comments: str | None = Field(default=None, max_length=4000)
    additional_evidence: list[dict[str, Any]] | None = None
    attachments: list[dict[str, Any]] | None = None
    destination_key: str | None = Field(default=None, max_length=80)


class ProviderUpdateRequest(BaseModel):
    api_key: str | None = Field(default=None, max_length=512)
    enabled: bool | None = None
    clear_key: bool = False


class DestinationUpdateRequest(BaseModel):
    url: str | None = Field(default=None, max_length=1024)
    enabled: bool | None = None
    note: str | None = Field(default=None, max_length=500)
