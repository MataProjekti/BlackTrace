from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AssetCriticality, AssetStatus, RelationshipType


class SoftwareItem(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    version: str | None = Field(default=None, max_length=128)
    vendor: str | None = Field(default=None, max_length=255)
    cpe: str | None = Field(default=None, max_length=512)
    part: str | None = Field(default=None, max_length=8)


class AssetCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    asset_type: str = Field(default="server", max_length=100)
    ip_address: str | None = Field(default=None, max_length=64)
    os: str | None = Field(default=None, max_length=255)
    environment: str | None = Field(default=None, max_length=64)
    status: AssetStatus = AssetStatus.active
    criticality: AssetCriticality = AssetCriticality.medium
    owner_team: str | None = Field(default=None, max_length=255)
    is_internet_facing: bool = False
    description: str | None = Field(default=None, max_length=1000)
    software: list[SoftwareItem] = Field(default_factory=list)


class AssetUpdate(BaseModel):
    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    asset_type: str | None = Field(default=None, max_length=100)
    ip_address: str | None = Field(default=None, max_length=64)
    os: str | None = Field(default=None, max_length=255)
    environment: str | None = Field(default=None, max_length=64)
    status: AssetStatus | None = None
    criticality: AssetCriticality | None = None
    owner_team: str | None = Field(default=None, max_length=255)
    is_internet_facing: bool | None = None
    description: str | None = Field(default=None, max_length=1000)


class SoftwareReplaceRequest(BaseModel):
    software: list[SoftwareItem] = Field(max_length=200)


class RelationshipCreate(BaseModel):
    target_asset_id: uuid.UUID
    relation_type: RelationshipType = RelationshipType.network
    protocol: str | None = Field(default=None, max_length=64)
    port: int | None = Field(default=None, ge=1, le=65535)
    notes: str | None = Field(default=None, max_length=1000)


class ConfigFindingCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low|info)$")
    status: str = Field(default="open", pattern="^(open|acknowledged|resolved)$")


class ConfigFindingUpdate(BaseModel):
    status: str = Field(pattern="^(open|acknowledged|resolved)$")


class AssetImportRow(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    asset_type: str = Field(default="server", max_length=100)
    ip_address: str | None = None
    os: str | None = None
    criticality: AssetCriticality = AssetCriticality.medium
    status: AssetStatus = AssetStatus.active
    owner_team: str | None = None
    is_internet_facing: bool = False


class AssetImportRequest(BaseModel):
    rows: list[AssetImportRow] = Field(min_length=1, max_length=1000)


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    hostname: str
    ip_address: str | None
    asset_type: str
    os: str | None = None
    environment: str | None = None
    status: AssetStatus
    criticality: AssetCriticality
    owner_team: str | None
    is_internet_facing: bool
    description: str | None = None
    is_simulated: bool = False
    created_at: datetime | None = None
    updated_at: datetime | None = None
