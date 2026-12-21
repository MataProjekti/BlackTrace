from __future__ import annotations

import uuid

from sqlalchemy import ForeignKey, Index, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class IncidentAsset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incident_assets"
    __table_args__ = (
        UniqueConstraint("incident_id", "asset_id", name="uq_incident_assets_incident_id_asset_id"),
        Index("ix_incident_assets_organization_id", "organization_id"),
        Index("ix_incident_assets_asset_id", "asset_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )


class IncidentVulnerability(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incident_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("incident_id", "cve_id", name="uq_incident_vulnerabilities_incident_id_cve_id"),
        Index("ix_incident_vulnerabilities_organization_id", "organization_id"),
        Index("ix_incident_vulnerabilities_cve_id", "cve_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cves.id", ondelete="CASCADE"), nullable=False
    )
