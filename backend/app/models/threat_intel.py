from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin


class WebsiteInvestigation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One real, passive website threat-intelligence investigation.

    These rows are observations and evidence-based assessments, not simulations.
    """

    __tablename__ = "website_investigations"
    __table_args__ = (
        Index("ix_website_investigations_organization_id", "organization_id"),
        Index("ix_website_investigations_hostname", "hostname"),
        Index("ix_website_investigations_risk_level", "risk_level"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    final_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="completed", server_default="completed")
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown", server_default="unknown")
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    top_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    top_category_label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    external_intel_consent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    result: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    source: Mapped[str] = mapped_column(String(50), nullable=False, default="website_intel", server_default="website_intel")
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AbuseReport(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A user-reviewed abuse report draft generated from an investigation.

    BLACKTRACE never submits these reports automatically. Status is 'prepared' or 'edited'.
    """

    __tablename__ = "abuse_reports"
    __table_args__ = (
        Index("ix_abuse_reports_organization_id", "organization_id"),
        Index("ix_abuse_reports_investigation_id", "investigation_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("website_investigations.id", ondelete="CASCADE"), nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    abuse_type: Mapped[str] = mapped_column(String(64), nullable=False)
    abuse_label: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="prepared", server_default="prepared")
    destination_key: Mapped[str | None] = mapped_column(String(80), nullable=True)
    destination_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    destination_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    comments: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence: Mapped[list | None] = mapped_column(JSONBType, nullable=True)
    attachments: Mapped[list | None] = mapped_column(JSONBType, nullable=True)
    report: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    source: Mapped[str] = mapped_column(String(50), nullable=False, default="website_intel", server_default="website_intel")
    prepared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IntelProviderCredential(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-organization encrypted API key for an external threat-intelligence provider."""

    __tablename__ = "intel_provider_credentials"
    __table_args__ = (
        Index("ix_intel_provider_credentials_organization_id", "organization_id"),
        UniqueConstraint("organization_id", "provider", name="uq_intel_provider_credentials_org_provider"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    api_key_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class ReportingDestinationOverride(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Organization-level override for a reporting destination URL or availability."""

    __tablename__ = "reporting_destination_overrides"
    __table_args__ = (
        Index("ix_reporting_destination_overrides_organization_id", "organization_id"),
        UniqueConstraint("organization_id", "destination_key", name="uq_reporting_destination_overrides_org_key"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    destination_key: Mapped[str] = mapped_column(String(80), nullable=False)
    url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
