from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy import Date, Float, ForeignKey, Index, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin


class SecurityScoreSnapshot(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "security_score_snapshots"
    __table_args__ = (
        UniqueConstraint("organization_id", "snapshot_date", name="uq_score_snapshots_org_date"),
        Index("ix_security_score_snapshots_organization_id", "organization_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    breakdown: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
    counters: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)


class ConfigFinding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Recorded configuration finding for an asset (used by the Security Score)."""

    __tablename__ = "config_findings"
    __table_args__ = (
        Index("ix_config_findings_organization_id", "organization_id"),
        Index("ix_config_findings_asset_id", "asset_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=True
    )
    title: Mapped[str] = mapped_column(nullable=False)
    description: Mapped[str | None] = mapped_column(nullable=True)
    severity: Mapped[str] = mapped_column(nullable=False, default="medium")
    status: Mapped[str] = mapped_column(nullable=False, default="open")
    is_simulated: Mapped[bool] = mapped_column(nullable=False, default=False)
    source: Mapped[str] = mapped_column(nullable=False, default="manual")


class GeneratedReport(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "generated_reports"
    __table_args__ = (Index("ix_generated_reports_organization_id", "organization_id"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    report_type: Mapped[str] = mapped_column(nullable=False)
    period_start: Mapped[date] = mapped_column(Date, nullable=False)
    period_end: Mapped[date] = mapped_column(Date, nullable=False)
    fmt: Mapped[str] = mapped_column(nullable=False, default="pdf")
    filename: Mapped[str] = mapped_column(nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    content: Mapped[bytes] = mapped_column(nullable=False)
