from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Enum, ForeignKey, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import Severity


class SecurityEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Simulated events must have is_simulated=true and source='simulator'.

    The check constraint enforces that no row with source='simulator' can be stored
    without the simulated label.
    """

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(
            "(source = 'simulator' AND is_simulated = true) OR (source <> 'simulator')",
            name="simulated_label_required",
        ),
        Index("ix_security_events_organization_id", "organization_id"),
        Index("ix_security_events_severity", "severity"),
        Index("ix_security_events_created_at", "created_at"),
        Index("ix_security_events_asset_id", "asset_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    source: Mapped[str] = mapped_column(String(50), nullable=False, default="sensor", server_default="sensor")
    scenario_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    event_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="severity", native_enum=True), nullable=False
    )
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
