from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, Index, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import AlertStatus, Severity


class Alert(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Detection alert. Simulator-derived alerts are always labeled is_simulated=true."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_organization_id", "organization_id"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_triggered_at", "triggered_at"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="severity", native_enum=True), nullable=False
    )
    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus, name="alertstatus", native_enum=True), nullable=False, default=AlertStatus.open
    )
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    source: Mapped[str] = mapped_column(String(50), nullable=False, default="sensor", server_default="sensor")
    scenario_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True)
    details: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
    triggered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SimulatorRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "simulator_runs"
    __table_args__ = (
        Index("ix_simulator_runs_organization_id", "organization_id"),
        Index("ix_simulator_runs_status", "status"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scenario: Mapped[str] = mapped_column(String(100), nullable=False)
    speed_multiplier: Mapped[float] = mapped_column(nullable=False, default=1.0, server_default="1")
    duration_seconds: Mapped[int] = mapped_column(nullable=False, default=60, server_default="60")
    seed: Mapped[int] = mapped_column(nullable=False, default=0, server_default="0")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="running")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    current_stage: Mapped[int] = mapped_column(nullable=False, default=0, server_default="0")
    events_emitted: Mapped[int] = mapped_column(nullable=False, default=0, server_default="0")
    created_incidents: Mapped[int] = mapped_column(nullable=False, default=0, server_default="0")
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    config: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
