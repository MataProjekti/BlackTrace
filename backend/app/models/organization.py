from __future__ import annotations

from sqlalchemy import Boolean, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    slug: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Small logo (uploaded data URL or external image URL). Never generated automatically.
    logo_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Tenant-configurable SLA days per severity and scoring overrides.
    settings: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
