from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Enum, Float, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import Severity


class Cve(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Global NVD/CISA vulnerability definition (not tenant-owned)."""

    __tablename__ = "cves"
    __table_args__ = (
        Index("ix_cves_cve_id", "cve_id", unique=True),
        Index("ix_cves_cvss_score", "cvss_score"),
        Index("ix_cves_severity", "severity"),
        Index("ix_cves_published_at", "published_at"),
        Index("ix_cves_modified_at", "modified_at"),
        Index("ix_cves_is_kev", "is_kev"),
    )

    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # CVSS v3 is primary; v2 is kept as fallback when v3 is absent.
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_v2_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v2_vector: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="severity", native_enum=True), nullable=False, default=Severity.info
    )
    cwe_ids: Mapped[list | None] = mapped_column(JSONBType, nullable=True)
    references: Mapped[list | None] = mapped_column(JSONBType, nullable=True)
    vuln_status: Mapped[str | None] = mapped_column(String(64), nullable=True)

    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    kev_date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(64), nullable=True)

    source: Mapped[str] = mapped_column(String(32), nullable=False, default="nvd", server_default="nvd")
    # Untouched upstream payload kept for traceability.
    raw_source: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
