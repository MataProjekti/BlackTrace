from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin


class CveAffectedProduct(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """CPE 2.3 applicability entry for a CVE."""

    __tablename__ = "cve_affected_products"
    __table_args__ = (
        Index("ix_cve_affected_products_cve_id", "cve_id"),
        Index("ix_cve_affected_products_vendor_product", "vendor", "product"),
    )

    cve_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("cves.id", ondelete="CASCADE"), nullable=False
    )
    part: Mapped[str | None] = mapped_column(String(8), nullable=True)
    vendor: Mapped[str] = mapped_column(String(255), nullable=False)
    product: Mapped[str] = mapped_column(String(255), nullable=False)
    cpe_criteria: Mapped[str | None] = mapped_column(String(512), nullable=True)
    version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_start_including: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_start_excluding: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_end_including: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_end_excluding: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_range: Mapped[str | None] = mapped_column(String(512), nullable=True)
    vulnerable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    raw_source: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
