from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Select, and_, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset_vulnerability import AssetVulnerability
from app.models.cve import Cve
from app.models.cve_affected_product import CveAffectedProduct

SORT_FIELDS = {
    "published_at": Cve.published_at,
    "modified_at": Cve.modified_at,
    "cvss_score": Cve.cvss_score,
    "cve_id": Cve.cve_id,
    "last_modified": Cve.modified_at,
    "published": Cve.published_at,
}


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class CveRepository:
    """Global NVD/CISA reference data queries (not tenant-owned)."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_by_cve_id(self, cve_id: str) -> Cve | None:
        stmt = select(Cve).where(Cve.cve_id == cve_id.upper())
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_by_cve_ids(self, cve_ids: list[str]) -> list[Cve]:
        if not cve_ids:
            return []
        stmt = select(Cve).where(Cve.cve_id.in_([c.upper() for c in cve_ids]))
        return list((await self.session.execute(stmt)).scalars().all())

    async def list_affected_products(self, cve_ids: list[uuid.UUID]) -> list[CveAffectedProduct]:
        if not cve_ids:
            return []
        stmt = (
            select(CveAffectedProduct)
            .where(CveAffectedProduct.cve_id.in_(cve_ids))
            .order_by(CveAffectedProduct.vendor, CveAffectedProduct.product)
        )
        return list((await self.session.execute(stmt)).scalars().all())

    def _filters(
        self,
        *,
        q: str | None,
        severity: str | None,
        min_cvss: float | None,
        max_cvss: float | None,
        kev_only: bool,
        published_from: datetime | None,
        published_to: datetime | None,
        modified_from: datetime | None,
        modified_to: datetime | None,
        product: str | None,
        organization_id: uuid.UUID | None,
        remediation_status: str | None,
        affects_org: bool,
    ) -> list[Any]:
        clauses: list[Any] = []
        if q:
            pattern = f"%{_escape_like(q.strip())}%"
            clauses.append(or_(Cve.cve_id.ilike(pattern, escape="\\"), Cve.description.ilike(pattern, escape="\\")))
        if severity:
            clauses.append(Cve.severity == severity)
        if min_cvss is not None:
            clauses.append(Cve.cvss_score >= min_cvss)
        if max_cvss is not None:
            clauses.append(Cve.cvss_score <= max_cvss)
        if kev_only:
            clauses.append(Cve.is_kev.is_(True))
        if published_from is not None:
            clauses.append(Cve.published_at >= published_from)
        if published_to is not None:
            clauses.append(Cve.published_at <= published_to)
        if modified_from is not None:
            clauses.append(Cve.modified_at >= modified_from)
        if modified_to is not None:
            clauses.append(Cve.modified_at <= modified_to)
        if product:
            pattern = f"%{_escape_like(product.strip())}%"
            clauses.append(
                exists(
                    select(CveAffectedProduct.id).where(
                        CveAffectedProduct.cve_id == Cve.id,
                        or_(
                            CveAffectedProduct.product.ilike(pattern, escape="\\"),
                            CveAffectedProduct.vendor.ilike(pattern, escape="\\"),
                        ),
                    )
                )
            )
        if organization_id is not None and (remediation_status or affects_org):
            finding_clause = [
                AssetVulnerability.organization_id == organization_id,
                AssetVulnerability.cve_id == Cve.id,
            ]
            if remediation_status:
                finding_clause.append(AssetVulnerability.status == remediation_status)
            clauses.append(exists(select(AssetVulnerability.id).where(*finding_clause)))
        return clauses

    async def search(
        self,
        *,
        q: str | None = None,
        severity: str | None = None,
        min_cvss: float | None = None,
        max_cvss: float | None = None,
        kev_only: bool = False,
        published_from: datetime | None = None,
        published_to: datetime | None = None,
        modified_from: datetime | None = None,
        modified_to: datetime | None = None,
        product: str | None = None,
        organization_id: uuid.UUID | None = None,
        remediation_status: str | None = None,
        affects_org: bool = False,
        sort: str = "published_at",
        order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Cve], int]:
        clauses = self._filters(
            q=q,
            severity=severity,
            min_cvss=min_cvss,
            max_cvss=max_cvss,
            kev_only=kev_only,
            published_from=published_from,
            published_to=published_to,
            modified_from=modified_from,
            modified_to=modified_to,
            product=product,
            organization_id=organization_id,
            remediation_status=remediation_status,
            affects_org=affects_org,
        )
        count_stmt = select(func.count()).select_from(Cve)
        if clauses:
            count_stmt = count_stmt.where(and_(*clauses))
        total = int((await self.session.execute(count_stmt)).scalar_one() or 0)

        column = SORT_FIELDS.get(sort, Cve.published_at)
        direction = column.desc() if order.lower() != "asc" else column.asc()
        stmt: Select[tuple[Cve]] = select(Cve)
        if clauses:
            stmt = stmt.where(and_(*clauses))
        stmt = stmt.order_by(direction.nulls_last(), Cve.cve_id.asc()).limit(limit).offset(offset)
        rows = list((await self.session.execute(stmt)).scalars().all())
        return rows, total

    async def finding_aggregates(
        self, *, organization_id: uuid.UUID, cve_ids: list[uuid.UUID]
    ) -> dict[uuid.UUID, dict[str, Any]]:
        """Per-CVE counts of affected assets and remediation statuses for one org only."""
        if not cve_ids:
            return {}
        stmt = (
            select(
                AssetVulnerability.cve_id,
                AssetVulnerability.status,
                func.count(func.distinct(AssetVulnerability.asset_id)),
            )
            .where(
                AssetVulnerability.organization_id == organization_id,
                AssetVulnerability.cve_id.in_(cve_ids),
            )
            .group_by(AssetVulnerability.cve_id, AssetVulnerability.status)
        )
        out: dict[uuid.UUID, dict[str, Any]] = {}
        for cve_id, status, count in (await self.session.execute(stmt)).all():
            entry = out.setdefault(cve_id, {"affected_assets": set(), "statuses": {}})
            status_value = status.value if hasattr(status, "value") else str(status)
            entry["statuses"][status_value] = int(count)
        # affected asset count must not double count across statuses (unique per asset+cve means no overlap)
        for cve_id, entry in out.items():
            entry["affected_assets"] = sum(entry["statuses"].values())
        return out
