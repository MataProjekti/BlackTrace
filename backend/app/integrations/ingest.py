"""Idempotent ingestion of NVD CVEs and CISA KEV entries into shared reference tables."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from sqlalchemy import delete, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.integrations.cisa.client import KevEntry
from app.integrations.nvd.parser import ParsedCve, parse_nvd_cve
from app.models.cve import Cve
from app.models.cve_affected_product import CveAffectedProduct
from app.models.enums import Severity

logger = logging.getLogger("blacktrace.ingest")


@dataclass
class IngestCounts:
    created: int = 0
    updated: int = 0
    failed: int = 0

    def add(self, other: IngestCounts) -> None:
        self.created += other.created
        self.updated += other.updated
        self.failed += other.failed


def _apply_parsed(row: Cve, parsed: ParsedCve) -> None:
    row.description = parsed.description or row.description or ""
    row.published_at = parsed.published_at
    row.modified_at = parsed.modified_at
    row.cvss_score = parsed.cvss_score
    row.cvss_vector = parsed.cvss_vector
    row.cvss_version = parsed.cvss_version
    row.cvss_v2_score = parsed.cvss_v2_score
    row.cvss_v2_vector = parsed.cvss_v2_vector
    row.severity = parsed.severity
    row.cwe_ids = parsed.cwe_ids
    row.references = parsed.references
    row.vuln_status = parsed.vuln_status
    row.raw_source = parsed.raw
    if not row.source or row.source == "cisa":
        row.source = "nvd"


async def upsert_nvd_items(session: AsyncSession, items: list[dict]) -> IngestCounts:
    """Parse and upsert one batch of raw NVD vulnerability entries. Never overwrites KEV fields."""
    counts = IngestCounts()
    parsed_list: list[ParsedCve] = []
    for item in items:
        try:
            parsed = parse_nvd_cve(item)
        except Exception:
            counts.failed += 1
            continue
        if parsed is None:
            counts.failed += 1
            continue
        parsed_list.append(parsed)
    if not parsed_list:
        return counts

    ids = [p.cve_id for p in parsed_list]
    existing_rows = list((await session.execute(select(Cve).where(Cve.cve_id.in_(ids)))).scalars().all())
    existing = {row.cve_id: row for row in existing_rows}

    rows_by_id: dict[str, Cve] = {}
    for parsed in parsed_list:
        try:
            row = existing.get(parsed.cve_id)
            if row is None:
                row = Cve(cve_id=parsed.cve_id, source="nvd")
                _apply_parsed(row, parsed)
                session.add(row)
                counts.created += 1
            else:
                _apply_parsed(row, parsed)
                counts.updated += 1
            rows_by_id[parsed.cve_id] = row
        except Exception:
            counts.failed += 1
    await session.flush()

    cve_pk_by_cve: dict[str, uuid.UUID] = {cve_id: row.id for cve_id, row in rows_by_id.items()}
    if cve_pk_by_cve:
        pks = list(cve_pk_by_cve.values())
        await session.execute(delete(CveAffectedProduct).where(CveAffectedProduct.cve_id.in_(pks)))
        product_rows: list[dict] = []
        seen: set[tuple] = set()
        for parsed in parsed_list:
            pk = cve_pk_by_cve.get(parsed.cve_id)
            if pk is None:
                continue
            for ap in parsed.affected_products:
                key = (
                    pk,
                    ap.cpe_criteria,
                    ap.version_start_including,
                    ap.version_start_excluding,
                    ap.version_end_including,
                    ap.version_end_excluding,
                    ap.vulnerable,
                )
                if key in seen:
                    continue
                seen.add(key)
                product_rows.append(
                    {
                        "id": uuid.uuid4(),
                        "cve_id": pk,
                        "part": ap.part,
                        "vendor": ap.vendor[:255],
                        "product": ap.product[:255],
                        "cpe_criteria": ap.cpe_criteria[:512],
                        "version": ap.version[:255] if ap.version else None,
                        "version_start_including": ap.version_start_including,
                        "version_start_excluding": ap.version_start_excluding,
                        "version_end_including": ap.version_end_including,
                        "version_end_excluding": ap.version_end_excluding,
                        "version_range": ap.version_range,
                        "vulnerable": ap.vulnerable,
                        "raw_source": ap.raw,
                    }
                )
        if product_rows:
            await session.execute(insert(CveAffectedProduct), product_rows)
    return counts


async def apply_kev_entries(session: AsyncSession, entries: list[KevEntry]) -> IngestCounts:
    """Merge CISA KEV fields into cves by cve_id. Creates placeholder rows for CVEs not yet in NVD."""
    counts = IngestCounts()
    if not entries:
        return counts
    ids = [e.cve_id for e in entries]
    existing_rows = list((await session.execute(select(Cve).where(Cve.cve_id.in_(ids)))).scalars().all())
    existing = {row.cve_id: row for row in existing_rows}
    created_placeholder: list[Cve] = []
    for entry in entries:
        try:
            row = existing.get(entry.cve_id)
            if row is None:
                row = Cve(
                    cve_id=entry.cve_id,
                    description=entry.vulnerability_name or entry.short_description or "",
                    severity=Severity.info,
                    source="cisa",
                )
                session.add(row)
                existing[entry.cve_id] = row
                created_placeholder.append(row)
                counts.created += 1
            else:
                counts.updated += 1
            row.is_kev = True
            row.kev_date_added = entry.date_added
            row.kev_due_date = entry.due_date
            row.kev_required_action = entry.required_action or None
            row.kev_ransomware_use = entry.known_ransomware_campaign_use
        except Exception:
            counts.failed += 1
    await session.flush()
    if created_placeholder:
        rows: list[dict] = []
        for row in created_placeholder:
            entry = next(e for e in entries if e.cve_id == row.cve_id)
            vendor = (entry.vendor_project or "").strip().lower().replace(" ", "_")
            product = (entry.product or "").strip().lower().replace(" ", "_")
            if not vendor or not product:
                continue
            rows.append(
                {
                    "id": uuid.uuid4(),
                    "cve_id": row.id,
                    "vendor": vendor[:255],
                    "product": product[:255],
                    "vulnerable": True,
                    "raw_source": {"source": "cisa_kev", "vendorProject": entry.vendor_project, "product": entry.product},
                }
            )
        if rows:
            await session.execute(insert(CveAffectedProduct), rows)
    return counts
