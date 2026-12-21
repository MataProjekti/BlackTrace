"""Vulnerability-to-asset correlation (Phase 5)."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.integrations.nvd.parser import parse_cpe23
from app.models.asset import Asset
from app.models.asset_software import AssetSoftware
from app.models.asset_vulnerability import AssetVulnerability
from app.models.cve import Cve
from app.models.cve_affected_product import CveAffectedProduct
from app.models.enums import VulnerabilityStatus
from app.models.organization import Organization
from app.repositories.asset_repository import AssetRepository
from app.repositories.finding_repository import FindingRepository
from app.services.priority import compute_priority, compute_sla_due, is_sla_overdue
from app.services.version_match import version_in_range

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalize_name(value: str | None) -> str:
    """Normalize vendor/product/software names for comparison: lowercase, separators -> space."""
    if not value:
        return ""
    text = value.strip().lower().replace("_", " ").replace("-", " ")
    text = _NON_ALNUM.sub(" ", text)
    return " ".join(text.split())


def _strip_vendor_prefix(name: str, vendor: str | None) -> str:
    vendor_norm = normalize_name(vendor)
    if vendor_norm and name.startswith(vendor_norm + " "):
        return name[len(vendor_norm) + 1 :].strip()
    return name


def _product_candidates(sw: AssetSoftware) -> set[str]:
    name_norm = normalize_name(sw.name)
    candidates = {name_norm} if name_norm else set()
    stripped = _strip_vendor_prefix(name_norm, sw.vendor)
    if stripped:
        candidates.add(stripped)
    return candidates


def _cpe_matches(sw: AssetSoftware, ap: CveAffectedProduct) -> tuple[bool, str | None]:
    """Check whether the software's recorded CPE matches the affected-product CPE."""
    if not sw.cpe or not ap.cpe_criteria:
        return False, None
    sw_part, sw_vendor, sw_product, sw_version = parse_cpe23(sw.cpe)
    ap_part, ap_vendor, ap_product, _ = parse_cpe23(ap.cpe_criteria)
    if sw_vendor != ap_vendor or sw_product != ap_product:
        return False, None
    if sw_part and ap_part and sw_part != ap_part:
        return False, None
    version = sw_version or sw.version
    return True, version


def _version_ok(ap: CveAffectedProduct, version: str | None) -> bool | None:
    """True = in range, False = out of range, None = cannot decide (missing version)."""
    has_bounds = any(
        [
            ap.version_start_including,
            ap.version_start_excluding,
            ap.version_end_including,
            ap.version_end_excluding,
        ]
    )
    if not has_bounds and (not ap.version or ap.version in {"*", "-"}):
        # Wildcard version: applies to all versions of the product.
        return True
    if not version:
        return None
    return version_in_range(
        version,
        exact=(ap.version if (not has_bounds and ap.version not in {"*", "-"}) else None),
        start_including=ap.version_start_including,
        start_excluding=ap.version_start_excluding,
        end_including=ap.version_end_including,
        end_excluding=ap.version_end_excluding,
    )


_CONFIDENCE_RANK = {"high": 3, "medium": 2, "needs_review": 1}


def match_software(
    sw: AssetSoftware,
    affected: list[CveAffectedProduct],
) -> list[dict]:
    """Pure matcher: returns candidate matches for one software entry against affected products."""
    results: list[dict] = []
    sw_vendor_norm = normalize_name(sw.vendor)
    candidates = _product_candidates(sw)
    if not candidates:
        return results
    sw_version = sw.version or (parse_cpe23(sw.cpe)[3] if sw.cpe else None)

    for ap in affected:
        if not ap.vulnerable:
            continue
        ap_vendor_norm = normalize_name(ap.vendor)
        ap_product_norm = normalize_name(ap.product)
        if ap_product_norm not in candidates:
            continue
        # Vendor must agree when the asset records a vendor (or the CPE vendor prefix did).
        vendor_recorded = bool(sw_vendor_norm)
        vendor_ok = (not vendor_recorded) or sw_vendor_norm == ap_vendor_norm
        if not vendor_ok:
            continue

        cpe_ok, cpe_version = _cpe_matches(sw, ap)
        if cpe_ok:
            version = cpe_version or sw_version
            in_range = _version_ok(ap, version)
            if in_range is False:
                continue
            reason = f"CPE matched {ap.cpe_criteria}"
            if in_range is None:
                return_or_append = {
                    "cve_id": ap.cve_id,
                    "confidence": "needs_review",
                    "status": "needs_review",
                    "reason": reason + "; version is not recorded, so the range cannot be verified",
                }
                results.append(return_or_append)
                continue
            if ap.version_range:
                reason += f"; version {version} is in range {ap.version_range}"
            results.append(
                {"cve_id": ap.cve_id, "confidence": "high", "status": "new", "reason": reason}
            )
            continue

        # Normalized name match (product + vendor when both exist).
        in_range = _version_ok(ap, sw.version)
        range_text = ap.version_range or (ap.version if ap.version not in {"*", "-"} else None)
        if in_range is False:
            continue
        if in_range is None:
            results.append(
                {
                    "cve_id": ap.cve_id,
                    "confidence": "needs_review",
                    "status": "needs_review",
                    "reason": (
                        f"Product name matches CVE-affected product {ap.vendor}/{ap.product}"
                        f" ({range_text or 'version range'}), but the installed version is not recorded"
                    ),
                }
            )
            continue
        confidence = "medium"
        status = "new"
        reason = (
            f"Normalized product name matches {ap.vendor}/{ap.product}"
            + (f" version {sw.version} in range {range_text}" if range_text else " (no version constraint in CPE)")
        )
        if not vendor_recorded:
            reason += "; software vendor not recorded on the asset"
        results.append({"cve_id": ap.cve_id, "confidence": confidence, "status": status, "reason": reason})
    return results


async def correlate_organization(
    session: AsyncSession,
    organization_id: uuid.UUID,
    *,
    now: datetime | None = None,
    commit: bool = True,
) -> dict:
    """Match all active assets' software against CVE affected products. Idempotent."""
    now = now or datetime.now(UTC)
    org = (await session.execute(select(Organization).where(Organization.id == organization_id))).scalar_one_or_none()
    if org is None:
        return {"created": 0, "updated": 0, "needs_review": 0, "assets_scanned": 0, "total_findings": 0}
    org_settings = org.settings or {}

    asset_repo = AssetRepository(session, organization_id)
    finding_repo = FindingRepository(session, organization_id)
    assets = await asset_repo.list_all_active()
    software = await asset_repo.list_software()
    assets_by_id = {a.id: a for a in assets}
    software_by_asset: dict[uuid.UUID, list[AssetSoftware]] = {}
    for sw in software:
        if sw.asset_id in assets_by_id:
            software_by_asset.setdefault(sw.asset_id, []).append(sw)

    # Candidate affected products: narrow the query by normalized product/vendor names in Python.
    all_affected = list(
        (
            await session.execute(
                select(CveAffectedProduct, Cve)
                .join(Cve, Cve.id == CveAffectedProduct.cve_id)
                .where(CveAffectedProduct.vulnerable.is_(True))
            )
        ).all()
    )
    affected_by_product: dict[str, list[tuple[CveAffectedProduct, Cve]]] = {}
    for ap, cve in all_affected:
        affected_by_product.setdefault(normalize_name(ap.product), []).append((ap, cve))

    existing = await finding_repo.list_all()
    existing_by_key = {(f.asset_id, f.cve_id): f for f in existing}

    best: dict[tuple[uuid.UUID, uuid.UUID], dict] = {}
    for asset_id, sw_list in software_by_asset.items():
        for sw in sw_list:
            candidate_lists: list[tuple[CveAffectedProduct, Cve]] = []
            for name in _product_candidates(sw):
                candidate_lists.extend(affected_by_product.get(name, []))
            if not candidate_lists:
                continue
            aps = [pair[0] for pair in candidate_lists]
            cve_by_id = {pair[1].id: pair[1] for pair in candidate_lists}
            for m in match_software(sw, aps):
                key = (asset_id, m["cve_id"])
                current = best.get(key)
                if current is None or _CONFIDENCE_RANK[m["confidence"]] > _CONFIDENCE_RANK[current["confidence"]]:
                    m = {**m, "software_id": sw.id, "cve": cve_by_id.get(m["cve_id"])}
                    best[key] = m

    created = 0
    updated = 0
    needs_review = 0
    touched_keys: set[tuple[uuid.UUID, uuid.UUID]] = set()
    for (asset_id, cve_db_id), m in best.items():
        asset = assets_by_id.get(asset_id)
        cve: Cve | None = m.get("cve")
        if asset is None or cve is None:
            continue
        touched_keys.add((asset_id, cve_db_id))
        finding = existing_by_key.get((asset_id, cve_db_id))
        priority = compute_priority(
            cvss_score=cve.cvss_score,
            is_kev=cve.is_kev,
            asset_criticality=asset.criticality.value if hasattr(asset.criticality, "value") else str(asset.criticality),
            internet_facing=bool(asset.is_internet_facing),
            age_days=0.0,
        )
        status_value = m["status"]
        if status_value == "needs_review":
            needs_review += 1
        if finding is None:
            first_seen = now
            finding = AssetVulnerability(
                organization_id=organization_id,
                asset_id=asset_id,
                cve_id=cve_db_id,
                source_software_id=m["software_id"],
                status=VulnerabilityStatus(status_value),
                match_confidence=m["confidence"],
                match_reason=m["reason"],
                first_seen=first_seen,
                last_seen=now,
                sla_due_at=compute_sla_due(
                    first_seen, cve.severity.value, is_kev=cve.is_kev, org_settings=org_settings
                ),
                priority_score=priority["score"],
                priority_components=priority,
            )
            finding_repo.add(finding)
            await session.flush()
            finding_repo.add_history(
                finding_id=finding.id, from_status=None, to_status=status_value, actor_id=None, note="Correlation match created"
            )
            existing_by_key[(asset_id, cve_db_id)] = finding
            created += 1
        else:
            current_status = finding.status.value if hasattr(finding.status, "value") else str(finding.status)
            changed = False
            if finding.match_confidence != m["confidence"] or finding.match_reason != m["reason"]:
                finding.match_confidence = m["confidence"]
                finding.match_reason = m["reason"]
                changed = True
            if finding.source_software_id != m["software_id"]:
                finding.source_software_id = m["software_id"]
                changed = True
            if current_status == "needs_review" and status_value == "new":
                finding.status = VulnerabilityStatus.new
                finding_repo.add_history(
                    finding_id=finding.id,
                    from_status="needs_review",
                    to_status="new",
                    actor_id=None,
                    note="Match confidence improved on rescan",
                )
                changed = True
            first_seen = finding.first_seen or now
            age_days = max(0.0, (now - (first_seen if first_seen.tzinfo else first_seen.replace(tzinfo=UTC))).total_seconds() / 86400)
            priority = compute_priority(
                cvss_score=cve.cvss_score,
                is_kev=cve.is_kev,
                asset_criticality=asset.criticality.value if hasattr(asset.criticality, "value") else str(asset.criticality),
                internet_facing=bool(asset.is_internet_facing),
                age_days=age_days,
            )
            finding.priority_score = priority["score"]
            finding.priority_components = priority
            if finding.sla_due_at is None:
                finding.sla_due_at = compute_sla_due(
                    first_seen, cve.severity.value, is_kev=cve.is_kev, org_settings=org_settings
                )
            finding.last_seen = now
            if changed:
                updated += 1

    # Recompute priority age component for all open findings of scanned assets.
    for (asset_id, cve_id), finding in existing_by_key.items():
        if (asset_id, cve_id) in touched_keys:
            continue
        status_value = finding.status.value if hasattr(finding.status, "value") else str(finding.status)
        if status_value == "remediated":
            continue
        cve = next((c for ap, c in all_affected if c.id == cve_id), None)
        asset = assets_by_id.get(asset_id)
        if cve is None or asset is None:
            continue
        first_seen = finding.first_seen or now
        age_days = max(0.0, (now - (first_seen if first_seen.tzinfo else first_seen.replace(tzinfo=UTC))).total_seconds() / 86400)
        priority = compute_priority(
            cvss_score=cve.cvss_score,
            is_kev=cve.is_kev,
            asset_criticality=asset.criticality.value if hasattr(asset.criticality, "value") else str(asset.criticality),
            internet_facing=bool(asset.is_internet_facing),
            age_days=age_days,
        )
        finding.priority_score = priority["score"]
        finding.priority_components = priority
        _ = is_sla_overdue(status_value, finding.sla_due_at, now, finding.accepted_until)

    await session.flush()
    total_findings = len(existing_by_key)
    if commit:
        await session.commit()
    return {
        "created": created,
        "updated": updated,
        "needs_review": needs_review,
        "assets_scanned": len(assets),
        "total_findings": total_findings,
    }


async def correlate_all_organizations(session: AsyncSession, *, commit: bool = True) -> dict:
    org_ids = list((await session.execute(select(Organization.id).where(Organization.is_active.is_(True)))).scalars().all())
    totals = {"created": 0, "updated": 0, "needs_review": 0, "organizations": len(org_ids)}
    for org_id in org_ids:
        result = await correlate_organization(session, org_id, commit=False)
        totals["created"] += int(result["created"])
        totals["updated"] += int(result["updated"])
        totals["needs_review"] += int(result["needs_review"])
    if commit:
        await session.commit()
    return totals


__all__ = ["correlate_all_organizations", "correlate_organization", "match_software", "normalize_name"]
