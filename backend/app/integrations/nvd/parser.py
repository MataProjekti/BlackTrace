from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.models.enums import Severity

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CWE_RE = re.compile(r"^CWE-\d+$")


@dataclass(frozen=True)
class ParsedAffectedProduct:
    part: str | None
    vendor: str
    product: str
    cpe_criteria: str
    version: str | None = None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    version_range: str | None = None
    vulnerable: bool = True
    raw: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedCve:
    cve_id: str
    description: str
    published_at: datetime | None
    modified_at: datetime | None
    cvss_score: float | None
    cvss_vector: str | None
    cvss_version: str | None
    cvss_v2_score: float | None
    cvss_v2_vector: str | None
    severity: Severity
    cwe_ids: list[str]
    references: list[str]
    vuln_status: str | None
    affected_products: list[ParsedAffectedProduct]
    raw: dict


def _parse_dt(value: object) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def severity_from_score(score: float | None) -> Severity:
    if score is None:
        return Severity.info
    if score >= 9.0:
        return Severity.critical
    if score >= 7.0:
        return Severity.high
    if score >= 4.0:
        return Severity.medium
    if score > 0.0:
        return Severity.low
    return Severity.info


def _normalize_severity(value: object, score: float | None) -> Severity:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {s.value for s in Severity}:
            return Severity(lowered)
    return severity_from_score(score)


def _pick_metric(cve: dict, key: str) -> dict | None:
    metrics = cve.get("metrics") or {}
    entries = metrics.get(key) or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        data = entry.get("cvssData")
        # Prefer the primary/NVD metric when present.
        if isinstance(data, dict):
            return entry
    return None


def _metric_score(entry: dict | None) -> tuple[float | None, str | None, str | None, str | None]:
    if not entry:
        return None, None, None, None
    data = entry.get("cvssData") or {}
    score = data.get("baseScore")
    vector = data.get("vectorString")
    version = data.get("version") or entry.get("cvssData", {}).get("version")
    severity = entry.get("baseSeverity") or data.get("baseSeverity")
    return (
        float(score) if score is not None else None,
        str(vector) if vector else None,
        str(version) if version else None,
        str(severity) if severity else None,
    )


def _pick_description(cve: dict) -> str:
    descriptions = cve.get("descriptions") or []
    english: str | None = None
    fallback: str | None = None
    for desc in descriptions:
        if not isinstance(desc, dict):
            continue
        value = str(desc.get("value") or "").strip()
        if not value:
            continue
        lang = str(desc.get("lang") or "").lower()
        if lang == "en":
            english = value
            break
        fallback = fallback or value
    return english or fallback or ""


def _collect_cwes(cve: dict) -> list[str]:
    out: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("description") or []:
            if isinstance(desc, dict):
                value = str(desc.get("value") or "").strip()
                if _CWE_RE.match(value) and value not in out:
                    out.append(value)
    return out


def _collect_references(cve: dict) -> list[str]:
    refs: list[str] = []
    for ref in cve.get("references") or []:
        if isinstance(ref, dict):
            url = str(ref.get("url") or "").strip()
            if url and url not in refs:
                refs.append(url)
    return refs


def unescape_cpe_component(value: str) -> str:
    """Undo CPE 2.3 backslash escaping and turn wildcard placeholders into ''."""
    out = value.replace("\\:", ":").replace("\\/", "/").replace("\\\\", "\\")
    return out.strip()


def parse_cpe23(criteria: str) -> tuple[str | None, str, str, str | None]:
    """Split a CPE 2.3 formatted string into (part, vendor, product, version)."""
    text = (criteria or "").strip()
    if not text.startswith("cpe:2.3:"):
        return None, "", "", None
    # Split on unescaped colons only.
    parts: list[str] = []
    current = ""
    escaped = False
    for ch in text[8:]:
        if escaped:
            current += "\\" + ch
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            parts.append(current)
            current = ""
        else:
            current += ch
    parts.append(current)
    # parts: [part, vendor, product, version, update, edition, language, sw_edition, target_sw, target_hw, other]
    part = unescape_cpe_component(parts[0]) if len(parts) > 0 else None
    vendor = unescape_cpe_component(parts[1]) if len(parts) > 1 else ""
    product = unescape_cpe_component(parts[2]) if len(parts) > 2 else ""
    version_raw = unescape_cpe_component(parts[3]) if len(parts) > 3 else ""
    version = version_raw if version_raw not in {"", "*", "-"} else None
    if part in {"", "*", "-"}:
        part = None
    return part, vendor.lower(), product.lower(), version


def describe_range(
    *,
    version: str | None,
    start_inc: str | None,
    start_exc: str | None,
    end_inc: str | None,
    end_exc: str | None,
) -> str | None:
    bounds: list[str] = []
    if start_inc:
        bounds.append(f">= {start_inc}")
    if start_exc:
        bounds.append(f"> {start_exc}")
    if end_inc:
        bounds.append(f"<= {end_inc}")
    if end_exc:
        bounds.append(f"< {end_exc}")
    if bounds:
        return ", ".join(bounds)
    return version


def _iter_cpe_matches(nodes: list) -> list[dict]:
    matches: list[dict] = []
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        for match in node.get("cpeMatch") or []:
            if isinstance(match, dict):
                matches.append(match)
        children = node.get("children")
        if isinstance(children, list):
            matches.extend(_iter_cpe_matches(children))
    return matches


def _parse_affected_products(cve: dict) -> list[ParsedAffectedProduct]:
    seen: set[tuple] = set()
    products: list[ParsedAffectedProduct] = []
    for config in cve.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        for match in _iter_cpe_matches(config.get("nodes") or []):
            criteria = str(match.get("criteria") or "")
            if not criteria.startswith("cpe:2.3:"):
                continue
            part, vendor, product, version = parse_cpe23(criteria)
            if not vendor or not product:
                continue
            vulnerable = bool(match.get("vulnerable", True))
            start_inc = match.get("versionStartIncluding")
            start_exc = match.get("versionStartExcluding")
            end_inc = match.get("versionEndIncluding")
            end_exc = match.get("versionEndExcluding")
            key = (criteria, start_inc, start_exc, end_inc, end_exc, vulnerable)
            if key in seen:
                continue
            seen.add(key)
            version_range = describe_range(
                version=version,
                start_inc=start_inc,
                start_exc=start_exc,
                end_inc=end_inc,
                end_exc=end_exc,
            )
            products.append(
                ParsedAffectedProduct(
                    part=part,
                    vendor=vendor,
                    product=product,
                    cpe_criteria=criteria,
                    version=version,
                    version_start_including=start_inc,
                    version_start_excluding=start_exc,
                    version_end_including=end_inc,
                    version_end_excluding=end_exc,
                    version_range=version_range,
                    vulnerable=vulnerable,
                    raw=match,
                )
            )
    return products


def parse_nvd_cve(item: dict) -> ParsedCve | None:
    """Map one NVD API 2.0 vulnerability entry into a ParsedCve. Returns None if unusable."""
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id") or "").strip().upper()
    if not _CVE_RE.match(cve_id):
        return None

    v3_entry = _pick_metric(cve, "cvssMetricV31") or _pick_metric(cve, "cvssMetricV30")
    v2_entry = _pick_metric(cve, "cvssMetricV2")
    v3_score, v3_vector, v3_version, v3_severity = _metric_score(v3_entry)
    v2_score, v2_vector, _, v2_severity = _metric_score(v2_entry)

    if v3_score is not None:
        score, vector, version = v3_score, v3_vector, (v3_version or "3.1")
        severity = _normalize_severity(v3_severity, score)
    elif v2_score is not None:
        score, vector, version = v2_score, v2_vector, "2.0"
        severity = _normalize_severity(v2_severity, score)
    else:
        score, vector, version = None, None, None
        severity = Severity.info

    return ParsedCve(
        cve_id=cve_id,
        description=_pick_description(cve),
        published_at=_parse_dt(cve.get("published")),
        modified_at=_parse_dt(cve.get("lastModified")),
        cvss_score=score,
        cvss_vector=vector,
        cvss_version=version,
        cvss_v2_score=v2_score,
        cvss_v2_vector=v2_vector,
        severity=severity,
        cwe_ids=_collect_cwes(cve),
        references=_collect_references(cve),
        vuln_status=str(cve.get("vulnStatus")) if cve.get("vulnStatus") else None,
        affected_products=_parse_affected_products(cve),
        raw=item,
    )
