"""Remediation priority score and SLA helpers (documented in docs/SCORING.md)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

DEFAULT_SLA_DAYS: dict[str, int] = {"critical": 7, "high": 14, "medium": 30, "low": 90, "info": 180}
DEFAULT_KEV_SLA_DAYS = 3

PRIORITY_WEIGHTS: dict[str, float] = {
    "cvss": 0.40,
    "kev": 0.20,
    "asset_criticality": 0.20,
    "exposure": 0.10,
    "age": 0.10,
}
CRITICALITY_SCORE: dict[str, float] = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}


def compute_priority(
    *,
    cvss_score: float | None,
    is_kev: bool,
    asset_criticality: str,
    internet_facing: bool,
    age_days: float,
) -> dict[str, Any]:
    """Return priority 0-100 plus each documented component."""
    cvss_norm = max(0.0, min(float(cvss_score or 0.0) / 10.0, 1.0))
    crit_norm = CRITICALITY_SCORE.get((asset_criticality or "medium").lower(), 0.5)
    kev_norm = 1.0 if is_kev else 0.0
    exposure_norm = 1.0 if internet_facing else 0.0
    age_norm = max(0.0, min(float(age_days) / 30.0, 1.0))
    components = {
        "cvss": {
            "raw": round(float(cvss_score or 0.0), 2),
            "normalized": round(cvss_norm, 4),
            "weight": PRIORITY_WEIGHTS["cvss"],
            "points": round(100 * PRIORITY_WEIGHTS["cvss"] * cvss_norm, 2),
            "explanation": "cvss_score / 10, weight 0.40",
        },
        "kev": {
            "raw": bool(is_kev),
            "normalized": kev_norm,
            "weight": PRIORITY_WEIGHTS["kev"],
            "points": round(100 * PRIORITY_WEIGHTS["kev"] * kev_norm, 2),
            "explanation": "1 if listed in CISA KEV else 0, weight 0.20",
        },
        "asset_criticality": {
            "raw": (asset_criticality or "medium").lower(),
            "normalized": crit_norm,
            "weight": PRIORITY_WEIGHTS["asset_criticality"],
            "points": round(100 * PRIORITY_WEIGHTS["asset_criticality"] * crit_norm, 2),
            "explanation": "critical=1.0, high=0.75, medium=0.5, low=0.25, weight 0.20",
        },
        "exposure": {
            "raw": bool(internet_facing),
            "normalized": exposure_norm,
            "weight": PRIORITY_WEIGHTS["exposure"],
            "points": round(100 * PRIORITY_WEIGHTS["exposure"] * exposure_norm, 2),
            "explanation": "1 if asset is internet-facing else 0, weight 0.10",
        },
        "age": {
            "raw_days": round(float(age_days), 2),
            "normalized": round(age_norm, 4),
            "weight": PRIORITY_WEIGHTS["age"],
            "points": round(100 * PRIORITY_WEIGHTS["age"] * age_norm, 2),
            "explanation": "min(age_days / 30, 1), weight 0.10",
        },
    }
    score = round(sum(c["points"] for c in components.values()), 1)
    return {
        "score": score,
        "formula": "100 x (0.40*cvss/10 + 0.20*kev + 0.20*criticality + 0.10*exposure + 0.10*min(age_days/30,1))",
        "weights": PRIORITY_WEIGHTS,
        "components": components,
    }


def sla_days_for(
    severity: str,
    *,
    is_kev: bool,
    org_settings: dict | None = None,
) -> int:
    settings = org_settings or {}
    kev_days = int(settings.get("kev_sla_days", DEFAULT_KEV_SLA_DAYS))
    if is_kev:
        return max(1, kev_days)
    overrides = settings.get("sla_days") or {}
    sev = (severity or "info").lower()
    try:
        return max(1, int(overrides.get(sev, DEFAULT_SLA_DAYS.get(sev, 30))))
    except (TypeError, ValueError):
        return DEFAULT_SLA_DAYS.get(sev, 30)


def compute_sla_due(
    first_seen: datetime,
    severity: str,
    *,
    is_kev: bool,
    org_settings: dict | None = None,
) -> datetime:
    if first_seen.tzinfo is None:
        first_seen = first_seen.replace(tzinfo=UTC)
    days = sla_days_for(severity, is_kev=is_kev, org_settings=org_settings)
    return first_seen + timedelta(days=days)


def is_sla_overdue(finding_status: str, sla_due_at: datetime | None, now: datetime, accepted_until: datetime | None = None) -> bool:
    if finding_status == "remediated" or sla_due_at is None:
        return False
    due = sla_due_at if sla_due_at.tzinfo else sla_due_at.replace(tzinfo=UTC)
    if finding_status == "accepted":
        if accepted_until is None:
            return True
        until = accepted_until if accepted_until.tzinfo else accepted_until.replace(tzinfo=UTC)
        return until < now
    return due < now
