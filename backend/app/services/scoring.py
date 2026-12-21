"""Security Score: a pure, documented function. See docs/SCORING.md for the methodology."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

OPEN_FINDING_STATUSES = frozenset({"needs_review", "new", "reviewed"})
ACTIVE_INCIDENT_STATUSES = frozenset({"open", "investigating", "contained"})

# Category 1: vulnerability exposure
VULN_WEIGHTS: dict[str, float] = {"critical": 12.0, "high": 6.0, "medium": 2.5, "low": 0.8, "info": 0.2}
CRITICALITY_MULTIPLIERS: dict[str, float] = {"critical": 1.5, "high": 1.25, "medium": 1.0, "low": 0.75}
EXPOSURE_MULTIPLIER_INTERNET = 1.25
KEV_MULTIPLIER = 1.5
KEV_FLAT_PENALTY = 4.0
EXPOSURE_CAP = 45.0

# Category 2: overdue SLA
OVERDUE_WEIGHTS: dict[str, float] = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.5}
OVERDUE_KEV_EXTRA = 2.0
SLA_CAP = 20.0

# Category 3: open incidents
INCIDENT_WEIGHTS: dict[str, float] = {"critical": 8.0, "high": 5.0, "medium": 2.0, "low": 1.0, "info": 0.0}
INCIDENT_CAP = 20.0

# Category 4: recorded configuration findings
CONFIG_WEIGHTS: dict[str, float] = {"critical": 4.0, "high": 2.5, "medium": 1.0, "low": 0.3, "info": 0.0}
CONFIG_CAP = 15.0


@dataclass(frozen=True)
class FindingInput:
    severity: str
    asset_criticality: str
    internet_facing: bool
    is_kev: bool
    sla_overdue: bool
    status: str


@dataclass(frozen=True)
class IncidentInput:
    severity: str
    status: str


@dataclass(frozen=True)
class ConfigFindingInput:
    severity: str
    status: str


@dataclass(frozen=True)
class ScoreInput:
    findings: Sequence[FindingInput]
    incidents: Sequence[IncidentInput]
    config_findings: Sequence[ConfigFindingInput]


def score_band(score: float) -> str:
    if score >= 90:
        return "strong"
    if score >= 75:
        return "good"
    if score >= 50:
        return "fair"
    if score >= 25:
        return "poor"
    return "critical"


def _cap(raw: float, cap: float) -> float:
    return round(min(raw, cap), 5)


def compute_security_score(data: ScoreInput) -> dict:
    """Compute the 0-100 Security Score (higher is better).

    Start at 100 and subtract four independently capped category penalties so no
    single noisy category can drive the score to zero on its own.
    """
    exposure_raw = 0.0
    overdue_raw = 0.0
    open_findings = 0
    overdue_findings = 0
    for f in data.findings:
        if f.status not in OPEN_FINDING_STATUSES:
            continue
        open_findings += 1
        severity = (f.severity or "info").lower()
        crit = (f.asset_criticality or "medium").lower()
        base = VULN_WEIGHTS.get(severity, 0.0)
        crit_mult = CRITICALITY_MULTIPLIERS.get(crit, 1.0)
        exposure_mult = EXPOSURE_MULTIPLIER_INTERNET if f.internet_facing else 1.0
        kev_mult = KEV_MULTIPLIER if f.is_kev else 1.0
        exposure_raw += base * crit_mult * exposure_mult * kev_mult
        if f.is_kev:
            exposure_raw += KEV_FLAT_PENALTY
        if f.sla_overdue:
            overdue_findings += 1
            overdue_raw += OVERDUE_WEIGHTS.get(severity, 0.0) + (OVERDUE_KEV_EXTRA if f.is_kev else 0.0)

    incident_raw = 0.0
    active_incidents = 0
    for inc in data.incidents:
        if inc.status not in ACTIVE_INCIDENT_STATUSES:
            continue
        active_incidents += 1
        incident_raw += INCIDENT_WEIGHTS.get((inc.severity or "info").lower(), 0.0)

    config_raw = 0.0
    open_config = 0
    for cf in data.config_findings:
        if (cf.status or "open").lower() not in {"open", "acknowledged"}:
            continue
        open_config += 1
        config_raw += CONFIG_WEIGHTS.get((cf.severity or "medium").lower(), 0.0)

    exposure = _cap(exposure_raw, EXPOSURE_CAP)
    overdue = _cap(overdue_raw, SLA_CAP)
    incidents = _cap(incident_raw, INCIDENT_CAP)
    config = _cap(config_raw, CONFIG_CAP)

    total_capped = round(exposure + overdue + incidents + config, 5)
    score = round(max(0.0, 100.0 - total_capped), 1)
    return {
        "score": score,
        "band": score_band(score),
        "breakdown": {
            "vulnerability_exposure": {
                "raw": round(exposure_raw, 2),
                "capped_penalty": exposure,
                "cap": EXPOSURE_CAP,
                "open_findings": open_findings,
                "formula": "sum(vuln_weight x criticality_mult x exposure_mult x kev_mult + 4 if KEV), cap 45",
            },
            "sla_overdue": {
                "raw": round(overdue_raw, 2),
                "capped_penalty": overdue,
                "cap": SLA_CAP,
                "overdue_findings": overdue_findings,
                "formula": "sum(overdue_weight + 2 if KEV), cap 20",
            },
            "open_incidents": {
                "raw": round(incident_raw, 2),
                "capped_penalty": incidents,
                "cap": INCIDENT_CAP,
                "active_incidents": active_incidents,
                "formula": "sum(incident_weight by severity), cap 20",
            },
            "configuration_findings": {
                "raw": round(config_raw, 2),
                "capped_penalty": config,
                "cap": CONFIG_CAP,
                "open_findings": open_config,
                "formula": "sum(config_weight by severity), cap 15",
            },
        },
        "total_deduction": total_capped,
        "weights": {
            "vulnerability": VULN_WEIGHTS,
            "criticality": CRITICALITY_MULTIPLIERS,
            "internet_exposure_multiplier": EXPOSURE_MULTIPLIER_INTERNET,
            "kev_multiplier": KEV_MULTIPLIER,
            "kev_flat_penalty": KEV_FLAT_PENALTY,
            "overdue": OVERDUE_WEIGHTS,
            "incidents": INCIDENT_WEIGHTS,
            "config": CONFIG_WEIGHTS,
        },
    }
