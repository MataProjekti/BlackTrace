# BLACKTRACE — Security Score and Priority Methodology

This document defines the Security Score, remediation priority, and remediation SLAs. The code is the
source of truth: `backend/app/services/scoring.py`, `backend/app/services/priority.py`, and
`backend/app/services/version_match.py`. The worked examples below are reproduced exactly by
`backend/tests/test_phase5_correlation_scoring.py`.

The score is computed from **real recorded data only**: findings created by matching recorded asset
software against NVD/CISA affected products, open incidents, open configuration findings, and SLA
timestamps. It is never random, decorative, or generated for demonstration.

---

## 1. Security Score (0–100, higher is better)

Start at **100** and subtract four independently capped category penalties.

### 1.1 Category 1 — Vulnerability exposure (cap 45)

For each open finding (status `needs_review`, `new`, or `reviewed`):

```
penalty = vuln_weight(severity)
        x criticality_multiplier(asset.criticality)
        x exposure_multiplier
        x kev_multiplier
        + 4.0 if the CVE is listed in CISA KEV
```

| Severity | `vuln_weight` |
| --- | --- |
| critical | 12.0 |
| high | 6.0 |
| medium | 2.5 |
| low | 0.8 |
| info | 0.2 |

| Asset criticality | Multiplier |
| --- | --- |
| critical | 1.5 |
| high | 1.25 |
| medium | 1.0 |
| low | 0.75 |

- `exposure_multiplier` = 1.25 for internet-facing assets, otherwise 1.0.
- `kev_multiplier` = 1.5 for KEV-listed CVEs, otherwise 1.0.
- If the asset was deleted, its findings are excluded from the dashboard state (assets are soft-deleted).

The sum is capped at **45**. One noisy category therefore cannot drive the score to zero.

### 1.2 Category 2 — Overdue remediation SLA (cap 20)

For each open finding whose `sla_due_at` is in the past (an `accepted` finding is overdue only after
its `accepted_until` expiry):

```
penalty = overdue_weight(severity) + (2.0 if KEV)
```

| Severity | `overdue_weight` |
| --- | --- |
| critical | 4.0 |
| high | 3.0 |
| medium | 2.0 |
| low | 1.0 |
| info | 0.5 |

Capped at **20**.

### 1.3 Category 3 — Open incidents (cap 20)

For each open incident (status `open`, `investigating`, or `contained`):

| Severity | Penalty |
| --- | --- |
| critical | 8.0 |
| high | 5.0 |
| medium | 2.0 |
| low | 1.0 |
| info | 0.0 |

Capped at **20**. Resolved incidents do not penalize the current score. Incidents created by the
simulator are included while they are open, and are labeled `is_simulated=true`; they are removed by
the simulator reset endpoint.

### 1.4 Category 4 — Recorded configuration findings (cap 15)

For each configuration finding with status `open` or `acknowledged`:

| Severity | Penalty |
| --- | --- |
| critical | 4.0 |
| high | 2.5 |
| medium | 1.0 |
| low | 0.3 |
| info | 0.0 |

Capped at **15**.

### 1.5 Result

```
score = max(0, 100 - min(exposure_raw, 45) - min(overdue_raw, 20) - min(incident_raw, 20) - min(config_raw, 15))
```

The score is rounded to one decimal. Each category's raw, capped penalty and cap are returned in
`GET /api/v1/dashboard/overview` under `score_breakdown`, so the UI can show exactly how the number
was produced.

| Band | Score |
| --- | --- |
| strong | 90.0 – 100 |
| good | 75.0 – 89.9 |
| fair | 50.0 – 74.9 |
| poor | 25.0 – 49.9 |
| critical | 0 – 24.9 |

### 1.6 Worked examples

**Example 1 — Clean organization.** No findings, incidents, or configuration findings.
All penalties are 0 → **score 100.0** (strong).

**Example 2 — One KEV-listed critical finding.** Critical finding on a high-criticality,
internet-facing asset; CVE is KEV-listed; not overdue.

```
exposure = 12.0 x 1.25 x 1.25 x 1.5 + 4.0
         = 18.75 x 1.5 + 4.0
         = 28.125 + 4.0
         = 32.125
score    = 100 - 32.125 = 67.875 -> 67.9 (fair)
```

**Example 3 — Mixed estate.**

| Finding | Severity | Asset criticality | Internet-facing | KEV | Overdue |
| --- | --- | --- | --- | --- | --- |
| a | critical | critical | yes | no | yes |
| b | high | medium | no | yes | no |
| c | medium | low | yes | no | no |
| d | low | medium | no | no | yes |

```
a exposure = 12.0 x 1.5 x 1.25      = 22.5
b exposure = 6.0 x 1.0 x 1.0 x 1.5 + 4.0 = 13.0
c exposure = 2.5 x 0.75 x 1.25      = 2.34375
d exposure = 0.8                     = 0.8
exposure raw = 38.64375 -> capped 38.64375 (below cap 45)

overdue raw  = 4.0 (a, critical) + 1.0 (d, low) = 5.0
incidents    = one open high incident           = 5.0
config       = one open medium finding          = 1.0

total deduction = 38.64375 + 5.0 + 5.0 + 1.0 = 49.64375
score           = 100 - 49.64375 = 50.35625 -> 50.4 (fair)
```

**Example 4 — Category cap protects the score.** Ten identical findings: critical severity, critical
asset, internet-facing, not KEV, not overdue.

```
per finding = 12.0 x 1.5 x 1.25 = 22.5
raw exposure = 225.0 -> capped at 45.0
score = 100 - 45.0 = 55.0 (fair)
```

**Example 5 — All categories saturated.** Ten critical findings on critical internet-facing assets
(non-KEV, all overdue), five open critical incidents, ten open high configuration findings.

```
exposure = min(225.0, 45) = 45.0
overdue  = min(10 x 4.0, 20) = 20.0
incidents= min(5 x 8.0, 20) = 20.0
config   = min(10 x 2.5, 15) = 15.0
score    = 100 - 100 = 0.0 (critical)
```

---

## 2. Remediation priority score (0–100 per finding)

Each finding in `GET /api/v1/asset-vulnerabilities/queue` and in the CVE detail payload includes
`priority_score` and `priority.components`:

```
priority = 100 x (0.40 x cvss/10
                + 0.20 x kev
                + 0.20 x criticality
                + 0.10 x exposure
                + 0.10 x min(age_days / 30, 1))
```

| Component | Normalization | Weight |
| --- | --- | --- |
| CVSS | `cvss_score / 10`, clamped to 0..1; 0 when unknown | 0.40 |
| KEV | 1 if CVE is in CISA KEV, else 0 | 0.20 |
| Asset criticality | critical 1.0, high 0.75, medium 0.5, low 0.25 | 0.20 |
| Exposure | 1 if asset is internet-facing, else 0 | 0.10 |
| Age | `min(days since first_seen / 30, 1)` | 0.10 |

**Worked example:** CVSS 9.8, KEV-listed, critical asset, internet-facing, first seen 15 days ago.

```
points = 40 x 0.98 + 20 + 20 + 10 + 10 x 0.5
       = 39.2 + 20 + 20 + 10 + 5
       = 94.2
```

The API response exposes `score`, `formula`, `weights`, and every component's `raw`, `normalized`,
`weight`, `points`, and `explanation`.

---

## 3. Correlation match confidence

`asset_vulnerabilities` rows are created only when a recorded software item on a recorded asset
matches a CVE affected-product entry (CPE 2.3):

| Confidence | Condition | Initial status |
| --- | --- | --- |
| `high` | Recorded CPE matches `cpe_criteria` (vendor, product, part) and the version satisfies the range | `new` |
| `medium` | Normalized product name (and vendor when recorded) matches, version satisfies the range, or CPE has no version constraint | `new` |
| `needs_review` | Product/vendor matches but the installed version is missing, so the range cannot be verified | `needs_review` |
| no match | Version outside the range, vendor mismatch, or no product match | no row |

Version comparison uses `packaging.version.Version`; non-PEP 440 strings fall back to a tokenized
numeric/text comparison. Ranges honor `versionStartIncluding`, `versionStartExcluding`,
`versionEndIncluding`, and `versionEndExcluding` exactly.

Every finding stores `match_confidence` and a human-readable `match_reason`.

---

## 4. Remediation SLA

`sla_due_at = first_seen + sla_days(severity)`, configurable per organization through
`PATCH /api/v1/settings/org`.

| Severity | Default days |
| --- | --- |
| critical | 7 |
| high | 14 |
| medium | 30 |
| low | 90 |
| info | 180 |
| KEV-listed (any severity) | 3 |

Organization settings override defaults (`sla_days`, `kev_sla_days`). A finding is overdue when its
status is open and `sla_due_at < now`. Accepted findings are not overdue until `accepted_until`
passes.

---

## 5. Remediation workflow

`needs_review` → `new` → `reviewed` → `accepted` → `remediated`, with these allowed transitions:

- `needs_review`: new, reviewed, remediated
- `new`: reviewed, remediated
- `reviewed`: accepted, remediated
- `accepted`: remediated, reviewed
- `remediated`: new (reopen)

Accepting a finding requires `justification` and a future `accepted_until`. Every transition appends a
row to `asset_vulnerability_history` with actor, from/to status, and note.

---

## 6. Time-range behaviour of `GET /api/v1/dashboard/overview`

- Score, severity counters, remediation counts, SLA compliance, and riskiest assets describe the
  **current** state at request time.
- `range` (`24h`, `7d`, `30d`, `90d`, or `custom` with `from`/`to`) filters the alert funnel, top
  MITRE tactics, incident metrics, incident counts, recent alerts, and the snapshot trend.
- `vulnerability_trend` contains only stored daily snapshots (`security_score_snapshots`) inside the
  range. A daily Celery task stores one snapshot per organization per day (unique on
  `organization_id + snapshot_date`); no historical points are invented.
