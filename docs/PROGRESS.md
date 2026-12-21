# BLACKTRACE — Progress

Mutable project state. The constitution lives in [`../AGENTS.md`](../AGENTS.md). Read both before starting any phase and update this file before finishing one.

Legend: `[ ]` not started · `[~]` in progress · `[x]` done · `[!]` blocked

---

## Phase checklist

### Phase 1 — Architecture, DB, scaffolding
- [x] Repo scaffolding per `AGENTS.md` layout (frontend/, backend/, infrastructure/, docs/)
- [x] Backend skeleton: FastAPI app, async SQLAlchemy 2.0 session, Pydantic v2 config
- [x] Base model conventions: UUID PKs, `organization_id`, timestamps, indexes
- [x] Alembic configured; initial migration generated (`0001_initial_schema`)
- [x] All 18 tables modeled and migrated with required constraints/indexes/JSONB columns
- [x] Health endpoints at `/health`, `/ready`, `/api/v1/health`, `/api/v1/ready`
- [x] PostgreSQL 16 and Redis services in `docker-compose.yml` with healthchecks
- [x] `.env.example` with all required keys; no `.env` committed
- [x] Lint/type/test configuration (ruff, mypy, pytest; eslint, tsc, Prettier)
- [x] Frontend foundation: Vite, strict TS, Tailwind tokens, shadcn/ui, router, Query client, Axios refresh interceptor, dark placeholder page
- [x] `docs/ARCHITECTURE.md` and `docs/ERD.md` written and aligned with the schema
- [x] Tests for configuration, health, and base model conventions
- [x] Migration SQL validated offline against the PostgreSQL dialect
- [!] Live `docker compose up` + real `alembic upgrade head` on an empty DB (blocked: Docker/PostgreSQL not installed in authoring environment; needs a Docker-enabled runner)

### Phase 2 — Auth, orgs, RBAC, MFA
- [~] Organization and user models with tenant isolation
- [~] Argon2id password hashing
- [~] JWT access tokens and refresh token rotation
- [~] TOTP MFA enrollment and verification
- [~] RBAC roles and permissions
- [~] Authorization enforced in the service layer
- [~] Tests for auth flows, token rotation, MFA, RBAC, and cross-tenant denial

### Phase 3 — Asset management
- [ ] Asset model with soft delete and JSONB metadata
- [ ] Asset CRUD repositories with `organization_id` filtering
- [ ] Asset services with authorization checks
- [ ] API endpoints for assets
- [ ] Tests for asset lifecycle and tenant isolation

### Phase 4 — NVD and CISA integrations
- [x] `docs/INTEGRATIONS.md` documents API key setup, rate limits, sync windows, schedule, manual commands, and search indexing
- [ ] NVD integration client and ingestion
- [ ] CISA KEV integration client and ingestion
- [ ] Vulnerability model with `cve_id` index and raw JSONB metadata
- [ ] Provenance tracking: real source data distinguished from simulator data
- [ ] Scheduled ingestion via Celery beat
- [ ] Tests for clients, parsing, ingestion, and idempotency

### Phase 5 — Correlation and Security Score
- [ ] Correlation of assets to known vulnerabilities
- [ ] Security Score computation from real data
- [ ] `docs/SCORING.md` documenting the formula
- [ ] Tests for correlation logic and score calculation

### Phase 6 — Incident management
- [ ] Incident model with soft delete
- [ ] Incident lifecycle and status transitions
- [ ] Incident services with authorization checks
- [ ] API endpoints for incidents
- [ ] Tests for lifecycle, authorization, and tenant isolation

### Phase 7 — Event simulator and WebSockets
- [ ] Event simulator producing clearly labeled events
- [ ] Persistence: `is_simulated=true`, `source='simulator'`
- [ ] WebSocket broadcast of live events to the UI
- [ ] UI labeling of simulated events as SIMULATED
- [ ] Tests for simulator labeling and WebSocket delivery

### Phase 8 — Frontend foundation and Command Center
- [ ] Vite + React + strict TypeScript setup
- [ ] Tailwind CSS and shadcn/ui configured
- [ ] Design tokens: graphite surfaces, green accent, semantic colors, Inter, JetBrains Mono
- [ ] App shell, routing, TanStack Query, Zustand store
- [ ] Command Center dashboard with KPIs and count-up animations
- [ ] `prefers-reduced-motion` support
- [ ] eslint + tsc clean; component tests

### Phase 9 — Vulnerability Intelligence, Assets, Incidents UI
- [ ] Vulnerability Intelligence views backed by NVD/CISA data
- [ ] Asset inventory views
- [ ] Incident management views
- [ ] Real vs simulated data visibly distinguished
- [ ] Tests for feature flows (including Playwright where applicable)

### Phase 10 — Threat Visualization and cinematic intro
- [ ] Network map showing only recorded asset relationships
- [ ] Graph force motion using React Flow / D3.js
- [ ] GSAP / Framer Motion cinematic intro
- [ ] Motion respects `prefers-reduced-motion`
- [ ] Tests for visualization behavior and no unmeasured-connection claims

### Phase 11 — Reports, audit, hardening
- [ ] Report generation from real data
- [ ] Audit history of actions and changes
- [ ] Hardening pass: secrets, tenant isolation review, dependency review
- [ ] Tests for reports, audit trail, and security regressions

### Phase 12 — Testing, CI, Docker, deployment
- [ ] Full backend test suite passing
- [ ] Full frontend test suite and Playwright E2E passing
- [ ] ruff, mypy, eslint, tsc all clean
- [ ] GitHub Actions CI pipeline
- [ ] Production Docker images and deployment configuration
- [ ] Final documentation update

---

## Phase 12 — Attack simulation & threat intelligence platform upgrade (2026-12-21)

- **State:** Implemented in place on top of the existing NVD/CISA KEV platform; backend API and frontend UI live-tested locally against `backend/dev.db`.
- **Auth & organizations:** Login, registration, logout and refresh fixed. Bootstrap administrator `aleksovmateja050@gmail.com` is created in an empty `Workspace` organization with `must_change_password=true`; the UI forces a password change before the platform opens. Organization profile (name, description, logo upload or URL), security settings (idle timeout, default difficulty, member invites), SLA policy, member invite (temp password shown once) / role change / removal, organization switch, creation and owner-only deletion are implemented. New organizations start completely empty.
- **Malware Simulation Lab:** 15 categories (ransomware, trojan, worm, spyware, keylogger, rootkit, RAT, botnet, cryptojacker, fileless, wiper, banking, infostealer, browser hijacker, supply chain) with unique visuals, stages, telemetry, alerts, MITRE mapping, investigation tasks, containment choices, difficulty multipliers, achievements and graded reports. Content lives in `backend/app/simulator/data/malware/*.json`; correct answers are stripped from read responses and graded server-side. All runs are `is_simulated=true`, `source=simulator`, labeled SIMULATED.
- **Interactive exercises:** 12 exercises in `backend/app/simulator/data/exercises/*.json` with distinct visual styles and evidence layouts, reusing the same safe grading/report pipeline.
- **Website Attack Simulator:** Passive-only URL analysis (scheme validation, public-IP SSRF guard with manual redirect re-validation, single HTTP GET with timeout/size cap, TLS probe, header/cookie/TLS/tech checks, risk score and recommendations) plus a hypothetical 9-stage attack timeline with attacker / analyst / SOC perspectives and per-stage MITRE + defenses. The local sandbox profile is the simulation target; external URLs receive passive analysis plus a fictional storyline only. Findings are stored in `website_analyses` with `is_simulated=false`, `source=passive_http`; saved attack sessions are SIMULATED.
- **History & reports:** Unified `simulation_sessions` table scoped per organization: list, detail, compare (2-4 runs), PDF report (`GET /api/v1/lab/sessions/{id}/report.pdf`), delete single, clear all. Tenant isolation enforced in the service layer.
- **Dashboard:** Command Center adds security recommendations, MITRE ATT&CK coverage (14 enterprise tactics, real vs simulated counts kept separate), recent security event timeline (real events plus clearly labeled simulated runs), simulation activity summary and threat intelligence (NVD CVE and CISA KEV catalog counts).
- **Local verification (2026-12-21):** backend `pytest` 98 passed before the dashboard timeline addition; `tests/test_phase12_upgrade.py` 15 passed after it. Live HTTP test against the running backend: 83/84 assertions passed; the one miss was a test-side expectation (an org rename request hit the API rate limit under the test's own burst); org isolation and unchanged A org were confirmed. Live browser check: admin login shows the forced password-change gate; demo login renders dashboard, Malware Lab (15 cards, full ransomware run to report), Website Attack (sandbox analysis + 9-stage timeline), Exercises (12 cards, session loads), Simulation History (modal detail, comparison, PDF buttons), Settings; console logs show no errors. Frontend `tsc`, `eslint` (0 errors) and `vite build` pass. Alembic PostgreSQL offline SQL for the full chain to `0004_platform_upgrade` generates successfully.
- **Local dev DB:** `backend/dev.db` was patched with `users.must_change_password`, `organizations.description`, `organizations.logo_url` and the `simulation_sessions` / `website_analyses` tables; `python -m app.core.seed` created the bootstrap administrator. Live-test accounts were removed afterwards.
- **Not run locally:** Docker/PostgreSQL live migration (no Docker or PostgreSQL locally); real NVD/CISA live sync was not re-run.

---

## Phase 13 — Website Threat Intelligence & Abuse Reporting Center (2026-12-21)

- **State:** Implemented in place on top of the existing platform; backend tests pass and the frontend builds. Live HTTP and browser checks are recorded below.
- **Scope:** Real passive website investigation, evidence-based classification across 15 abuse categories, external threat-intelligence integrations, abuse report drafts with editor and PDF, Serbian and international reporting destinations, history/search/filter/compare, global hosting map, provider key settings and SSRF-safe fetching.
- **Data model:** New tables `website_investigations`, `abuse_reports`, `intel_provider_credentials`, `reporting_destination_overrides` (migration `0005_website_threat_intel`). All rows are tenant-scoped by `organization_id`; investigations and reports store `is_simulated=false`, `source='website_intel'`.
- **Permissions:** `website_intel:read` (all roles), `website_intel:write` (owner, admin, analyst), `website_intel:admin` (owner, admin).
- **Consent model:** `external_intel_consent` is false by default. Without consent only a direct passive HTTP GET and TLS probe of the target run; DNS, RDAP, crt.sh, ipinfo and all threat-intelligence providers are recorded as `skipped_no_consent`. With consent, external lookups run concurrently and each failure is reported per provider.
- **Integrations:** Google Safe Browsing, VirusTotal, URLhaus, PhishTank, AlienVault OTX, AbuseIPDB, RDAP (WHOIS), DNS-over-HTTPS, crt.sh and ipinfo.io. Provider keys are encrypted with AES-GCM (`app/core/secret_box.py`) and never returned to the browser; org keys take priority over environment keys. Missing or failing providers show status `not_configured` / `unavailable` / `rate_limited` and never break other sources.
- **Classification:** Confirmed malicious status comes only from external malicious matches (Safe Browsing, VirusTotal >= 3 malicious engines, URLhaus, PhishTank). Heuristics produce strong or weak indicators only. Piracy and copyright categories are indicators, never legal findings.
- **Reports:** `PREPARE OFFICIAL REPORT` creates a draft (`prepared` -> `edited`). The editor allows editing description and comments, adding evidence, attaching up to 4 PNG/JPEG/WebP screenshots, choosing a destination, copying text, downloading PDF and opening the official site after an explicit confirmation checkbox. BLACKTRACE never submits reports and never reports them as submitted. A 422 is returned when no abuse indicators exist.
- **Destinations:** Official links only, configurable per organization by admins: Nacionalni CERT Srbije, Sajber straza, MUP Serbia, ZIS (copyright), Google Safe Browsing report pages, APWG, Microsoft, CISA, Europol EC3 and hosting provider abuse contact. Serbian channels are prioritised for matching abuse types.
- **Security:** URL validation, public-IP SSRF guard, DNS and redirect re-validation, http/https only with common ports, timeouts, response size caps, no file downloads or script execution, no form submission. Tenant isolation is enforced fail-closed in the service layer.
- **Frontend:** Routes under `/website-intel` (Center, Investigations, Investigation detail, Reports, Report editor, Map, Settings), added to the sidebar group "Website intel".
- **Verification:** `pytest tests/test_phase13_website_intel.py tests/test_models.py` passed (23 tests). Alembic offline SQL with a PostgreSQL dialect generates `0005_website_threat_intel` successfully. `tsc -b --noEmit`, `eslint` (0 errors) and `vite build` pass. `backend/dev.db` was patched with the 4 new tables.
- **Live API check (2026-12-21):** 38/38 assertions passed against the running backend on `dev.db`: real passive investigation of `https://example.com` without consent (HTTP/TLS probed, providers `skipped_no_consent`) and with consent (Cloudflare DoH resolved, ipinfo hosting data returned, crt.sh returned HTTP 502 and was reported as `unavailable`, unconfigured providers reported `not_configured`), investigation detail/PDF, history search and risk filter, map, provider key save/mask/clear, destination override/reset, report prepare/edit/PDF, cross-organization denial and deletion. Throwaway organizations and rows were removed afterwards.
- **Browser check (2026-12-21, demo user):** the sidebar shows the Website Intel group; the Intel Center, investigation detail (real assessment, score ring, 15 classification cards, Prepare official report), report editor (draft-not-submitted banner, snapshot fields, destination), investigation history, map, Abuse Reports and provider settings pages rendered without console errors. The report draft was created from the UI modal (abuse type `phishing`, destination `cert_rs`).
- **Not run locally:** Docker/PostgreSQL live migration; real keyed provider lookups (no API keys available locally); third-party providers not reachable from this network report `unavailable` (seen with crt.sh HTTP 502).

---

## Current status

- **Phase:** Phase 2 — Auth, orgs, RBAC, MFA (Phases 3 and 4 queued)
- **State:** Phase 2 backend in progress; Phase 3 sample CSV and Phase 4 integration strategy doc prepared; backend implementation queued until Phase 2 backend files are free
- **Checklist:** Phase 1: 13 done, 1 blocked · Phase 2: all items in progress · Phase 3: sample CSV done, backend items queued · Phase 4: strategy doc done, client/ingestion queued
- **Verification run locally:**
  - Backend: `pytest` 15 passed; `ruff check .` clean; `mypy app tests migrations` clean
  - Alembic: `upgrade head --sql` generated 376 lines of PostgreSQL DDL successfully
  - Frontend: `typecheck`, `lint`, `format:check`, and production `build` all pass
  - Compose YAML parsed successfully; all six services and environment anchors resolve
- **Not run locally:** Docker is not installed, and there is no local PostgreSQL 16, so live `docker compose up`, live `alembic upgrade head`, and browser rendering could not be executed here.

---

## Decisions

### Phase 1 — 2026-12-17
- Decision: Compose uses `${VAR:-default}` interpolation for all services instead of requiring a pre-existing `.env`.
- Rationale: acceptance requires `docker compose up` to work on a fresh checkout; real `.env` still overrides every default, so secrets remain environment-only.

### Phase 1 — 2026-12-17
- Decision: `cves` and `cve_affected_products` are global NVD/CISA reference data without `organization_id`; `sync_runs.organization_id` is nullable for system-wide syncs. Tenant scoping happens in tenant-owned correlation tables.
- Rationale: vulnerability definitions are shared, while assets, findings, incidents, and events remain tenant-scoped and repository-filtered.

### Phase 1 — 2026-12-17
- Decision: `docs/ERD.md` was corrected to match the implemented models/migration (`hashed_password`, `raw_source`, `relation_type`/`protocol`/`port`/`notes`, `scenario_id`/`mitre_tactic`/`payload`).
- Rationale: documentation must not describe a schema that differs from the database.

### Phase 1 — 2026-12-17
- Decision: local verification used Python 3.13.2 because Python 3.12 is not installed on the authoring machine; project metadata and Docker images still target Python 3.12.
- Rationale: keep the deployed/runtime contract at 3.12 while still running the quality gates locally.

### Phase 12 — 2026-12-21
- Decision: keep the existing stack (FastAPI, async SQLAlchemy, SQLite/PostgreSQL, Vite/React/TanStack Query/Zustand) and add tables `simulation_sessions` and `website_analyses` via `0004_platform_upgrade` instead of replacing modules.
- Rationale: preserve working NVD/CISA KEV integrations and run in place.

### Phase 12 — 2026-12-21
- Decision: bootstrap admin lives in an automatically created empty `Workspace` organization and has `must_change_password=true`; password is stored as an Argon2id hash and the change is enforced in the API and UI.
- Rationale: the bootstrap password is temporary and must never remain usable for the platform.

### Phase 12 — 2026-12-21
- Decision: simulation content (15 malware, 12 exercises) is data-driven JSON, graded server-side, and never contains real malware, exploits or payloads; website simulations are passive analysis plus fictional storyboards, with a local sandbox profile as the simulation target.
- Rationale: safety requirement and consistent grading/report pipeline.

### Phase 12 — 2026-12-21
- Decision: `simulation_sessions` and `website_analyses` are tenant-scoped; website passive observations carry `is_simulated=false` and `source=passive_http`, while attack storyboards are saved as `website_attack` sessions with `is_simulated=true`.
- Rationale: real passive observations and simulated activity must never be mixed.

### Phase 13 — 2026-12-21
- Decision: external lookups require explicit per-investigation consent; without it only the direct passive HTTP/TLS probe of the target runs and other sources are shown as skipped.
- Rationale: the user's URL or hostname is shared with third parties only with consent.

### Phase 13 — 2026-12-21
- Decision: report statuses are limited to `prepared` and `edited`; there is no `submitted` state and the UI always states that submission is manual.
- Rationale: BLACKTRACE must never claim a report was filed.

### Phase 13 — 2026-12-21
- Decision: provider API keys are encrypted with AES-GCM using `INTEL_ENCRYPTION_KEY`, then `MFA_ENCRYPTION_KEY`, then a key derived from `JWT_SECRET_KEY` (development fallback). Organization keys override environment keys.
- Rationale: secrets stay backend-only and per-tenant configuration is possible.

---

## Next actions

1. On a Docker-enabled machine, run `cp .env.example .env`, `make up`, `make migrate`, and `curl http://localhost:8000/health`; confirm the frontend renders at `http://localhost:5173` in the dark theme.
2. Mark the blocked acceptance item above as `[x]` once verified, with the command output noted.
3. Propose the short plan for Phase 2 — Auth, orgs, RBAC, MFA.
