# BLACKTRACE Architecture (Phase 1)

## Overview

BLACKTRACE is a multi-tenant cybersecurity intelligence and mini-SOC platform. The system is split into a React/Vite frontend, a FastAPI backend, PostgreSQL for durable state, Redis for cache/broker/result backend roles, and Celery for scheduled/background work. External vulnerability intelligence is ingested from NVD and CISA KEV as real source data.

Hard rules that shape the architecture:

- **Honesty:** simulated security events are always labeled `is_simulated=true` and `source='simulator'` in the DB, API, UI, and exports. The network map shows only recorded asset relationships. Security Score is computed from real data using a documented formula (`docs/SCORING.md`).
- **Multi-tenancy:** tenant data is scoped by `organization_id`, filtered in repositories, and authorized in services. Cross-tenant access fails closed.
- **Secrets:** secrets come from environment variables or a secrets abstraction; no `.env` is committed.

## Component diagram

```mermaid
flowchart LR
    Browser[Browser User]
    subgraph Frontend[Frontend Vite React]
        UI[UI Components]
        TQ[TanStack Query]
        Store[Zustand Store]
        APIClient[Axios Client with Refresh]
    end

    subgraph Backend[Backend FastAPI]
        Router[API v1 Routers]
        MW[Request ID and Auth Middleware]
        Services[Services\nAuthZ and Domain Rules]
        Repos[Repositories\nTenant Filtering]
        ORM[Async SQLAlchemy 2.0]
        Schemas[Pydantic v2 Schemas]
    end

    subgraph Data[Data Stores]
        PG[(PostgreSQL 16)]
        Redis[(Redis 7)]
    end

    subgraph Workers[Async Workers]
        Beat[Celery Beat]
        Worker[Celery Worker]
    end

    subgraph External[External Real Data Sources]
        NVD[NVD CVE API]
        CISA[CISA KEV Feed]
    end

    Browser --> UI
    UI --> TQ
    UI --> Store
    TQ --> APIClient
    APIClient -->|HTTPS JSON JWT| Router
    Router --> MW
    MW --> Services
    Services --> Repos
    Repos --> ORM
    ORM --> PG
    Services --> Redis
    Beat -->|scheduled tasks| Worker
    Worker --> Services
    Worker -->|ingest real CVE/KEV data| NVD
    Worker -->|ingest real KEV data| CISA
    Worker --> PG
    Worker --> Redis
```

## Data flow

- **Login/token flow:** user authenticates; backend verifies credentials (Argon2id) and MFA (TOTP when enabled), issues short-lived JWT access token and rotated refresh token. Frontend Axios client refreshes access tokens using the refresh endpoint and fails closed on invalid/expired refresh tokens.
- **API request flow:** request enters FastAPI router -> request-id/auth middleware resolves identity -> service performs authorization and business rules -> repository executes tenant-scoped query (`organization_id` filter) -> response is shaped by Pydantic schema. Routers contain no business logic.
- **Tenancy enforcement:** every tenant-owned row carries `organization_id`. Repositories always apply tenant filters; services verify the caller's organization/role before data access or mutation. Cross-tenant identifiers return not-found/denied behavior (fail closed).
- **Integration sync flow (real data):** Celery beat schedules NVD/CISA sync jobs. Worker fetches source data, stores raw payload in JSONB metadata fields, normalizes records into CVE tables, records `sync_runs`, and keeps provenance (`source`, timestamps). Real ingested data is never marked simulated.
- **Simulator flow (Phase 7):** simulator generates events only through explicit simulator pathways. Persisted events are stored with `is_simulated=true` and `source='simulator'`. API responses and UI labels expose the simulated flag/source so simulated data is never presented as a real attack.
- **WebSocket flow (Phase 7):** backend pushes live events over WebSocket channels scoped to organization context; frontend renders them with visible SIMULATED labeling when `is_simulated` is true.
- **Audit flow:** security-relevant actions (auth, asset/incident changes, syncs, report generation) write audit log records with actor, organization, action, target, and metadata.

## Tenancy model

- **Tenant boundary:** `organizations` is the tenant root. Tenant-owned tables include `organization_id` (except global reference data such as CVEs, which are shared and linked to tenant context through tenant-owned correlation tables).
- **Repository rule:** every repository method that reads/writes tenant data requires an `organization_id` parameter and applies it in the query filter.
- **Service rule:** authorization is enforced in services (role/permission checks, ownership/tenant checks). Routers may perform coarse authentication but are not the authorization boundary.
- **Fail closed:** missing tenant context, mismatched organization, or unknown permission results in denial (403/404 as appropriate) and no data mutation.
- **Data separation evidence:** tests must include cross-tenant access denial and tenant-filtered query coverage.

## Threat model summary

| Area | Details |
| --- | --- |
| **Assets** | User credentials, MFA secrets, JWT/refresh tokens, tenant asset/inventory data, vulnerability/incident records, audit logs, external API keys, raw integration payloads. |
| **Trust boundaries** | Browser <-> API, API <-> DB/Redis, worker <-> external NVD/CISA APIs, simulator <-> event pipeline, service layer <-> repository/data access. |
| **Threats** | Cross-tenant data leakage (IDOR), token theft/replay, broken authorization in routers only, credential stuffing/brute force, malicious or malformed external payloads, SSRF/misconfigured outbound calls, injection (SQL/command/template), fake/simulated data presented as real, tampering with audit history, dependency/supply-chain vulnerabilities. |
| **Mitigations** | Argon2id password hashing, short-lived JWT access tokens, refresh token rotation/revocation, TOTP MFA, RBAC enforced in services, repository-level `organization_id` filtering, fail-closed authorization, Pydantic validation and typed schemas, SQLAlchemy parameterized queries, JSONB raw payload storage with validated normalization, explicit `is_simulated`/`source` labeling for simulator data, audit logs for sensitive actions, least-privilege container/runtime config, dependency scanning and CI quality gates. |
| **Residual risks (Phase 1)** | Auth/RBAC not yet implemented, WebSocket channel auth not yet implemented, rate limiting/hardening incomplete, production secret management and deployment hardening deferred to later phases. |

## Phase 1 notes

- Phase 1 establishes scaffolding, configuration, base model conventions, migration wiring, and local infrastructure.
- `GET /health` is the backend liveness/health endpoint used by Compose.
- The simulator and WebSocket delivery are design commitments; implementation lands in Phase 7.
- Security Score formula is documented in `docs/SCORING.md` (Phase 5 deliverable) and must be data-driven when implemented.
