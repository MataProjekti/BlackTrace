# AGENTS.md

This is the project constitution for **BLACKTRACE**. Read this file before making any change. It applies to all agents, all contributors, and all phases of work.

---

## 1. Project

BLACKTRACE is a multi-tenant cybersecurity intelligence and mini-SOC platform for small and mid-size companies. It shows infrastructure security posture, real known vulnerabilities (NVD, CISA KEV), asset inventory, incident management, reports, and audit history.

Truth and tenant isolation are non-negotiable. A plausible-looking number or a leaked row is a defect, not a cosmetic issue.

---

## 2. Stack

**Frontend**

- React, TypeScript (strict), Vite, Tailwind CSS, shadcn/ui
- GSAP, Framer Motion, D3.js, React Flow
- TanStack Query, Zustand

**Backend**

- Python 3.12, FastAPI
- SQLAlchemy 2.0 (async), Alembic, Pydantic v2
- PostgreSQL 16, Redis, Celery (+ beat)

**Auth**

- JWT access tokens, refresh token rotation, TOTP MFA, Argon2id password hashing

**Tests & infra**

- Pytest, HTTPX, Playwright, Docker, docker-compose, GitHub Actions

---

## 3. Repository layout

```
blacktrace/
├── frontend/
│   └── src/
│       ├── app/
│       ├── components/
│       │   ├── dashboard/
│       │   ├── charts/
│       │   ├── network-map/
│       │   ├── incidents/
│       │   └── shared/
│       ├── features/
│       │   ├── auth/
│       │   ├── assets/
│       │   ├── vulnerabilities/
│       │   ├── incidents/
│       │   ├── reports/
│       │   └── settings/
│       ├── hooks/
│       ├── lib/
│       ├── services/
│       ├── styles/
│       └── types/
├── backend/
│   ├── app/
│   │   ├── api/v1/
│   │   ├── core/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── repositories/
│   │   ├── services/
│   │   ├── integrations/
│   │   │   ├── nvd/
│   │   │   └── cisa/
│   │   ├── simulator/
│   │   ├── workers/
│   │   └── main.py
│   ├── migrations/
│   └── tests/
├── infrastructure/
├── docs/
├── docker-compose.yml
└── README.md
```

New code goes in the directory that matches its layer. Do not create parallel top-level structures.

---

## 4. Hard rules

These are hard constraints. Do not violate them, and do not "temporarily" violate them to make something work.

### 4.1 Honesty

- Simulated security events are **always** labeled `SIMULATED` in the database (`is_simulated=true`, `source='simulator'`) and in the UI. Never present them as real attacks.
- The network map shows only recorded asset relationships. It never claims to discover unmeasured connections.
- The Security Score is computed from real data using a documented formula in `docs/SCORING.md`. It is never random, decorative, or generated for demo effect.
- Real data (NVD, CISA KEV) and simulated data must be distinguishable everywhere: API responses, database rows, UI labels, and exports.

### 4.2 Multi-tenancy

- Every table containing tenant data has `organization_id`.
- Every repository query filters by `organization_id`.
- Authorization is checked in the **service layer**, not only in routers. A caller that bypasses the router must still be denied.
- Cross-tenant access must fail closed.

### 4.3 Secrets

- Secrets come only from environment variables or a secrets abstraction.
- Never commit `.env` files.
- Always provide and maintain `.env.example` with all required keys (values blank or non-sensitive placeholders).

### 4.4 Data model

- UUID primary keys.
- Foreign keys and unique constraints where the domain requires them.
- Indexes on `cve_id`, `organization_id`, and `severity`.
- JSONB for raw source metadata (e.g. untouched NVD/CISA payloads).
- Soft delete only where it makes sense: assets and incidents.

### 4.5 Layering

Strict dependency direction:

```
api/v1  ->  services  ->  repositories  ->  models
```

- No business logic in routers. Routers parse and validate inputs, call a service, and shape the response.
- Services own authorization, orchestration, and domain rules.
- Repositories own data access and tenant filtering.
- Never import upward (e.g. a repository importing a router, or a model importing a service).

### 4.6 Quality gates

- Every feature ships with tests.
- Backend: `ruff` and `mypy` clean.
- Frontend: `eslint` and `tsc` clean.
- No phase is "done" with failing tests or linters.

### 4.7 Commits

Small, conventional commits: `feat:`, `fix:`, `test:`, `docs:`, `chore:`.

### 4.8 Language

UI text and code comments are in **English**.

---

## 5. Design language

**Surfaces**

- Black/graphite: `#0A0B0D`, `#121417`, `#1A1D21`
- Borders: 1px `#23272D`
- Electric green accent: `#00FF9C`

**Semantic colors**

| Level | Color |
| --- | --- |
| Critical | `#FF3B4E` |
| High | `#FF8A3D` |
| Medium | `#FFC93C` |
| Low | `#00D68F` |
| Info | `#38BDF8` |

**Typography**

- Inter for UI
- JetBrains Mono for data, IDs, and logs

**Feel**

- Dense, professional SOC look with subtle glow, scanline, and grid textures.
- Animations are meaningful: pulse on live events, count-up on KPIs, force motion in graphs.
- Respect `prefers-reduced-motion`.

---

## 6. Workflow per phase

1. Read `AGENTS.md` and `docs/PROGRESS.md`.
2. Propose a short plan for the phase.
3. Implement the phase.
4. Run all tests and linters.
5. Update `docs/PROGRESS.md`.
6. Summarize what was done and what is next.

Do not skip step 4 or 5. A phase with unrecorded decisions is not finished.

---

## 7. Phases

1. Architecture, DB, scaffolding
2. Auth, orgs, RBAC, MFA
3. Asset management
4. NVD and CISA integrations
5. Correlation and Security Score
6. Incident management
7. Event simulator and WebSockets
8. Frontend foundation and Command Center
9. Vulnerability Intelligence, Assets, Incidents UI
10. Threat Visualization and cinematic intro
11. Reports, audit, hardening
12. Testing, CI, Docker, deployment

The authoritative checklist and status live in `docs/PROGRESS.md`.

---

## 8. Keeping these documents in sync

- `AGENTS.md` holds the constitution: rules, stack, design language, workflow. Change it only when the rules themselves change.
- `docs/PROGRESS.md` holds the mutable state: phase status, checklist, decisions, and next actions.
- Any decision that changes a rule must update **both** files in the same commit. Any decision that changes only status or implementation detail updates `docs/PROGRESS.md`.
- Record new architectural decisions in `docs/PROGRESS.md` under **Decisions** with the phase number and date. If a decision supersedes an earlier one, mark the earlier entry as superseded rather than deleting it.
- Never silently drop a checklist item. Mark it complete, blocked, or moved, with a reason.
