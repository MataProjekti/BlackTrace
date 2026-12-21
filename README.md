# 🛡️ BLACKTRACE

**Multi-tenant cybersecurity intelligence and mini-SOC platform for small and mid-size companies.**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-TypeScript-61DAFB?logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

> **Core principle:** truth and tenant isolation are non-negotiable. A plausible-looking number or a leaked row is a defect, not a cosmetic issue.

## 📑 Contents

[Features](#-features) · [Architecture](#-architecture) · [Stack](#-stack) · [Quickstart](#-quickstart) · [Commands](#-useful-commands) · [Security](#-security-model) · [Data sources](#-data-sources) · [Troubleshooting](#-troubleshooting) · [Contributing](#-contributing)

## ✨ Features

| Area | What it covers |
|---|---|
| 📊 Security posture | Infrastructure security overview and a documented Security Score |
| 🐞 Vulnerabilities | Real known vulnerabilities from NVD and CISA KEV |
| 🖥️ Asset inventory | Tracked assets and their recorded relationships |
| 🚨 Incidents | Incident management |
| 📄 Reports | Security reporting |
| 🧾 Audit | Audit history |

## 🏗️ Architecture

High-level view:

```mermaid
flowchart LR
    U[Browser] --> F[React / Vite frontend]
    F -->|REST API| B[FastAPI backend]
    B --> P[(PostgreSQL 16)]
    B --> R[(Redis 7)]
    R --> W[Celery worker]
    S[Celery beat] --> R
    W --> P
```

Compose services: `postgres`, `redis`, `backend`, `celery-worker`, `celery-beat`, `frontend`.

## 🧰 Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript (strict), Vite, Tailwind CSS, shadcn/ui, GSAP, Framer Motion, D3.js, React Flow, TanStack Query, Zustand |
| Backend | Python 3.12, FastAPI, SQLAlchemy 2.0 (async), Alembic, Pydantic v2, Celery + beat |
| Data | PostgreSQL 16, Redis 7 |
| Auth | JWT access tokens, refresh token rotation, TOTP MFA, Argon2id password hashing |
| Quality / infra | Pytest, HTTPX, Playwright, Docker, Docker Compose, GitHub Actions |

## 🚀 Quickstart

**Prerequisites:** Docker Desktop or Docker Engine with Compose v2, and Git. Python and Node are only required if you run services outside Docker. Run these from the repository root:

```bash
cp .env.example .env   # 1) create local env file (never commit .env)
make up                # 2) build and start the stack
make migrate           # 3) apply database migrations
make seed              # 4) seed local development data
```

Compose has safe local defaults, so `.env` is optional for a first run. Use it to override secrets or point at non-local services.

| Service | URL |
|---|---|
| Frontend | http://localhost:5173 |
| Backend API | http://localhost:8000 |
| Health check | http://localhost:8000/health |
| OpenAPI docs (when enabled) | http://localhost:8000/docs |

## ⚙️ Useful commands

| Command | Description |
|---|---|
| `make help` | List commands |
| `make up` / `make down` | Start / stop services |
| `make logs` | Tail service logs |
| `make test` | Run backend tests |
| `make lint` | Backend and frontend lint/type checks |
| `make migrate` | Apply Alembic migrations |
| `make migration MSG="describe change"` | Generate a migration |
| `make seed` | Seed local data |
| `make shell-backend` | Shell into the backend container |
| `make clean` | ⚠️ Stop and remove volumes (**destroys local data**) |

## 🔐 Security model

**Tenant isolation**
- Every tenant-data table has `organization_id`, and every repository query filters by it.
- Authorization is enforced in the service layer, not only in routers.
- Cross-tenant access fails closed.

**Data honesty**
- Simulated events are labeled `SIMULATED` in the UI and stored with `is_simulated=true`, `source='simulator'`.
- Real NVD/CISA data and simulated data stay distinguishable everywhere.
- The network map shows only recorded asset relationships. It does not claim to discover unmeasured connections.
- The Security Score is computed from real data using a documented formula ([docs/SCORING.md](docs/SCORING.md)).

**Secrets**
- Secrets come only from environment variables or a secrets abstraction.
- Never commit `.env`. Keep `.env.example` current, with non-sensitive placeholders.

## 🌐 Data sources

- [NVD (National Vulnerability Database)](https://nvd.nist.gov/): CVE records and severity information.
- [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): vulnerabilities known to be exploited in the wild. These are good candidates to fix first.

## 🩺 Troubleshooting

| Problem | What to try |
|---|---|
| A service won't start | `docker compose ps`, then `make logs` |
| Port already in use | Check what is using port 5173 or 8000 |
| Database errors after pulling changes | `make migrate` |
| Broken local state | `make clean`, `make up`, `make migrate`, `make seed` (deletes local data) |

## 🗂️ Project structure

```
blacktrace/
├── frontend/            # React/Vite UI
├── backend/             # FastAPI app, models, services, workers
├── infrastructure/      # Deployment assets (dev compose lives at root)
├── docs/                # Architecture, ERD, progress, scoring
├── docker-compose.yml   # Local development stack
├── .env.example         # Env var placeholders
├── Makefile             # Common dev commands
└── AGENTS.md            # Project constitution
```

## 🤝 Contributing

1. Read [AGENTS.md](AGENTS.md) before making changes.
2. Check [docs/PROGRESS.md](docs/PROGRESS.md) for phase status and decisions.
3. Run `make test` and `make lint` before opening a pull request.
4. For tenant data, add a test proving that one organization cannot access another's records.

## 🛑 Reporting a vulnerability

Please **do not** open a public issue for security problems. Report them privately to `TODO: security contact`, with steps to reproduce and the potential impact.

## 📜 License

No license needed
