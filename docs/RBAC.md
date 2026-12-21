# BLACKTRACE — RBAC

## 1. Overview

BLACKTRACE uses role-based access control (RBAC) to authorize actions inside an organization (tenant). RBAC is enforced in the **service layer**; API routers only parse and validate input, call services, and shape responses. A caller that bypasses a router must still be denied by the service.

Tenant scope is resolved from the authenticated request context via `get_current_org` (derived from the access token and the active organization membership). Every permission check is evaluated against that organization context, and every tenant-owned data access is filtered by `organization_id` (see `AGENTS.md` §4.2 and §4.5).

Authorization is exposed as a reusable FastAPI dependency, `require_permission("<resource>:<action>")`, which resolves the current user, organization, and role, then delegates the decision to the service-layer authorization policy. Services re-check the same permission before mutating or returning tenant data (fail closed).

Roles are ordered by rank: **owner > admin > analyst > viewer**. Higher-ranked roles inherit the operational capabilities appropriate to their responsibility, as defined by the permission matrix below.

## 2. Role hierarchy

| Role | Rank | Responsibility |
| --- | ---: | --- |
| `owner` | 3 | Ultimate organization authority; owns tenant lifecycle, membership governance, and all security operations. |
| `admin` | 2 | Manages organization configuration, members, and security operations; cannot override owner governance. |
| `analyst` | 1 | Operates day-to-day security workflows (assets, vulnerabilities, incidents, reports) without administrative control. |
| `viewer` | 0 | Read-only access to operational data for awareness and review; no write or administrative actions. |

## 3. Permission matrix

**Legend:** ✅ = allowed · — = denied

| Permission | owner | admin | analyst | viewer |
| --- | :---: | :---: | :---: | :---: |
| `organizations:read` | ✅ | ✅ | ✅ | ✅ |
| `organizations:write` | ✅ | ✅ | — | — |
| `members:read` | ✅ | ✅ | ✅ | ✅ |
| `members:invite` | ✅ | ✅ | — | — |
| `members:write` | ✅ | ✅ | — | — |
| `assets:read` | ✅ | ✅ | ✅ | ✅ |
| `assets:write` | ✅ | ✅ | ✅ | — |
| `assets:delete` | ✅ | ✅ | — | — |
| `vulnerabilities:read` | ✅ | ✅ | ✅ | ✅ |
| `vulnerabilities:write` | ✅ | ✅ | ✅ | — |
| `incidents:read` | ✅ | ✅ | ✅ | ✅ |
| `incidents:write` | ✅ | ✅ | ✅ | — |
| `incidents:delete` | ✅ | ✅ | — | — |
| `reports:read` | ✅ | ✅ | ✅ | ✅ |
| `reports:write` | ✅ | ✅ | ✅ | — |
| `audit:read` | ✅ | ✅ | — | — |
| `settings:read` | ✅ | ✅ | ✅ | ✅ |
| `settings:write` | ✅ | ✅ | — | — |
| `simulator:write` | ✅ | ✅ | — | — |

Notes:
- `assets:*`, `vulnerabilities:*`, and `incidents:*` endpoints are delivered in Phases 3, 4, and 6 and will use this same matrix.
- `simulator:write` is reserved for Phase 7 (event simulator and WebSocket controls). Simulator-produced data remains labeled `SIMULATED` per `AGENTS.md` §4.1.

## 4. Endpoint to permission mapping

| Endpoint | Permission / access |
| --- | --- |
| `GET /api/v1/auth/me` | Authenticated (no extra permission) |
| `POST /api/v1/auth/register` | Public |
| `POST /api/v1/auth/login` | Public (rate limited) |
| `POST /api/v1/auth/mfa/login` | Public with MFA challenge token |
| `POST /api/v1/auth/refresh` | Public with refresh cookie |
| `POST /api/v1/auth/logout` | Authenticated |
| `POST /api/v1/auth/mfa/setup` | Authenticated |
| `POST /api/v1/auth/mfa/verify` | Authenticated |
| `POST /api/v1/auth/mfa/disable` | Authenticated |
| `GET /api/v1/organizations/{id}/members` | `members:read` |
| `POST /api/v1/organizations/{id}/members/invitations` | `members:invite` |
| `PATCH /api/v1/organizations/{id}/members/{membership_id}` | `members:write` |

"Authenticated" means a valid access token is required; tenant-scoped endpoints additionally resolve organization context via `get_current_org`. Public endpoints do not require an access token but may require a scoped challenge token/cookie as noted.

## 5. Rules

- **Service-layer enforcement.** Routers declare the required permission, but the service layer performs the authoritative authorization check. Bypassing the router (internal call, worker, test helper) must still fail closed.
- **Tenant isolation.** The active organization is derived from `get_current_org`. Repositories filter tenant-owned rows by `organization_id`. Cross-tenant access fails closed.
- **No existence disclosure.** Cross-tenant access by UUID returns `404 Not Found` or `403 Forbidden` as appropriate for the resource shape, and must never reveal that the target resource exists in another organization.
- **Owner protection.** An admin cannot change or demote an owner. Only an owner can change another owner.
- **Last-owner protection.** The last owner of an organization cannot be demoted or removed. The service rejects the operation before any mutation.
- **Invitation constraint.** Invitations cannot assign the `owner` role. Owner transfer/assignment, if supported, is a separate owner-only, audited flow.
- **Auditability.** All role changes are written to `audit_logs` with the actor, target membership/user, organization, old role, new role, timestamp, and request context. Role-change audit records are immutable.
- **Fail closed.** Missing membership, unknown role, missing permission mapping, or ambiguous tenant context results in denial (not a fallback grant).

## 6. Implementation pattern

The router uses `require_permission` as a dependency for coarse gating and request shaping; the service re-checks authorization before performing the operation.

```python
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_org, get_db, require_permission
from app.schemas.asset import AssetCreate, AssetRead
from app.services.assets import AssetService

router = APIRouter(prefix="/assets", tags=["assets"])


@router.post(
    "",
    response_model=AssetRead,
    dependencies=[Depends(require_permission("assets:write"))],
)
async def create_asset(
    payload: AssetCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
    organization_id: Annotated[UUID, Depends(get_current_org)],
) -> AssetRead:
    # Router parses/validates input and delegates; no business logic here.
    service = AssetService(db, organization_id=organization_id)
    return await service.create_asset(payload=payload)
```

Inside `AssetService.create_asset`, the service re-validates that the actor holds `assets:write` for `organization_id` (and that the membership is active) before calling the repository. This ensures authorization is enforced even when the service is invoked outside the HTTP router (e.g., a worker, CLI, or test harness). The repository additionally scopes every query by `organization_id`.

## 7. Phase coverage

This document defines the Phase 2 RBAC model and the permission matrix used by subsequent phases. Phase 2 implements the auth/org/member endpoints and the enforcement primitives (`get_current_org`, `require_permission`, service-layer checks, audit logging for role changes). Resource endpoints for assets (Phase 3), vulnerabilities (Phase 4), incidents (Phase 6), and the simulator control surface (Phase 7) will adopt the same permissions without redefining roles or weakening tenant isolation.
