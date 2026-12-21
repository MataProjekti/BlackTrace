from __future__ import annotations

from app.models.enums import MembershipRole

ROLE_RANK: dict[MembershipRole, int] = {
    MembershipRole.viewer: 0,
    MembershipRole.analyst: 1,
    MembershipRole.admin: 2,
    MembershipRole.owner: 3,
}

# Phase 2 permission matrix (docs/RBAC.md is authoritative).
PERMISSION_MATRIX: dict[str, set[MembershipRole]] = {
    "organizations:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "organizations:write": {MembershipRole.owner, MembershipRole.admin},
    "organizations:create": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "members:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "members:invite": {MembershipRole.owner, MembershipRole.admin},
    "members:write": {MembershipRole.owner, MembershipRole.admin},
    "assets:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "assets:write": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst},
    "assets:delete": {MembershipRole.owner, MembershipRole.admin},
    "vulnerabilities:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "vulnerabilities:write": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst},
    "vulnerabilities:sync": {MembershipRole.owner, MembershipRole.admin},
    "dashboard:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "incidents:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "incidents:write": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst},
    "incidents:delete": {MembershipRole.owner, MembershipRole.admin},
    "incidents:assign_any": {MembershipRole.owner, MembershipRole.admin},
    "reports:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "reports:write": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst},
    "audit:read": {MembershipRole.owner, MembershipRole.admin},
    "audit:export": {MembershipRole.owner, MembershipRole.admin},
    "settings:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "settings:write": {MembershipRole.owner, MembershipRole.admin},
    "simulator:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "simulator:write": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst},
    "simulator:reset": {MembershipRole.owner, MembershipRole.admin},
    "website_intel:read": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst, MembershipRole.viewer},
    "website_intel:write": {MembershipRole.owner, MembershipRole.admin, MembershipRole.analyst},
    "website_intel:admin": {MembershipRole.owner, MembershipRole.admin},
}


def has_permission(role: MembershipRole, permission: str) -> bool:
    allowed = PERMISSION_MATRIX.get(permission)
    if allowed is None:
        return False
    return role in allowed


def permissions_for_role(role: MembershipRole) -> list[str]:
    return sorted([perm for perm, roles in PERMISSION_MATRIX.items() if role in roles])
