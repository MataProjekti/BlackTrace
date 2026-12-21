from __future__ import annotations

# Thin re-export layer for routers. No business logic here.
from app.services.authz import (
    Principal,
    authorize,
    get_current_org,
    get_current_principal,
    require_permission,
)

__all__ = [
    "Principal",
    "authorize",
    "get_current_org",
    "get_current_principal",
    "require_permission",
]
