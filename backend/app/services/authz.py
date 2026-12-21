from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.tokens import decode_token
from app.models.enums import MembershipRole
from app.repositories.membership_repository import MembershipLookupRepository
from app.services.permissions import has_permission, permissions_for_role

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    role: MembershipRole
    email: str | None = None

    @property
    def permissions(self) -> list[str]:
        return permissions_for_role(self.role)


def authorize(principal: Principal, permission: str) -> None:
    """Service-layer authorization check. Routers are not the security boundary."""
    if not has_permission(principal.role, permission):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")


async def get_current_principal(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Principal:
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    token = credentials.credentials
    try:
        payload = decode_token(token, expected_purpose="access")
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from None

    try:
        user_id = uuid.UUID(str(payload["sub"]))
        organization_id = uuid.UUID(str(payload["org"]))
        role = MembershipRole(str(payload["role"]))
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from None

    # Verify membership still exists (tenant-scoped by token org) and role matches.
    membership = await MembershipLookupRepository(session).get_for_user_and_org(user_id, organization_id)
    if membership is None or not membership.role == role:
        # Role or membership changed; force re-auth.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    return Principal(user_id=user_id, organization_id=organization_id, role=role)


def get_current_org(principal: Annotated[Principal, Depends(get_current_principal)]) -> uuid.UUID:
    return principal.organization_id


def require_permission(permission: str):
    async def _dep(
        principal: Annotated[Principal, Depends(get_current_principal)],
    ) -> Principal:
        authorize(principal, permission)
        return principal

    return _dep
