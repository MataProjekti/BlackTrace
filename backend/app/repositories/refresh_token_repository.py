from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select, update

from app.models.refresh_token import RefreshToken
from app.repositories.base import TenantRepository


class RefreshTokenRepository(TenantRepository[RefreshToken]):
    model = RefreshToken

    async def get_by_hash(self, token_hash: str) -> RefreshToken | None:
        stmt = self._base_query().where(RefreshToken.token_hash == token_hash)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_hash_any_org(self, token_hash: str, organization_id: uuid.UUID) -> RefreshToken | None:
        # Tenant-scoped lookup by explicit org id from token payload.
        stmt = select(RefreshToken).where(
            RefreshToken.organization_id == organization_id,
            RefreshToken.token_hash == token_hash,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def revoke_family(self, family_id: uuid.UUID) -> None:
        now = datetime.now(UTC)
        stmt = (
            update(RefreshToken)
            .where(
                RefreshToken.organization_id == self.organization_id,
                RefreshToken.family_id == family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await self.session.execute(stmt)

    async def revoke_token(self, token: RefreshToken) -> None:
        if token.organization_id != self.organization_id:
            raise ValueError("organization_id mismatch")
        token.revoked_at = datetime.now(UTC)
        self.session.add(token)
