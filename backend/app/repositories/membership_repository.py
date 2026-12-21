from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import MembershipRole
from app.models.membership import Membership
from app.repositories.base import TenantRepository


class MembershipRepository(TenantRepository[Membership]):
    model = Membership

    async def get_by_user_id(self, user_id: uuid.UUID) -> Membership | None:
        stmt = self._base_query().where(Membership.user_id == user_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_id_global(self, membership_id: uuid.UUID) -> Membership | None:
        # For cross-tenant denial checks at service layer: load by id, then verify org.
        result = await self.session.execute(select(Membership).where(Membership.id == membership_id))
        return result.scalar_one_or_none()

    async def list_for_org(self) -> list[Membership]:
        result = await self.session.execute(self._base_query().order_by(Membership.created_at.asc()))
        return list(result.scalars().all())

    async def count_owners(self) -> int:
        stmt = select(func.count()).select_from(Membership).where(
            Membership.organization_id == self.organization_id,
            Membership.role == MembershipRole.owner,
        )
        result = await self.session.execute(stmt)
        return int(result.scalar_one() or 0)


class MembershipLookupRepository:
    """Lookup memberships for an authenticated user (not tenant-scoped by caller org)."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def list_by_user_id(self, user_id: uuid.UUID) -> list[Membership]:
        result = await self.session.execute(
            select(Membership).where(Membership.user_id == user_id).order_by(Membership.created_at.asc())
        )
        return list(result.scalars().all())

    async def get_for_user_and_org(self, user_id: uuid.UUID, organization_id: uuid.UUID) -> Membership | None:
        result = await self.session.execute(
            select(Membership).where(
                Membership.user_id == user_id,
                Membership.organization_id == organization_id,
            )
        )
        return result.scalar_one_or_none()
