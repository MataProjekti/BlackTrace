from __future__ import annotations

import uuid
from typing import Generic, TypeVar

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.base import Base

ModelT = TypeVar("ModelT", bound=Base)


class TenantRepository(Generic[ModelT]):
    """Base repository for tenant-scoped tables.

    This is the tenant isolation boundary for data access:
    every query includes `organization_id` filtering. Services must use this for
    tenant-owned resources and must not bypass it with ad-hoc global queries.
    """

    model: type[ModelT]

    def __init__(self, session: AsyncSession, organization_id: uuid.UUID) -> None:
        self.session = session
        self.organization_id = organization_id

    def _base_query(self) -> Select[tuple[ModelT]]:
        org_col = getattr(self.model, "organization_id", None)
        if org_col is None:
            raise RuntimeError(f"{self.model.__name__} has no organization_id column")
        return select(self.model).where(org_col == self.organization_id)

    async def get_by_id(self, entity_id: uuid.UUID) -> ModelT | None:
        stmt = self._base_query().where(self.model.id == entity_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list(self, *, limit: int = 100, offset: int = 0) -> list[ModelT]:
        stmt = self._base_query().limit(limit).offset(offset)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    def add(self, instance: ModelT) -> ModelT:
        # Defense in depth: ensure tenant-owned rows are bound to this repository's org.
        org_col = getattr(instance, "organization_id", None)
        if org_col is None:
            instance.organization_id = self.organization_id
        elif org_col != self.organization_id:
            raise ValueError("organization_id mismatch")
        self.session.add(instance)
        return instance

    async def delete(self, instance: ModelT) -> None:
        org_col = getattr(instance, "organization_id", None)
        if org_col != self.organization_id:
            raise ValueError("organization_id mismatch")
        await self.session.delete(instance)
