from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete

from app.models.mfa_recovery_code import MfaRecoveryCode
from app.repositories.base import TenantRepository


class MfaRecoveryCodeRepository(TenantRepository[MfaRecoveryCode]):
    model = MfaRecoveryCode

    async def delete_for_user(self, user_id: uuid.UUID) -> None:
        stmt = delete(MfaRecoveryCode).where(
            MfaRecoveryCode.organization_id == self.organization_id,
            MfaRecoveryCode.user_id == user_id,
        )
        await self.session.execute(stmt)

    async def get_unused_by_hash(self, user_id: uuid.UUID, code_hash: str) -> MfaRecoveryCode | None:
        stmt = self._base_query().where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.code_hash == code_hash,
            MfaRecoveryCode.used_at.is_(None),
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def mark_used(self, code: MfaRecoveryCode) -> None:
        if code.organization_id != self.organization_id:
            raise ValueError("organization_id mismatch")
        code.used_at = datetime.now(UTC)
        self.session.add(code)
