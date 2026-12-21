from __future__ import annotations

from app.models.audit_log import AuditLog
from app.repositories.base import TenantRepository


class AuditLogRepository(TenantRepository[AuditLog]):
    model = AuditLog
