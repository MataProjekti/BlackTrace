"""Organization profile management: create, read, update, delete and membership counts."""

from __future__ import annotations

import re
import secrets
import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.models.enums import MembershipRole
from app.models.membership import Membership
from app.models.organization import Organization
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.organization_repository import OrganizationRepository
from app.services.authz import Principal, authorize

_LOGO_DATA_RE = re.compile(r"^data:image/(png|jpeg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=\s]+$")
_LOGO_HTTP_RE = re.compile(r"^https?://[^\s]+$")
_MAX_LOGO_CHARS = 400_000


def slugify_org(name: str) -> str:
    base = "".join(ch.lower() if ch.isalnum() else "-" for ch in name).strip("-")
    base = "-".join(part for part in base.split("-") if part)
    return base[:200] or f"org-{secrets.token_hex(4)}"


def validate_logo_url(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if len(value) > _MAX_LOGO_CHARS:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Logo is too large (max 300 KB)")
    if _LOGO_DATA_RE.match(value) or _LOGO_HTTP_RE.match(value):
        return value
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="Logo must be an http(s) image URL or an uploaded PNG/JPEG/WebP/GIF/SVG image",
    )


class OrganizationService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _profile(self, org: Organization, role: MembershipRole) -> dict[str, Any]:
        member_count = int(
            (
                await self.session.execute(
                    select(func.count()).select_from(Membership).where(Membership.organization_id == org.id)
                )
            ).scalar_one()
            or 0
        )
        return {
            "organization_id": str(org.id),
            "name": org.name,
            "slug": org.slug,
            "description": org.description,
            "logo_url": org.logo_url,
            "role": role.value,
            "member_count": member_count,
            "is_active": org.is_active,
            "created_at": org.created_at,
        }

    async def get_current(self, principal: Principal) -> dict[str, Any]:
        authorize(principal, "organizations:read")
        org = await OrganizationRepository(self.session).get_by_id(principal.organization_id)
        if org is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
        return await self._profile(org, principal.role)

    async def create(self, principal: Principal, *, name: str, description: str | None = None, logo_url: str | None = None, request: Any = None) -> dict[str, Any]:
        authorize(principal, "organizations:create")
        clean_name = name.strip()
        if len(clean_name) < 2:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Organization name must be at least 2 characters")
        repo = OrganizationRepository(self.session)
        existing_name = (
            await self.session.execute(select(Organization).where(Organization.name == clean_name))
        ).scalar_one_or_none()
        if existing_name is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization name is already used")
        slug = slugify_org(clean_name)
        if await repo.get_by_slug(slug) is not None:
            slug = f"{slug}-{secrets.token_hex(3)}"
        org = Organization(
            name=clean_name,
            slug=slug,
            is_active=True,
            description=(description or "").strip() or None,
            logo_url=validate_logo_url(logo_url),
        )
        repo.add(org)
        await self.session.flush()
        self.session.add(Membership(user_id=principal.user_id, organization_id=org.id, role=MembershipRole.owner))
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=org.id,
            actor_id=principal.user_id,
            action="organization_created",
            resource_type="organization",
            resource_id=org.id,
            changes={"name": org.name},
            request=request,
        )
        await self.session.commit()
        return await self._profile(org, MembershipRole.owner)

    async def update_current(
        self,
        principal: Principal,
        *,
        name: str | None = None,
        description: str | None = None,
        logo_url: str | None = None,
        logo_url_set: bool = False,
        request: Any = None,
    ) -> dict[str, Any]:
        authorize(principal, "organizations:write")
        org = await OrganizationRepository(self.session).get_by_id(principal.organization_id)
        if org is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
        before: dict[str, Any] = {}
        after: dict[str, Any] = {}
        if name is not None:
            clean = name.strip()
            if len(clean) < 2:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Organization name must be at least 2 characters")
            conflict = (
                await self.session.execute(select(Organization).where(Organization.name == clean, Organization.id != org.id))
            ).scalar_one_or_none()
            if conflict is not None:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization name is already used")
            before["name"] = org.name
            org.name = clean
            after["name"] = clean
        if description is not None:
            before["description"] = org.description
            org.description = description.strip() or None
            after["description"] = org.description
        if logo_url_set or logo_url is not None:
            before["logo_url"] = bool(org.logo_url)
            org.logo_url = validate_logo_url(logo_url)
            after["logo_url"] = bool(org.logo_url)
        self.session.add(org)
        await record_audit(
            self.session,
            organization_id=org.id,
            actor_id=principal.user_id,
            action="organization_updated",
            resource_type="organization",
            resource_id=org.id,
            changes={"before": before, "after": after},
            request=request,
        )
        await self.session.commit()
        return await self._profile(org, principal.role)

    async def delete_current(self, principal: Principal, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "organizations:write")
        if principal.role != MembershipRole.owner:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the organization owner can delete it")
        memberships = list(
            (
                await self.session.execute(select(Membership).where(Membership.user_id == principal.user_id))
            )
            .scalars()
            .all()
        )
        if len(memberships) <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You cannot delete your only organization. Create another organization first.",
            )
        org = await OrganizationRepository(self.session).get_by_id(principal.organization_id)
        if org is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
        next_org = next((m.organization_id for m in memberships if m.organization_id != org.id), None)
        # Remove membership-linked auth state and the tenant itself. Tenant-owned rows cascade in PostgreSQL.
        await self.session.execute(delete(RefreshToken).where(RefreshToken.organization_id == org.id))
        await self.session.execute(delete(Membership).where(Membership.organization_id == org.id))
        await self.session.delete(org)
        await self.session.commit()
        if next_org is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No remaining organization")
        user = await self.session.get(User, principal.user_id)
        _ = user
        return {"deleted": True, "organization_id": str(org.id), "next_organization_id": str(next_org)}
