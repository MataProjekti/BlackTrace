from __future__ import annotations

import asyncio
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import AsyncSessionLocal
from app.core.security import hash_password
from app.models.enums import MembershipRole
from app.models.membership import Membership
from app.models.organization import Organization
from app.models.user import User

logger = logging.getLogger("blacktrace.seed")


async def seed_database(session: AsyncSession) -> dict[str, str]:
    """Create the bootstrap administrator and an empty organization. Safe to rerun.

    The organization starts completely empty: no assets, findings, incidents or events.
    The bootstrap password is temporary; the account must change it on first login.
    """
    settings = get_settings()
    email = settings.bootstrap_admin_email.lower().strip()
    org_name = settings.bootstrap_org_name.strip() or "Workspace"

    org = (
        await session.execute(select(Organization).where(Organization.name == org_name))
    ).scalar_one_or_none()
    if org is None:
        base_slug = "".join(ch.lower() if ch.isalnum() else "-" for ch in org_name).strip("-") or "workspace"
        org = Organization(name=org_name, slug=base_slug or "workspace", is_active=True)
        session.add(org)
        await session.flush()
        logger.info("bootstrap_organization_created", extra={"organization_id": str(org.id)})

    user = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None:
        user = User(
            email=email,
            full_name="Initial Administrator",
            hashed_password=hash_password(settings.bootstrap_admin_password),
            is_active=True,
            is_superuser=True,
            mfa_enabled=False,
            must_change_password=True,
        )
        session.add(user)
        await session.flush()
        logger.info("bootstrap_admin_created", extra={"user_id": str(user.id)})
    else:
        logger.info("bootstrap_admin_exists", extra={"user_id": str(user.id)})

    membership = (
        await session.execute(
            select(Membership).where(
                Membership.user_id == user.id, Membership.organization_id == org.id
            )
        )
    ).scalar_one_or_none()
    if membership is None:
        session.add(Membership(user_id=user.id, organization_id=org.id, role=MembershipRole.owner))
        logger.info("bootstrap_membership_created")

    await session.commit()
    return {"organization_id": str(org.id), "user_id": str(user.id), "email": email}


async def main() -> None:
    async with AsyncSessionLocal() as session:
        await seed_database(session)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
