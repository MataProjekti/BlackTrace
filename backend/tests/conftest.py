from __future__ import annotations

import base64
import os
from collections.abc import AsyncGenerator

# Configure test env before importing app modules.
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key")
os.environ.setdefault("MFA_ENCRYPTION_KEY", base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode())
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("INLINE_TASKS", "true")
os.environ.setdefault("NVD_API_KEY", "")

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings
from app.core.database import get_db
from app.core.rate_limit import reset_rate_limits
from app.main import app
from app.models import Base

get_settings.cache_clear()


class BrokenSession:
    """Session stub whose execute always fails, used for readiness tests."""

    async def execute(self, _statement: object) -> None:
        raise RuntimeError("database unavailable in test")


async def _broken_db() -> AsyncGenerator[BrokenSession, None]:
    yield BrokenSession()


@pytest.fixture
async def app_client() -> AsyncGenerator[AsyncClient, None]:
    """Provide an HTTP client without requiring a live database (Phase 1 behavior)."""
    app.dependency_overrides[get_db] = _broken_db
    await reset_rate_limits()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
    app.dependency_overrides.pop(get_db, None)
    await reset_rate_limits()


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with session_factory() as session:
        yield session
        await session.rollback()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture
async def api_client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """DB-backed client for Phase 2 API tests."""

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    await reset_rate_limits()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client

    app.dependency_overrides.pop(get_db, None)
    await reset_rate_limits()


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def register_user(
    client: AsyncClient,
    *,
    email: str = "owner@example.com",
    password: str = "VeryStrongPass123!",
    full_name: str = "Owner User",
    organization_name: str = "Acme Corp",
) -> dict:
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": organization_name,
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    # capture refresh cookie
    cookie = resp.cookies.get("refresh_token")
    return {"token": data["access_token"], "refresh_cookie": cookie, "response": data, "raw": resp}


# ---------------------------------------------------------------- phase 4-11 helpers


async def create_org_ctx(api_client: AsyncClient, *, email: str = "ctx@example.com", organization_name: str = "Ctx Org") -> dict:
    reg = await register_user(api_client, email=email, organization_name=organization_name)
    headers = auth_headers(reg["token"])
    me = (await api_client.get("/api/v1/auth/me", headers=headers)).json()
    return {
        "token": reg["token"],
        "headers": headers,
        "org_id": me["organization_id"],
        "user_id": me["user_id"],
        "role": me["role"],
    }


async def add_member_token(api_client: AsyncClient, db_session, ctx: dict, *, email: str, role: str) -> str:
    """Invite an existing registered user into ctx's org and return an access token for that org."""
    import uuid as _uuid

    from sqlalchemy import select as _select

    from app.core.tokens import create_access_token
    from app.models.membership import Membership
    from app.models.user import User

    await register_user(api_client, email=email, organization_name=f"{email} own org")
    inv = await api_client.post(
        f"/api/v1/organizations/{ctx['org_id']}/members/invitations",
        headers=ctx["headers"],
        json={"email": email, "role": role},
    )
    assert inv.status_code == 201, inv.text
    user = (await db_session.execute(_select(User).where(User.email == email))).scalar_one()
    membership = (
        await db_session.execute(
            _select(Membership).where(
                Membership.user_id == user.id, Membership.organization_id == _uuid.UUID(ctx["org_id"])
            )
        )
    ).scalar_one()
    return create_access_token(subject=str(user.id), organization_id=ctx["org_id"], role=membership.role.value)
