from __future__ import annotations

import logging
import uuid

import pyotp
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.models.audit_log import AuditLog
from app.models.membership import Membership
from app.models.user import User
from tests.conftest import auth_headers, register_user


async def _get_user_by_email(db_session, email: str) -> User:
    result = await db_session.execute(select(User).where(User.email == email.lower()))
    return result.scalar_one()


async def _get_memberships(db_session, user_id) -> list[Membership]:
    result = await db_session.execute(select(Membership).where(Membership.user_id == user_id))
    return list(result.scalars().all())


async def _audit_actions(db_session) -> list[str]:
    result = await db_session.execute(select(AuditLog.action).order_by(AuditLog.created_at.asc()))
    return [row[0] for row in result.all()]


@pytest.mark.asyncio
async def test_register_creates_org_user_owner_membership_and_audit(api_client: AsyncClient, db_session) -> None:
    reg = await register_user(api_client)
    assert reg["token"]
    assert reg["refresh_cookie"]

    me = await api_client.get("/api/v1/auth/me", headers=auth_headers(reg["token"]))
    assert me.status_code == 200
    body = me.json()
    assert body["email"] == "owner@example.com"
    assert body["role"] == "owner"
    assert body["organization_name"] == "Acme Corp"
    assert "members:invite" in body["permissions"]

    user = await _get_user_by_email(db_session, "owner@example.com")
    memberships = await _get_memberships(db_session, user.id)
    assert len(memberships) == 1
    assert memberships[0].role.value == "owner"

    actions = await _audit_actions(db_session)
    assert "register" in actions


@pytest.mark.asyncio
async def test_login_success_and_wrong_password_audit(api_client: AsyncClient, db_session, caplog) -> None:
    await register_user(api_client, email="login@example.com", password="VeryStrongPass123!")
    caplog.set_level(logging.INFO)

    ok = await api_client.post("/api/v1/auth/login", json={"email": "login@example.com", "password": "VeryStrongPass123!"})
    assert ok.status_code == 200
    assert ok.json()["access_token"]
    assert ok.cookies.get("refresh_token")

    bad = await api_client.post("/api/v1/auth/login", json={"email": "login@example.com", "password": "WrongPass123456!"})
    assert bad.status_code == 401
    assert bad.json()["detail"] == "Invalid credentials"

    actions = await _audit_actions(db_session)
    assert "login_success" in actions
    assert "login_failure" in actions

    # No plaintext password/token leakage in logs.
    for record in caplog.records:
        msg = record.getMessage()
        assert "VeryStrongPass123!" not in msg
        assert "WrongPass123456!" not in msg


@pytest.mark.asyncio
async def test_password_policy_rejects_short_and_blocked(api_client: AsyncClient) -> None:
    short = await api_client.post(
        "/api/v1/auth/register",
        json={"email": "a@example.com", "password": "short", "full_name": "A", "organization_name": "Org"},
    )
    assert short.status_code == 422

    blocked = await api_client.post(
        "/api/v1/auth/register",
        json={"email": "b@example.com", "password": "passwordpassword", "full_name": "B", "organization_name": "Org"},
    )
    assert blocked.status_code == 422
    assert "common" in blocked.json()["detail"].lower() or "password" in blocked.json()["detail"].lower()


@pytest.mark.asyncio
async def test_refresh_rotation_invalidates_old_token(api_client: AsyncClient, db_session) -> None:
    reg = await register_user(api_client, email="rot@example.com")
    old_refresh = reg["refresh_cookie"]
    assert old_refresh

    # First refresh succeeds and rotates.
    r1 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": old_refresh})
    assert r1.status_code == 200
    new_refresh = r1.cookies.get("refresh_token")
    assert new_refresh
    assert new_refresh != old_refresh

    # Old refresh is now revoked -> reuse detection revokes family.
    r2 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": old_refresh})
    assert r2.status_code == 401
    assert "reuse" in r2.json()["detail"].lower()

    # New refresh should also be rejected because family was revoked.
    r3 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": new_refresh})
    assert r3.status_code == 401


@pytest.mark.asyncio
async def test_refresh_reuse_revokes_family_and_audits(api_client: AsyncClient, db_session) -> None:
    reg = await register_user(api_client, email="reuse@example.com")
    old_refresh = reg["refresh_cookie"]

    r1 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": old_refresh})
    assert r1.status_code == 200
    # reuse old token
    r2 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": old_refresh})
    assert r2.status_code == 401

    actions = await _audit_actions(db_session)
    assert "token_refreshed" in actions
    assert "token_reuse_detected" in actions

    # Ensure audit does not contain raw token.
    result = await db_session.execute(select(AuditLog).where(AuditLog.action == "token_reuse_detected"))
    entry = result.scalar_one()
    assert old_refresh not in str(entry.changes)


@pytest.mark.asyncio
async def test_mfa_full_flow(api_client: AsyncClient, db_session) -> None:
    reg = await register_user(api_client, email="mfa@example.com", password="VeryStrongPass123!")
    token = reg["token"]

    setup = await api_client.post("/api/v1/auth/mfa/setup", headers=auth_headers(token))
    assert setup.status_code == 200
    setup_body = setup.json()
    secret = setup_body["secret"]
    assert setup_body["otpauth_uri"].startswith("otpauth://totp/")
    assert setup_body["qr_data_uri"].startswith("data:image/png;base64,")

    # Secret stored encrypted, not plaintext.
    user = await _get_user_by_email(db_session, "mfa@example.com")
    assert user.mfa_secret is not None
    assert user.mfa_secret != secret
    assert secret not in (user.mfa_secret or "")

    totp = pyotp.TOTP(secret)
    verify = await api_client.post(
        "/api/v1/auth/mfa/verify",
        headers=auth_headers(token),
        json={"code": totp.now()},
    )
    assert verify.status_code == 200
    codes = verify.json()["recovery_codes"]
    assert len(codes) == 10

    # Login now requires MFA.
    login = await api_client.post("/api/v1/auth/login", json={"email": "mfa@example.com", "password": "VeryStrongPass123!"})
    assert login.status_code == 200
    login_body = login.json()
    assert login_body["mfa_required"] is True
    challenge = login_body["challenge_token"]

    # Wrong code fails.
    bad = await api_client.post("/api/v1/auth/mfa/login", json={"challenge_token": challenge, "code": "000000"})
    assert bad.status_code == 401

    # TOTP succeeds.
    ok = await api_client.post("/api/v1/auth/mfa/login", json={"challenge_token": challenge, "code": totp.now()})
    assert ok.status_code == 200
    assert ok.json()["access_token"]

    # Recovery code works once.
    login2 = await api_client.post("/api/v1/auth/login", json={"email": "mfa@example.com", "password": "VeryStrongPass123!"})
    challenge2 = login2.json()["challenge_token"]
    rec_ok = await api_client.post("/api/v1/auth/mfa/login", json={"challenge_token": challenge2, "code": codes[0]})
    assert rec_ok.status_code == 200

    login3 = await api_client.post("/api/v1/auth/login", json={"email": "mfa@example.com", "password": "VeryStrongPass123!"})
    challenge3 = login3.json()["challenge_token"]
    rec_reuse = await api_client.post("/api/v1/auth/mfa/login", json={"challenge_token": challenge3, "code": codes[0]})
    assert rec_reuse.status_code == 401

    # Disable MFA.
    disable = await api_client.post(
        "/api/v1/auth/mfa/disable",
        headers=auth_headers(token),
        json={"password": "VeryStrongPass123!", "code": totp.now()},
    )
    assert disable.status_code == 200

    login4 = await api_client.post("/api/v1/auth/login", json={"email": "mfa@example.com", "password": "VeryStrongPass123!"})
    assert login4.status_code == 200
    assert "access_token" in login4.json()


@pytest.mark.asyncio
async def test_rbac_matrix(api_client: AsyncClient, db_session) -> None:
    # Create owner/org A
    owner = await register_user(api_client, email="owner@a.com", organization_name="OrgA")
    owner_token = owner["token"]
    me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(owner_token))).json()
    org_id = me["organization_id"]

    # Create users for each role and add memberships.
    role_tokens: dict[str, str] = {"owner": owner_token}
    for role in ["admin", "analyst", "viewer"]:
        # register as their own org then we will create membership in org A by inviting? invite requires existing user.
        r = await register_user(api_client, email=f"{role}@b.com", password="VeryStrongPass123!", full_name=role.title(), organization_name=f"Org-{role}")
        # invite into OrgA by owner
        inv = await api_client.post(
            f"/api/v1/organizations/{org_id}/members/invitations",
            headers=auth_headers(owner_token),
            json={"email": f"{role}@b.com", "role": role},
        )
        assert inv.status_code == 201, inv.text
        # login as that user - but they have their own org as primary; need token for org A context.
        # Our login picks primary membership by role rank; their own org gives them owner there. For test, create token manually via service? Easier: directly issue access token.
        from app.core.tokens import create_access_token
        user = await _get_user_by_email(db_session, f"{role}@b.com")
        # find membership in org A
        result = await db_session.execute(select(Membership).where(Membership.user_id == user.id, Membership.organization_id == uuid.UUID(org_id)))
        mem = result.scalar_one()
        role_tokens[role] = create_access_token(subject=str(user.id), organization_id=org_id, role=mem.role.value)

    # Matrix checks (Phase 2 endpoints)
    cases = [
        ("viewer", "GET", f"/api/v1/organizations/{org_id}/members", None, 200),
        ("analyst", "GET", f"/api/v1/organizations/{org_id}/members", None, 200),
        ("admin", "GET", f"/api/v1/organizations/{org_id}/members", None, 200),
        ("owner", "GET", f"/api/v1/organizations/{org_id}/members", None, 200),
        ("viewer", "POST", f"/api/v1/organizations/{org_id}/members/invitations", {"email": "nobody@example.com", "role": "viewer"}, 403),
        ("analyst", "POST", f"/api/v1/organizations/{org_id}/members/invitations", {"email": "nobody@example.com", "role": "viewer"}, 403),
        ("admin", "POST", f"/api/v1/organizations/{org_id}/members/invitations", {"email": "nobody@example.com", "role": "viewer"}, 201),  # creates account with temporary password
        ("owner", "POST", f"/api/v1/organizations/{org_id}/members/invitations", {"email": "nobody@example.com", "role": "viewer"}, 409),  # already a member
    ]

    for role, method, url, payload, expected in cases:
        resp = await api_client.request(method, url, headers=auth_headers(role_tokens[role]), json=payload)
        assert resp.status_code == expected, (role, method, url, resp.status_code, resp.text)

    # Role change: viewer/analyst denied, admin/owner allowed (self-check on existing member)
    # pick analyst membership id
    analyst_user = await _get_user_by_email(db_session, "analyst@b.com")
    result = await db_session.execute(select(Membership).where(Membership.user_id == analyst_user.id, Membership.organization_id == uuid.UUID(org_id)))
    analyst_membership = result.scalar_one()

    denied = await api_client.patch(
        f"/api/v1/organizations/{org_id}/members/{analyst_membership.id}",
        headers=auth_headers(role_tokens["viewer"]),
        json={"role": "viewer"},
    )
    assert denied.status_code == 403

    allowed = await api_client.patch(
        f"/api/v1/organizations/{org_id}/members/{analyst_membership.id}",
        headers=auth_headers(role_tokens["admin"]),
        json={"role": "viewer"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["role"] == "viewer"


@pytest.mark.asyncio
async def test_cross_tenant_denial_read_update_guess_uuid(api_client: AsyncClient, db_session) -> None:
    a = await register_user(api_client, email="a@org.com", organization_name="OrgA")
    b = await register_user(api_client, email="b@org.com", organization_name="OrgB")
    a_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(a["token"]))).json()
    b_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(b["token"]))).json()
    org_a = a_me["organization_id"]
    org_b = b_me["organization_id"]

    # A cannot read B members
    r = await api_client.get(f"/api/v1/organizations/{org_b}/members", headers=auth_headers(a["token"]))
    assert r.status_code == 403

    # A cannot update B membership
    # find B membership id
    b_user = await _get_user_by_email(db_session, "b@org.com")
    result = await db_session.execute(select(Membership).where(Membership.user_id == b_user.id, Membership.organization_id == uuid.UUID(org_b)))
    b_mem = result.scalar_one()
    r2 = await api_client.patch(
        f"/api/v1/organizations/{org_b}/members/{b_mem.id}",
        headers=auth_headers(a["token"]),
        json={"role": "viewer"},
    )
    assert r2.status_code == 403

    # Guess UUID in own org -> 404
    r3 = await api_client.patch(
        f"/api/v1/organizations/{org_a}/members/{uuid.uuid4()}",
        headers=auth_headers(a["token"]),
        json={"role": "viewer"},
    )
    assert r3.status_code == 404


@pytest.mark.asyncio
async def test_login_rate_limit_returns_429_with_retry_after(api_client: AsyncClient) -> None:
    await register_user(api_client, email="rl@example.com", password="VeryStrongPass123!")
    # default login limit is 5/min.
    last = None
    for _ in range(10):
        last = await api_client.post(
            "/api/v1/auth/login",
            json={"email": "rl@example.com", "password": "WrongPass123456!"},
        )
        if last.status_code == 429:
            break
    assert last is not None
    assert last.status_code == 429
    body = last.json()
    assert body["detail"] in ("Rate limit exceeded", "Account temporarily locked")
    # Retry-After may be in header or body depending on source (middleware vs service).
    assert ("Retry-After" in last.headers) or ("retry_after" in body)


@pytest.mark.asyncio
async def test_audit_entries_for_register_login_logout_mfa_role_change_token_reuse(api_client: AsyncClient, db_session) -> None:
    reg = await register_user(api_client, email="audit@example.com", password="VeryStrongPass123!")
    token = reg["token"]
    me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(token))).json()
    org_id = me["organization_id"]

    # login
    await api_client.post("/api/v1/auth/login", json={"email": "audit@example.com", "password": "VeryStrongPass123!"})

    # mfa setup/verify/disable
    setup = await api_client.post("/api/v1/auth/mfa/setup", headers=auth_headers(token))
    secret = setup.json()["secret"]
    code = pyotp.TOTP(secret).now()
    await api_client.post("/api/v1/auth/mfa/verify", headers=auth_headers(token), json={"code": code})
    await api_client.post("/api/v1/auth/mfa/disable", headers=auth_headers(token), json={"password": "VeryStrongPass123!", "code": pyotp.TOTP(secret).now()})

    # role change
    other = await register_user(api_client, email="other@example.com", password="VeryStrongPass123!", organization_name="OtherOrg")
    inv = await api_client.post(f"/api/v1/organizations/{org_id}/members/invitations", headers=auth_headers(token), json={"email": "other@example.com", "role": "analyst"})
    membership_id = inv.json()["id"]
    await api_client.patch(f"/api/v1/organizations/{org_id}/members/{membership_id}", headers=auth_headers(token), json={"role": "viewer"})

    # token reuse
    old_refresh = reg["refresh_cookie"]
    r1 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": old_refresh})
    assert r1.status_code == 200
    r2 = await api_client.post("/api/v1/auth/refresh", cookies={"refresh_token": old_refresh})
    assert r2.status_code == 401

    # logout
    await api_client.post("/api/v1/auth/logout", headers=auth_headers(token), cookies={"refresh_token": r1.cookies.get("refresh_token")})

    actions = set(await _audit_actions(db_session))
    for expected in ["register", "login_success", "logout", "mfa_setup", "mfa_verify", "mfa_disable", "member_invited", "role_change", "token_reuse_detected"]:
        assert expected in actions, actions


@pytest.mark.asyncio
async def test_openapi_contains_auth_endpoints_and_schemas(api_client: AsyncClient) -> None:
    resp = await api_client.get("/openapi.json")
    assert resp.status_code == 200
    spec = resp.json()
    paths = spec["paths"]
    for p in [
        "/api/v1/auth/register",
        "/api/v1/auth/login",
        "/api/v1/auth/mfa/login",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        "/api/v1/auth/me",
        "/api/v1/auth/mfa/setup",
        "/api/v1/auth/mfa/verify",
        "/api/v1/auth/mfa/disable",
        "/api/v1/organizations/{organization_id}/members",
        "/api/v1/organizations/{organization_id}/members/invitations",
        "/api/v1/organizations/{organization_id}/members/{membership_id}",
    ]:
        assert p in paths, p
    schemas = spec["components"]["schemas"]
    for name in ["RegisterRequest", "LoginRequest", "TokenResponse", "MfaRequiredResponse", "MeResponse"]:
        assert name in schemas


@pytest.mark.asyncio
async def test_no_secret_or_token_in_logs(api_client: AsyncClient, caplog) -> None:
    caplog.set_level(logging.INFO)
    reg = await register_user(api_client, email="nosecret@example.com", password="VeryStrongPass123!")
    token = reg["token"]
    refresh = reg["refresh_cookie"]

    setup = await api_client.post("/api/v1/auth/mfa/setup", headers=auth_headers(token))
    secret = setup.json()["secret"]
    code = pyotp.TOTP(secret).now()
    await api_client.post("/api/v1/auth/mfa/verify", headers=auth_headers(token), json={"code": code})

    # Log all captured messages.
    blob = "\n".join(record.getMessage() for record in caplog.records)
    assert "VeryStrongPass123!" not in blob
    assert token not in blob
    if refresh:
        assert refresh not in blob
    assert secret not in blob
