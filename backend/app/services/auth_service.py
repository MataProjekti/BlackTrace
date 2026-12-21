from __future__ import annotations

import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.mfa import (
    decrypt_secret,
    encrypt_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    provisioning_uri,
    qr_data_uri,
    verify_totp,
)
from app.core.rate_limit import check_rate_limit
from app.core.security import hash_password, validate_password_policy, verify_password
from app.core.tokens import (
    create_access_token,
    create_mfa_challenge_token,
    create_refresh_token,
    decode_token,
    hash_refresh_token,
)
from app.models.audit_log import AuditLog
from app.models.enums import MembershipRole
from app.models.membership import Membership
from app.models.mfa_recovery_code import MfaRecoveryCode
from app.models.organization import Organization
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.audit_log_repository import AuditLogRepository
from app.repositories.membership_repository import MembershipLookupRepository, MembershipRepository
from app.repositories.mfa_recovery_code_repository import MfaRecoveryCodeRepository
from app.repositories.organization_repository import OrganizationRepository
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserAuthRepository, UserRepository
from app.schemas.auth import (
    LoginRequest,
    MfaLoginRequest,
    RegisterRequest,
)
from app.services.authz import Principal, authorize
from app.services.permissions import permissions_for_role

logger = logging.getLogger("blacktrace.auth")


@dataclass
class TokenBundle:
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 900


@dataclass
class MfaChallenge:
    mfa_required: bool
    challenge_token: str
    expires_in: int = 300


def _slugify(name: str) -> str:
    base = "".join(ch.lower() if ch.isalnum() else "-" for ch in name).strip("-")
    base = "-".join([p for p in base.split("-") if p])
    return base[:200] or f"org-{secrets.token_hex(4)}"


async def _audit(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    action: str,
    resource_type: str,
    resource_id: uuid.UUID | None,
    changes: dict | None,
    ip_address: str | None,
) -> None:
    repo = AuditLogRepository(session, organization_id)
    repo.add(
        AuditLog(
            organization_id=organization_id,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            changes=changes,
            ip_address=ip_address,
        )
    )


def _access_expires_seconds() -> int:
    return get_settings().access_token_expire_minutes * 60


class AuthService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def register(self, payload: RegisterRequest, *, request_ip: str | None) -> TokenBundle:
        try:
            validate_password_policy(payload.password)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from None

        user_repo = UserRepository(self.session)
        existing = await user_repo.get_by_email(payload.email.lower())
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

        org_repo = OrganizationRepository(self.session)
        slug = _slugify(payload.organization_name)
        # Ensure slug uniqueness.
        existing_slug = await org_repo.get_by_slug(slug)
        if existing_slug is not None:
            slug = f"{slug}-{secrets.token_hex(3)}"

        description = (payload.organization_description or "").strip() or None
        org = Organization(name=payload.organization_name.strip(), slug=slug, is_active=True, description=description)
        org_repo.add(org)
        await self.session.flush()

        user = User(
            email=payload.email.lower(),
            full_name=payload.full_name.strip(),
            hashed_password=hash_password(payload.password),
            is_active=True,
            is_superuser=False,
            mfa_enabled=False,
        )
        user_repo.add(user)
        await self.session.flush()

        membership = Membership(
            user_id=user.id,
            organization_id=org.id,
            role=MembershipRole.owner,
        )
        self.session.add(membership)
        await self.session.flush()

        await _audit(
            self.session,
            organization_id=org.id,
            actor_id=user.id,
            action="register",
            resource_type="user",
            resource_id=user.id,
            changes={"organization_id": str(org.id), "role": MembershipRole.owner.value},
            ip_address=request_ip,
        )

        bundle = await self._issue_tokens(user=user, org_id=org.id, role=MembershipRole.owner)
        await self.session.commit()
        return bundle

    async def login(self, payload: LoginRequest, *, request_ip: str | None) -> TokenBundle | MfaChallenge:
        settings = get_settings()
        email_norm = payload.email.lower().strip()
        rl_key = f"rl:login:{request_ip or 'unknown'}:{email_norm}"
        rl = await check_rate_limit(rl_key, settings.login_rate_limit_per_min, 60)
        if not rl.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(rl.retry_after)},
            )

        user = await UserAuthRepository(self.session).get_by_email_for_auth(email_norm)
        # Constant-time-ish behavior: always verify when user missing.
        dummy_hash = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$8q4f8nQw2v0m5m5Jm1m1m1m1m1m1m1m1m1m1m1m1m1k"
        password_ok = verify_password(user.hashed_password, payload.password) if user else verify_password(dummy_hash, payload.password)

        if user is None or not user.is_active:
            # No tenant to audit against safely; do not leak existence.
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        now = datetime.now(UTC)
        if user.locked_until and user.locked_until > now:
            retry_after = max(1, int((user.locked_until - now).total_seconds()))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account temporarily locked",
                headers={"Retry-After": str(retry_after), "X-RateLimit-Retry-After": str(retry_after)},
            )

        if not password_ok:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            remaining = max(0, settings.lockout_threshold - user.failed_login_attempts)
            if user.failed_login_attempts >= settings.lockout_threshold:
                backoff = min(2 ** min(user.failed_login_attempts, 20), 3600)
                user.locked_until = now + timedelta(seconds=backoff)
            self.session.add(user)
            # Audit per membership org(s) - use primary membership.
            membership = await self._primary_membership(user.id)
            if membership is not None:
                await _audit(
                    self.session,
                    organization_id=membership.organization_id,
                    actor_id=user.id,
                    action="login_failure",
                    resource_type="user",
                    resource_id=user.id,
                    changes={"remaining_attempts": remaining, "locked": bool(user.locked_until and user.locked_until > now)},
                    ip_address=request_ip,
                )
            await self.session.commit()
            detail = "Invalid credentials"
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)

        # Success: reset lockout counters.
        user.failed_login_attempts = 0
        user.locked_until = None
        self.session.add(user)

        membership = await self._primary_membership(user.id)
        if membership is None:
            await self.session.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No organization membership")

        await _audit(
            self.session,
            organization_id=membership.organization_id,
            actor_id=user.id,
            action="login_success",
            resource_type="user",
            resource_id=user.id,
            changes={"mfa_required": user.mfa_enabled},
            ip_address=request_ip,
        )

        if user.mfa_enabled:
            challenge = create_mfa_challenge_token(subject=str(user.id), organization_id=str(membership.organization_id))
            await self.session.commit()
            return MfaChallenge(mfa_required=True, challenge_token=challenge, expires_in=300)

        bundle = await self._issue_tokens(user=user, org_id=membership.organization_id, role=membership.role)
        await self.session.commit()
        return bundle

    async def mfa_login(self, payload: MfaLoginRequest, *, request_ip: str | None) -> TokenBundle:
        try:
            decoded = decode_token(payload.challenge_token, expected_purpose="mfa_challenge")
        except jwt.PyJWTError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired MFA challenge") from None

        user_id = uuid.UUID(str(decoded["sub"]))
        org_id = uuid.UUID(str(decoded["org"]))
        user = await UserRepository(self.session).get_by_id(user_id)
        if user is None or not user.is_active or not user.mfa_enabled:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA challenge")
        membership = await MembershipLookupRepository(self.session).get_for_user_and_org(user_id, org_id)
        if membership is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA challenge")

        ok = False
        if user.mfa_secret:
            try:
                secret = decrypt_secret(user.mfa_secret)
                ok = verify_totp(secret, payload.code)
            except RuntimeError as exc:
                raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from None
        if not ok:
            # Try recovery code.
            code_hash = hash_recovery_code(payload.code)
            recovery_repo = MfaRecoveryCodeRepository(self.session, org_id)
            rec = await recovery_repo.get_unused_by_hash(user_id, code_hash)
            if rec is None:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code")
            await recovery_repo.mark_used(rec)
            ok = True

        await _audit(
            self.session,
            organization_id=org_id,
            actor_id=user.id,
            action="mfa_login_success",
            resource_type="user",
            resource_id=user.id,
            changes={"method": "totp_or_recovery"},
            ip_address=request_ip,
        )
        bundle = await self._issue_tokens(user=user, org_id=org_id, role=membership.role)
        await self.session.commit()
        return bundle

    async def refresh(self, refresh_token_plaintext: str, *, request_ip: str | None) -> TokenBundle:
        try:
            payload = decode_token(refresh_token_plaintext, expected_purpose="refresh")
        except jwt.PyJWTError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token") from None

        try:
            user_id = uuid.UUID(str(payload["sub"]))
            org_id = uuid.UUID(str(payload["org"]))
            family_id = uuid.UUID(str(payload["fid"]))
            token_jti = str(payload["jti"])
        except Exception:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token") from None

        token_hash = hash_refresh_token(refresh_token_plaintext)
        repo = RefreshTokenRepository(self.session, org_id)
        stored = await repo.get_by_hash_any_org(token_hash, org_id)
        if stored is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        if stored.revoked_at is not None:
            # Reuse detected: revoke the whole family.
            await repo.revoke_family(stored.family_id)
            await _audit(
                self.session,
                organization_id=org_id,
                actor_id=user_id,
                action="token_reuse_detected",
                resource_type="refresh_token_family",
                resource_id=stored.family_id,
                changes={"family_id": str(stored.family_id)},
                ip_address=request_ip,
            )
            await self.session.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected")

        expires_at = stored.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            stored.revoked_at = datetime.now(UTC)
            self.session.add(stored)
            await self.session.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired")

        if stored.user_id != user_id or stored.family_id != family_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        user = await UserRepository(self.session).get_by_id(user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
        membership = await MembershipLookupRepository(self.session).get_for_user_and_org(user_id, org_id)
        if membership is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        # Rotate: revoke old, issue new in same family.
        await repo.revoke_token(stored)
        access = create_access_token(subject=str(user.id), organization_id=str(org_id), role=membership.role.value)
        new_refresh = create_refresh_token(subject=str(user.id), organization_id=str(org_id), family_id=str(family_id))
        new_row = RefreshToken(
            organization_id=org_id,
            user_id=user.id,
            family_id=family_id,
            token_hash=hash_refresh_token(new_refresh),
            expires_at=datetime.now(UTC) + timedelta(days=get_settings().refresh_token_expire_days),
        )
        repo.add(new_row)
        await _audit(
            self.session,
            organization_id=org_id,
            actor_id=user.id,
            action="token_refreshed",
            resource_type="refresh_token_family",
            resource_id=family_id,
            changes={"family_id": str(family_id)},
            ip_address=request_ip,
        )
        await self.session.commit()
        return TokenBundle(access_token=access, refresh_token=new_refresh, expires_in=_access_expires_seconds())

    async def logout(self, *, refresh_token_plaintext: str | None, principal: Principal | None, request_ip: str | None) -> None:
        if refresh_token_plaintext:
            try:
                payload = decode_token(refresh_token_plaintext, expected_purpose="refresh")
                org_id = uuid.UUID(str(payload["org"]))
                token_hash = hash_refresh_token(refresh_token_plaintext)
                repo = RefreshTokenRepository(self.session, org_id)
                stored = await repo.get_by_hash_any_org(token_hash, org_id)
                if stored is not None and stored.revoked_at is None:
                    await repo.revoke_token(stored)
            except Exception:
                # Logout is idempotent; do not leak token validity.
                pass
        if principal is not None:
            await _audit(
                self.session,
                organization_id=principal.organization_id,
                actor_id=principal.user_id,
                action="logout",
                resource_type="user",
                resource_id=principal.user_id,
                changes=None,
                ip_address=request_ip,
            )
        await self.session.commit()

    async def me(self, principal: Principal) -> dict:
        user = await UserRepository(self.session).get_by_id(principal.user_id)
        org = await OrganizationRepository(self.session).get_by_id(principal.organization_id)
        if user is None or org is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        return {
            "user_id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "organization_id": str(org.id),
            "organization_name": org.name,
            "organization_description": org.description,
            "organization_logo_url": org.logo_url,
            "role": principal.role.value,
            "permissions": permissions_for_role(principal.role),
            "must_change_password": bool(user.must_change_password),
        }

    async def change_password(self, principal: Principal, *, current_password: str, new_password: str, request_ip: str | None) -> None:
        user = await UserRepository(self.session).get_by_id(principal.user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        if not verify_password(user.hashed_password, current_password):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
        if verify_password(user.hashed_password, new_password):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New password must differ from the current password")
        try:
            validate_password_policy(new_password)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from None
        user.hashed_password = hash_password(new_password)
        user.must_change_password = False
        self.session.add(user)
        await _audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="password_changed",
            resource_type="user",
            resource_id=user.id,
            changes={"must_change_password": False},
            ip_address=request_ip,
        )
        await self.session.commit()

    async def switch_org(self, principal: Principal, organization_id: uuid.UUID, *, request_ip: str | None) -> TokenBundle:
        membership = await MembershipLookupRepository(self.session).get_for_user_and_org(principal.user_id, organization_id)
        if membership is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        user = await UserRepository(self.session).get_by_id(principal.user_id)
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        bundle = await self._issue_tokens(user=user, org_id=organization_id, role=membership.role)
        await self.session.commit()
        return bundle

    async def mfa_setup(self, principal: Principal) -> dict:
        user = await UserRepository(self.session).get_by_id(principal.user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        secret = generate_totp_secret()
        try:
            user.mfa_secret = encrypt_secret(secret)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from None
        user.mfa_enabled = False
        self.session.add(user)
        uri = provisioning_uri(secret, user.email)
        await _audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="mfa_setup",
            resource_type="user",
            resource_id=principal.user_id,
            changes={"mfa_enabled": False},
            ip_address=None,
        )
        await self.session.commit()
        return {"secret": secret, "otpauth_uri": uri, "qr_data_uri": qr_data_uri(uri)}

    async def mfa_verify(self, principal: Principal, *, code: str) -> dict:
        user = await UserRepository(self.session).get_by_id(principal.user_id)
        if user is None or not user.mfa_secret:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA setup not started")
        try:
            secret = decrypt_secret(user.mfa_secret)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from None
        if not verify_totp(secret, code):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA code")
        user.mfa_enabled = True
        self.session.add(user)
        recovery_repo = MfaRecoveryCodeRepository(self.session, principal.organization_id)
        await recovery_repo.delete_for_user(user.id)
        codes = generate_recovery_codes(10)
        for code_value in codes:
            recovery_repo.add(
                MfaRecoveryCode(
                    organization_id=principal.organization_id,
                    user_id=user.id,
                    code_hash=hash_recovery_code(code_value),
                )
            )
        await _audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="mfa_verify",
            resource_type="user",
            resource_id=principal.user_id,
            changes={"mfa_enabled": True, "recovery_codes_issued": len(codes)},
            ip_address=None,
        )
        await self.session.commit()
        return {"recovery_codes": codes}

    async def mfa_disable(self, principal: Principal, *, password: str, code: str) -> None:
        user = await UserRepository(self.session).get_by_id(principal.user_id)
        if user is None or not user.mfa_enabled or not user.mfa_secret:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")
        if not verify_password(user.hashed_password, password):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        try:
            secret = decrypt_secret(user.mfa_secret)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from None
        ok = verify_totp(secret, code)
        if not ok:
            recovery_repo = MfaRecoveryCodeRepository(self.session, principal.organization_id)
            rec = await recovery_repo.get_unused_by_hash(user.id, hash_recovery_code(code))
            if rec is None:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA code")
            await recovery_repo.mark_used(rec)
        user.mfa_enabled = False
        user.mfa_secret = None
        self.session.add(user)
        recovery_repo = MfaRecoveryCodeRepository(self.session, principal.organization_id)
        await recovery_repo.delete_for_user(user.id)
        await _audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="mfa_disable",
            resource_type="user",
            resource_id=principal.user_id,
            changes={"mfa_enabled": False},
            ip_address=None,
        )
        await self.session.commit()

    async def list_members(self, principal: Principal, organization_id: uuid.UUID) -> list[dict]:
        authorize(principal, "members:read")
        self._ensure_org(principal, organization_id)
        repo = MembershipRepository(self.session, organization_id)
        memberships = await repo.list_for_org()
        # load users
        rows: list[dict] = []
        for m in memberships:
            user = await UserRepository(self.session).get_by_id(m.user_id)
            rows.append(
                {
                    "id": str(m.id),
                    "user_id": str(m.user_id),
                    "email": user.email if user else "",
                    "full_name": user.full_name if user else None,
                    "role": m.role.value,
                    "created_at": m.created_at,
                }
            )
        return rows

    async def invite_member(
        self,
        principal: Principal,
        organization_id: uuid.UUID,
        *,
        email: str,
        role: MembershipRole,
        full_name: str | None = None,
        request_ip: str | None,
    ) -> dict:
        authorize(principal, "members:invite")
        self._ensure_org(principal, organization_id)
        if role == MembershipRole.owner:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Owner role cannot be assigned via invite")
        org = await OrganizationRepository(self.session).get_by_id(organization_id)
        if org is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
        org_settings = org.settings or {}
        security_settings = org_settings.get("security_settings") or {}
        if security_settings.get("allow_member_invites", True) is False:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Member invites are disabled in organization security settings")
        normalized_email = email.lower().strip()
        user = await UserRepository(self.session).get_by_email(normalized_email)
        temporary_password: str | None = None
        if user is None:
            alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%"
            temporary_password = "Bt-" + "".join(secrets.choice(alphabet) for _ in range(13))
            user = User(
                email=normalized_email,
                full_name=(full_name or normalized_email.split("@")[0]).strip(),
                hashed_password=hash_password(temporary_password),
                is_active=True,
                is_superuser=False,
                mfa_enabled=False,
                must_change_password=True,
            )
            UserRepository(self.session).add(user)
            await self.session.flush()
        repo = MembershipRepository(self.session, organization_id)
        existing = await repo.get_by_user_id(user.id)
        if existing is not None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a member")
        membership = Membership(user_id=user.id, organization_id=organization_id, role=role)
        repo.add(membership)
        await self.session.flush()
        await _audit(
            self.session,
            organization_id=organization_id,
            actor_id=principal.user_id,
            action="member_invited",
            resource_type="membership",
            resource_id=membership.id,
            changes={
                "user_id": str(user.id),
                "role": role.value,
                "account_created": temporary_password is not None,
            },
            ip_address=request_ip,
        )
        await self.session.commit()
        return {
            "id": str(membership.id),
            "user_id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "role": role.value,
            "created_at": membership.created_at,
            "temporary_password": temporary_password,
        }

    async def remove_member(self, principal: Principal, organization_id: uuid.UUID, membership_id: uuid.UUID, *, request_ip: str | None) -> None:
        authorize(principal, "members:write")
        self._ensure_org(principal, organization_id)
        repo = MembershipRepository(self.session, organization_id)
        target = await repo.get_by_id(membership_id)
        if target is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Membership not found")
        if target.role == MembershipRole.owner:
            owners = await repo.count_owners()
            if owners <= 1:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot remove the last owner")
        if target.role == MembershipRole.owner and principal.role != MembershipRole.owner:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        user_id = target.user_id
        await self.session.delete(target)
        await _audit(
            self.session,
            organization_id=organization_id,
            actor_id=principal.user_id,
            action="member_removed",
            resource_type="membership",
            resource_id=membership_id,
            changes={"user_id": str(user_id)},
            ip_address=request_ip,
        )
        await self.session.commit()

    async def change_role(self, principal: Principal, organization_id: uuid.UUID, membership_id: uuid.UUID, *, new_role: MembershipRole, request_ip: str | None) -> dict:
        authorize(principal, "members:write")
        self._ensure_org(principal, organization_id)
        repo = MembershipRepository(self.session, organization_id)
        target = await repo.get_by_id(membership_id)
        if target is None:
            # hide cross-tenant existence
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Membership not found")
        if target.role == MembershipRole.owner and principal.role != MembershipRole.owner:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        if target.role == MembershipRole.owner and new_role != MembershipRole.owner:
            owners = await repo.count_owners()
            if owners <= 1:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot demote the last owner")
        old_role = target.role
        target.role = new_role
        self.session.add(target)
        await _audit(
            self.session,
            organization_id=organization_id,
            actor_id=principal.user_id,
            action="role_change",
            resource_type="membership",
            resource_id=target.id,
            changes={"old_role": old_role.value, "new_role": new_role.value, "target_user_id": str(target.user_id)},
            ip_address=request_ip,
        )
        await self.session.commit()
        user = await UserRepository(self.session).get_by_id(target.user_id)
        return {"id": str(target.id), "user_id": str(target.user_id), "email": user.email if user else "", "role": target.role.value, "created_at": target.created_at}

    async def _issue_tokens(self, *, user: User, org_id: uuid.UUID, role: MembershipRole) -> TokenBundle:
        family_id = uuid.uuid4()
        access = create_access_token(subject=str(user.id), organization_id=str(org_id), role=role.value)
        refresh = create_refresh_token(subject=str(user.id), organization_id=str(org_id), family_id=str(family_id))
        repo = RefreshTokenRepository(self.session, org_id)
        repo.add(
            RefreshToken(
                organization_id=org_id,
                user_id=user.id,
                family_id=family_id,
                token_hash=hash_refresh_token(refresh),
                expires_at=datetime.now(UTC) + timedelta(days=get_settings().refresh_token_expire_days),
            )
        )
        return TokenBundle(access_token=access, refresh_token=refresh, expires_in=_access_expires_seconds())

    async def _primary_membership(self, user_id: uuid.UUID) -> Membership | None:
        memberships = await MembershipLookupRepository(self.session).list_by_user_id(user_id)
        if not memberships:
            return None
        # Deterministic: prefer owner/admin etc by rank, then oldest.
        memberships.sort(key=lambda m: (-{"owner":3,"admin":2,"analyst":1,"viewer":0}[m.role.value], m.created_at))
        return memberships[0]

    def _ensure_org(self, principal: Principal, organization_id: uuid.UUID) -> None:
        if principal.organization_id != organization_id:
            # Fail closed: do not reveal other org.
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
