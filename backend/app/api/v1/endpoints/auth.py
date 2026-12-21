from __future__ import annotations

from typing import Annotated

import uuid

from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import Principal, get_current_principal
from app.core.config import get_settings
from app.core.database import get_db
from app.schemas.auth import (
    LoginRequest,
    MeResponse,
    MessageResponse,
    ChangePasswordRequest,
    MfaDisableRequest,
    MfaLoginRequest,
    MfaRequiredResponse,
    MfaSetupResponse,
    MfaVerifyRequest,
    MfaVerifyResponse,
    RegisterRequest,
    TokenResponse,
)
from app.services.auth_service import AuthService, MfaChallenge

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_refresh_cookie(response: Response, refresh_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=settings.environment.lower() in {"production", "prod"},
        samesite="strict",
        path="/api/v1/auth",
        max_age=settings.refresh_token_expire_days * 86400,
    )


def _clear_refresh_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key="refresh_token",
        path="/api/v1/auth",
        httponly=True,
        secure=settings.environment.lower() in {"production", "prod"},
        samesite="strict",
    )


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    bundle = await AuthService(session).register(payload, request_ip=_client_ip(request))
    _set_refresh_cookie(response, bundle.refresh_token)
    return TokenResponse(access_token=bundle.access_token, token_type=bundle.token_type, expires_in=bundle.expires_in)


@router.post("/login", response_model=TokenResponse | MfaRequiredResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse | MfaRequiredResponse:
    result = await AuthService(session).login(payload, request_ip=_client_ip(request))
    if isinstance(result, MfaChallenge):
        return MfaRequiredResponse(mfa_required=True, challenge_token=result.challenge_token, expires_in=result.expires_in)
    _set_refresh_cookie(response, result.refresh_token)
    return TokenResponse(access_token=result.access_token, token_type=result.token_type, expires_in=result.expires_in)


@router.post("/mfa/login", response_model=TokenResponse)
async def mfa_login(
    payload: MfaLoginRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    bundle = await AuthService(session).mfa_login(payload, request_ip=_client_ip(request))
    _set_refresh_cookie(response, bundle.refresh_token)
    return TokenResponse(access_token=bundle.access_token, token_type=bundle.token_type, expires_in=bundle.expires_in)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing refresh token")
    bundle = await AuthService(session).refresh(refresh_token, request_ip=_client_ip(request))
    _set_refresh_cookie(response, bundle.refresh_token)
    return TokenResponse(access_token=bundle.access_token, token_type=bundle.token_type, expires_in=bundle.expires_in)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[Principal | None, Depends(lambda: None)] = None,
) -> Response:
    # Logout is idempotent. If bearer token is present, resolve principal; otherwise just revoke cookie token.
    refresh_token = request.cookies.get("refresh_token")
    # Try to resolve principal without failing logout.
    resolved: Principal | None = None
    auth = request.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        try:
            # Reuse dependency logic manually.
            from fastapi.security import HTTPAuthorizationCredentials

            from app.services.authz import get_current_principal as _get

            creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=auth.split(" ", 1)[1])
            # get_current_principal is an async dependency; call with session.
            resolved = await _get(creds, session)
        except Exception:
            resolved = None
    await AuthService(session).logout(refresh_token_plaintext=refresh_token, principal=resolved, request_ip=_client_ip(request))
    _clear_refresh_cookie(response)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=MeResponse)
async def me(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MeResponse:
    data = await AuthService(session).me(principal)
    return MeResponse(**data)


@router.post("/change-password", response_model=MessageResponse)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MessageResponse:
    await AuthService(session).change_password(
        principal,
        current_password=payload.current_password,
        new_password=payload.new_password,
        request_ip=_client_ip(request),
    )
    return MessageResponse(detail="Password changed")


class SwitchOrgRequest(BaseModel):
    organization_id: uuid.UUID


@router.post("/switch-org", response_model=TokenResponse)
async def switch_org(
    payload: SwitchOrgRequest,
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    bundle = await AuthService(session).switch_org(
        principal, payload.organization_id, request_ip=_client_ip(request)
    )
    _set_refresh_cookie(response, bundle.refresh_token)
    return TokenResponse(access_token=bundle.access_token, token_type=bundle.token_type, expires_in=bundle.expires_in)


@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def mfa_setup(
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MfaSetupResponse:
    data = await AuthService(session).mfa_setup(principal)
    return MfaSetupResponse(**data)


@router.post("/mfa/verify", response_model=MfaVerifyResponse)
async def mfa_verify(
    payload: MfaVerifyRequest,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MfaVerifyResponse:
    data = await AuthService(session).mfa_verify(principal, code=payload.code)
    return MfaVerifyResponse(**data)


@router.post("/mfa/disable", response_model=MessageResponse)
async def mfa_disable(
    payload: MfaDisableRequest,
    principal: Annotated[Principal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MessageResponse:
    await AuthService(session).mfa_disable(principal, password=payload.password, code=payload.code)
    return MessageResponse(detail="MFA disabled")
