from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.enums import MembershipRole


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12)
    full_name: str = Field(min_length=1, max_length=255)
    organization_name: str = Field(min_length=1, max_length=255)
    organization_description: str | None = Field(default=None, max_length=1000)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1)


class MfaLoginRequest(BaseModel):
    challenge_token: str = Field(min_length=1)
    code: str = Field(min_length=1, max_length=64)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class MfaRequiredResponse(BaseModel):
    mfa_required: bool = True
    challenge_token: str
    expires_in: int = 300


class RefreshResponse(TokenResponse):
    pass


class MeResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    organization_id: uuid.UUID
    organization_name: str
    organization_description: str | None = None
    organization_logo_url: str | None = None
    role: MembershipRole
    permissions: list[str]
    must_change_password: bool = False


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=12)


class MfaSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    qr_data_uri: str


class MfaVerifyRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class MfaVerifyResponse(BaseModel):
    recovery_codes: list[str]


class MfaDisableRequest(BaseModel):
    password: str = Field(min_length=1)
    code: str = Field(min_length=1, max_length=64)


class MessageResponse(BaseModel):
    detail: str


class MemberInviteRequest(BaseModel):
    email: EmailStr
    role: MembershipRole
    full_name: str | None = Field(default=None, max_length=255)


class MemberRoleUpdate(BaseModel):
    role: MembershipRole


class MemberResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str | None = None
    role: MembershipRole
    created_at: datetime
    temporary_password: str | None = None
