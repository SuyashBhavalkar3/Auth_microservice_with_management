"""
schemas.py - Pydantic v2 request/response schemas for the auth system.
All input is validated and sanitized here before reaching service logic.
"""

import re
from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Shared validators
# ---------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,50}$")
PASSWORD_MIN_LEN = 8


def _validate_username(v: str) -> str:
    if not USERNAME_RE.match(v):
        raise ValueError(
            "Username must be 3–50 characters and contain only letters, numbers, or underscores."
        )
    return v.lower()


def _validate_password_strength(v: str) -> str:
    if len(v) < PASSWORD_MIN_LEN:
        raise ValueError(f"Password must be at least {PASSWORD_MIN_LEN} characters.")
    if not any(c.isupper() for c in v):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not any(c.isdigit() for c in v):
        raise ValueError("Password must contain at least one digit.")
    return v


# ---------------------------------------------------------------------------
# Auth schemas
# ---------------------------------------------------------------------------

class SignupRequest(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=50)
    full_name: Optional[str] = Field(None, max_length=255)
    password: str = Field(..., min_length=8)

    @field_validator("username")
    @classmethod
    def username_format(cls, v: str) -> str:
        return _validate_username(v)

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        return _validate_password_strength(v)


class LoginRequest(BaseModel):
    """Supports login by email OR username."""
    identifier: str = Field(..., description="Email address or username")
    password: str


class OAuthLoginRequest(BaseModel):
    """
    Payload sent after Supabase OAuth flow completes.
    The backend trusts the email because Supabase has already verified it.
    """
    provider: str = Field(..., pattern="^(google|github)$")
    provider_user_id: str  # Supabase/provider's unique user ID
    email: EmailStr
    full_name: Optional[str] = None


class SetUsernameRequest(BaseModel):
    """Used by OAuth users who do not yet have a username."""
    username: str = Field(..., min_length=3, max_length=50)

    @field_validator("username")
    @classmethod
    def username_format(cls, v: str) -> str:
        return _validate_username(v)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class VerifyOTPRequest(BaseModel):
    email: EmailStr
    otp: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class ResetPasswordRequest(BaseModel):
    reset_token: str = Field(..., min_length=32)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        return _validate_password_strength(v)


# ---------------------------------------------------------------------------
# Profile schemas
# ---------------------------------------------------------------------------

class UpdateProfileRequest(BaseModel):
    """
    Only full_name and username are mutable after account creation.
    Email is intentionally excluded and cannot be changed.
    """
    full_name: Optional[str] = Field(None, max_length=255)
    username: Optional[str] = Field(None, min_length=3, max_length=50)

    @field_validator("username")
    @classmethod
    def username_format(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_username(v)
        return v

    @model_validator(mode="after")
    def at_least_one_field(self) -> "UpdateProfileRequest":
        if self.full_name is None and self.username is None:
            raise ValueError("Provide at least one field to update.")
        return self


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        return _validate_password_strength(v)

    @model_validator(mode="after")
    def passwords_differ(self) -> "ChangePasswordRequest":
        if self.current_password == self.new_password:
            raise ValueError("New password must differ from the current password.")
        return self


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------

class UsernameAvailableResponse(BaseModel):
    username: str
    available: bool

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UsernameRequiredResponse(BaseModel):
    """
    Returned when an OAuth user has no username yet.
    The temporary token lets them call /set-username to complete signup.
    """
    status: str = "USERNAME_REQUIRED"
    temp_token: str
    message: str = "Please set a username to complete your registration."


class UserResponse(BaseModel):
    id: UUID
    email: str
    username: Optional[str]
    full_name: Optional[str]
    providers: List[str]
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class MessageResponse(BaseModel):
    message: str


class ResetTokenResponse(BaseModel):
    reset_token: str