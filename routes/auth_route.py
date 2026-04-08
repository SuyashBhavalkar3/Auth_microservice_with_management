"""
routes.py - FastAPI APIRouter with all auth and profile endpoints.
Routes are intentionally thin; all logic is delegated to services.py.
"""

from typing import Union
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from services import auth_service
from db.database import get_db
from models.auth_model import User
from schemas.auth_schema import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    OAuthLoginRequest,
    ResetPasswordRequest,
    ResetTokenResponse,
    SetUsernameRequest,
    SignupRequest,
    TokenResponse,
    UpdateProfileRequest,
    UsernameAvailableResponse,
    UsernameRequiredResponse,
    UserResponse,
    VerifyOTPRequest,
)
from core.security import get_current_user, get_set_username_user

router = APIRouter()


# ---------------------------------------------------------------------------
# Manual Auth
# ---------------------------------------------------------------------------

@router.post(
    "/signup",
    response_model=TokenResponse,
    status_code=201,
    summary="Register a new account with email and password",
)
async def signup(
    payload: SignupRequest,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    result = await auth_service.register_user(payload, db)
    return TokenResponse(**result)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Login with email/username and password",
)
async def login(
    payload: LoginRequest,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    result = await auth_service.login_user(payload, db)
    return TokenResponse(**result)


# ---------------------------------------------------------------------------
# OAuth Auth
# ---------------------------------------------------------------------------

@router.post(
    "/oauth",
    response_model=Union[TokenResponse, UsernameRequiredResponse],
    summary="OAuth login/signup via Supabase (Google / GitHub)",
    responses={
        200: {"description": "Authenticated — returns access token or USERNAME_REQUIRED"},
    },
)
async def oauth_login(
    payload: OAuthLoginRequest,
    db: AsyncSession = Depends(get_db),
) -> Union[TokenResponse, UsernameRequiredResponse]:
    result = await auth_service.oauth_login(payload, db)

    # Determine which response model to return based on outcome
    if result.get("status") == "USERNAME_REQUIRED":
        return UsernameRequiredResponse(**result)
    return TokenResponse(**result)


# ---------------------------------------------------------------------------
# Username setup (OAuth post-login completion)
# ---------------------------------------------------------------------------

@router.post(
    "/set-username",
    response_model=TokenResponse,
    summary="Set username for OAuth users (requires temp token)",
)
async def set_username(
    payload: SetUsernameRequest,
    current_user: User = Depends(get_set_username_user),
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    result = await auth_service.set_username(current_user.id, payload, db)
    return TokenResponse(**result)


@router.get(
    "/check-username",
    response_model=UsernameAvailableResponse,
    summary="Check if a username is available",
)
async def check_username(
    username: str = Query(..., min_length=3, max_length=50),
    db: AsyncSession = Depends(get_db),
) -> UsernameAvailableResponse:
    result = await auth_service.check_username_available(username, db)
    return UsernameAvailableResponse(**result)


# ---------------------------------------------------------------------------
# Profile Management (authenticated)
# ---------------------------------------------------------------------------

@router.put(
    "/profile",
    response_model=UserResponse,
    summary="Update profile fields (full_name, username)",
)
async def update_profile(
    payload: UpdateProfileRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UserResponse:
    user = await auth_service.update_profile(current_user, payload, db)
    return UserResponse.model_validate(user)


@router.put(
    "/change-password",
    response_model=MessageResponse,
    summary="Change password (must know current password)",
)
async def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    result = await auth_service.change_password(current_user, payload, db)
    return MessageResponse(**result)


# ---------------------------------------------------------------------------
# Forgot / Reset Password
# ---------------------------------------------------------------------------

@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    summary="Request a password reset OTP",
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    result = await auth_service.forgot_password(payload, db)
    return MessageResponse(**result)


@router.post(
    "/verify-otp",
    response_model=ResetTokenResponse,
    summary="Verify OTP and get reset token",
)
async def verify_otp(
    payload: VerifyOTPRequest,
    db: AsyncSession = Depends(get_db),
) -> ResetTokenResponse:
    result = await auth_service.verify_otp(payload, db)
    return ResetTokenResponse(**result)


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    summary="Reset password using reset token",
)
async def reset_password(
    payload: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    result = await auth_service.reset_password(payload, db)
    return MessageResponse(**result)


# ---------------------------------------------------------------------------
# Delete Account
# ---------------------------------------------------------------------------

@router.delete(
    "/user",
    response_model=MessageResponse,
    summary="Permanently delete the authenticated user's account",
)
async def delete_user(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    result = await auth_service.delete_user(current_user, db)
    return MessageResponse(**result)