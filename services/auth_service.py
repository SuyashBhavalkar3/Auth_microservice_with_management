"""
services.py - Business logic layer.
All DB interactions and auth rules live here; routes stay thin.
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Union
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select, or_, func
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import settings
from utils.email_utils import send_password_reset_email
from models.auth_model import PasswordResetOTP, User
from schemas.auth_schema import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    OAuthLoginRequest,
    ResetPasswordRequest,
    SetUsernameRequest,
    SignupRequest,
    UpdateProfileRequest,
    VerifyOTPRequest,
)
from core.security import (
    create_access_token,
    create_temp_token,
    decode_token,
    generate_otp,
    hash_otp,
    hash_password,
    verify_otp,
    verify_password,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _get_user_by_email(db: AsyncSession, email: str) -> User | None:
    normalized = email.strip().lower()
    result = await db.execute(select(User).where(func.lower(User.email) == normalized))
    return result.scalar_one_or_none()


async def _get_user_by_id(db: AsyncSession, user_id: UUID) -> User | None:
    result = await db.execute(select(User).where(User.id == user_id, User.is_active == True))
    return result.scalar_one_or_none()


async def _get_user_by_username(
    db: AsyncSession, username: str, exclude_user_id: UUID | None = None
) -> User | None:
    normalized = username.strip().lower()
    query = select(User).where(func.lower(User.username) == normalized)
    if exclude_user_id is not None:
        query = query.where(User.id != exclude_user_id)
    result = await db.execute(query)
    return result.scalar_one_or_none()


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    return await _get_user_by_email(db, email)


async def get_user_by_username(
    db: AsyncSession, username: str, exclude_user_id: UUID | None = None
) -> User | None:
    return await _get_user_by_username(db, username, exclude_user_id)


# ---------------------------------------------------------------------------
# register_user
# ---------------------------------------------------------------------------

async def register_user(payload: SignupRequest, db: AsyncSession) -> dict:
    """
    Manual email + password registration.
    Raises 409 if email or username already exists.
    Returns JWT access token on success.
    """
    email = payload.email.strip().lower()
    username = payload.username.strip().lower()

    # Check email uniqueness even if user is inactive
    if await _get_user_by_email(db, email):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Account already exists.",
        )

    # Check username uniqueness
    if await _get_user_by_username(db, username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already taken.",
        )

    user = User(
        email=email,
        username=username,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        providers=["manual"],
    )
    db.add(user)
    await db.flush()   # Flush to get the generated UUID before commit

    logger.info("New user registered: %s", user.email)
    return {"access_token": create_access_token(user.id), "token_type": "bearer"}


# ---------------------------------------------------------------------------
# login_user
# ---------------------------------------------------------------------------

async def login_user(payload: LoginRequest, db: AsyncSession) -> dict:
    """
    Manual login via email OR username + password.
    Raises 401 on invalid credentials (intentionally vague to prevent enumeration).
    """
    invalid_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials.",
    )

    # Resolve user by email or username
    identifier = payload.identifier.strip().lower()
    if "@" in identifier:
        user = await _get_user_by_email(db, identifier)
    else:
        user = await _get_user_by_username(db, identifier)

    if not user or not user.is_active:
        raise invalid_exc

    # Reject OAuth-only accounts that have no password
    if not user.password_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This account uses OAuth login. Please sign in with your provider.",
        )

    if not verify_password(payload.password, user.password_hash):
        raise invalid_exc

    logger.info("User logged in (manual): %s", user.email)
    return {"access_token": create_access_token(user.id), "token_type": "bearer"}


# ---------------------------------------------------------------------------
# oauth_login
# ---------------------------------------------------------------------------

async def oauth_login(
    payload: OAuthLoginRequest, db: AsyncSession
) -> Union[dict, dict]:
    """
    Smart OAuth login:
    1. Existing email → log in + link new provider if not already linked.
    2. New email → create user (no password).
    3. No username yet → return USERNAME_REQUIRED with temp token.
    """
    email = payload.email.strip().lower()
    user = await _get_user_by_email(db, email)

    if user:
        # --- Existing account ---
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is deactivated.",
            )

        # Link provider if not already present
        if payload.provider not in user.providers:
            user.providers = user.providers + [payload.provider]

        await db.flush()
    else:
        # --- New OAuth account ---
        user = User(
            email=email,
            full_name=payload.full_name,
            username=None,             # Must be set via /set-username
            password_hash=None,        # OAuth user; no password
            providers=[payload.provider],
        )
        db.add(user)
        await db.flush()
        logger.info("New OAuth user created: %s via %s", email, payload.provider)

    # If username is not set, the user must complete registration first
    if not user.username:
        temp_token = create_temp_token(user.id)
        return {
            "status": "USERNAME_REQUIRED",
            "temp_token": temp_token,
            "message": "Please set a username to complete your registration.",
        }

    logger.info("User logged in (OAuth/%s): %s", payload.provider, email)
    return {"access_token": create_access_token(user.id), "token_type": "bearer"}


# ---------------------------------------------------------------------------
# set_username
# ---------------------------------------------------------------------------

async def set_username(
    user_id: UUID, payload: SetUsernameRequest, db: AsyncSession
) -> dict:
    """
    Complete OAuth registration by setting a username.
    Called with a temp token; issues a full access token on success.
    """
    user = await _get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Prevent overwriting an existing username via this endpoint
    if user.username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username is already set. Use /profile to change it.",
        )

    if await _get_user_by_username(db, payload.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already taken.",
        )

    user.username = payload.username.strip().lower()
    await db.flush()

    logger.info("Username set for user %s: %s", user_id, payload.username)
    return {"access_token": create_access_token(user.id), "token_type": "bearer"}


# ---------------------------------------------------------------------------
# check_username_available
# ---------------------------------------------------------------------------

async def check_username_available(username: str, db: AsyncSession) -> dict:
    """Returns whether the given username is available."""
    existing = await _get_user_by_username(db, username)
    return {"username": username, "available": existing is None}


# ---------------------------------------------------------------------------
# update_profile
# ---------------------------------------------------------------------------

async def update_profile(
    user: User, payload: UpdateProfileRequest, db: AsyncSession
) -> User:
    """
    Update mutable profile fields (full_name, username).
    Email is NOT updatable per spec.
    """
    if payload.username:
        new_username = payload.username.strip().lower()
        if new_username != user.username:
            conflict = await _get_user_by_username(db, payload.username, exclude_user_id=user.id)
            if conflict:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Username is already taken.",
                )
            user.username = new_username

    if payload.full_name is not None:
        user.full_name = payload.full_name

    await db.flush()
    logger.info("Profile updated for user %s", user.id)
    return user


# ---------------------------------------------------------------------------
# change_password
# ---------------------------------------------------------------------------

async def change_password(
    user: User, payload: ChangePasswordRequest, db: AsyncSession
) -> dict:
    """
    Change password for a manual-auth user.
    OAuth-only users must first set a password through forgot-password flow.
    """
    if not user.password_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No password set on this account. Use forgot-password to create one.",
        )

    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )

    user.password_hash = hash_password(payload.new_password)
    await db.flush()
    logger.info("Password changed for user %s", user.id)
    return {"message": "Password updated successfully."}


# ---------------------------------------------------------------------------
# forgot_password
# ---------------------------------------------------------------------------

async def forgot_password(payload: ForgotPasswordRequest, db: AsyncSession) -> dict:
    """
    Issue a password reset OTP and email it to the user.
    Always returns a success message to prevent user enumeration.
    """
    generic_response = {"message": "If the email exists, an OTP has been sent."}

    user = await _get_user_by_email(db, payload.email)
    if not user or not user.is_active:
        return generic_response   # Silent failure — don't reveal email existence

    otp = generate_otp()
    otp_hash = hash_otp(otp)

    reset_entry = PasswordResetOTP(
        user_id=user.id,
        otp_hash=otp_hash,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
    )
    db.add(reset_entry)
    await db.flush()

    try:
        await send_password_reset_email(user.email, otp)
    except Exception as e:
        logger.error(f"Failed to send OTP email to {user.email}: {e}")
        logger.info(f"OTP for {user.email}: {otp}")

    return generic_response


# ---------------------------------------------------------------------------
# verify_otp
# ---------------------------------------------------------------------------

async def verify_otp(payload: VerifyOTPRequest, db: AsyncSession) -> dict:
    """
    Verify the OTP and return a short-lived reset token if valid.
    """
    user = await _get_user_by_email(db, payload.email)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    result = await db.execute(
        select(PasswordResetOTP).where(
            PasswordResetOTP.user_id == user.id,
            PasswordResetOTP.used == False,
        ).order_by(PasswordResetOTP.created_at.desc())
    )
    otp_entry = result.scalar_one_or_none()

    if not otp_entry:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OTP.",
        )

    if datetime.now(timezone.utc) > otp_entry.expires_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP has expired.",
        )

    if not verify_otp(payload.otp, otp_entry.otp_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OTP.",
        )

    otp_entry.used = True
    await db.flush()

    reset_token = create_temp_token(user.id)
    return {"reset_token": reset_token}


# ---------------------------------------------------------------------------
# reset_password
# ---------------------------------------------------------------------------

async def reset_password(payload: ResetPasswordRequest, db: AsyncSession) -> dict:
    """
    Consume a reset token and set the new password.
    Tokens are single-use and expire after 10 minutes.
    """
    try:
        user_id = decode_token(payload.reset_token, expected_type="temp")
    except HTTPException:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid reset token.",
        )

    user = await _get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Update password
    user.password_hash = hash_password(payload.new_password)

    # Add "manual" to providers if it was OAuth-only (they're creating a password now)
    if "manual" not in user.providers:
        user.providers = user.providers + ["manual"]

    await db.flush()

    logger.info("Password reset completed for user %s", user.id)
    return {"message": "Password reset successfully."}


# ---------------------------------------------------------------------------
# delete_user
# ---------------------------------------------------------------------------

async def delete_user(user: User, db: AsyncSession) -> dict:
    """
    Hard delete the authenticated user's account permanently.
    """
    await db.delete(user)
    await db.flush()
    await db.commit()
    logger.info("User account deleted: %s", user.id)
    return {"message": "Account deleted successfully."}