"""
models.py - SQLAlchemy ORM models for the authentication system.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Column, String, Boolean, DateTime, Text, ARRAY
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.sql import func

Base = declarative_base()


class User(Base):
    """
    Core user model for the coding platform.
    Supports both manual (email/password) and OAuth authentication.
    """
    __tablename__ = "users"

    # Primary key — UUID for security and distributed systems compatibility
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, index=True)

    # Email is immutable after creation; unique across all users
    email = Column(String(255), unique=True, nullable=False, index=True)

    # Username is required for platform identity; nullable initially for OAuth users
    username = Column(String(50), unique=True, nullable=True, index=True)

    # Display name
    full_name = Column(String(255), nullable=True)

    # Nullable for OAuth-only users who never set a password
    password_hash = Column(Text, nullable=True)

    # Tracks all authentication providers linked to this account
    # e.g. ["manual"], ["google"], ["manual", "github"]
    providers = Column(ARRAY(String), nullable=False, default=list)

    # Soft-delete / account state flag
    is_active = Column(Boolean, default=True, nullable=False)

    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email} username={self.username}>"


class PasswordResetOTP(Base):
    """
    Stores secure, single-use password reset OTPs with expiration.
    """
    __tablename__ = "password_reset_otps"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # The user this OTP belongs to (no FK constraint to keep it lightweight)
    user_id = Column(UUID(as_uuid=True), nullable=False, index=True)

    # Hashed OTP — raw OTP is only sent via email, never stored
    otp_hash = Column(String(255), nullable=False, index=True)

    # Expiration timestamp; validated at verification time
    expires_at = Column(DateTime(timezone=True), nullable=False)

    # Prevent OTP reuse
    used = Column(Boolean, default=False, nullable=False)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    def __repr__(self) -> str:
        return f"<PasswordResetOTP user_id={self.user_id} used={self.used}>"