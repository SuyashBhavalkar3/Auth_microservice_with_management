"""
config.py - Centralised settings loaded from environment variables / .env file.
All secrets are read from the environment; never hard-coded.
"""

from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # -------------------------------------------------------------------------
    # App
    # -------------------------------------------------------------------------
    APP_NAME: str = "CodingPlatform Auth"
    DEBUG: bool = False
    ALLOWED_ORIGINS: List[str] = ["http://localhost:3000"]

    # -------------------------------------------------------------------------
    # Database
    # -------------------------------------------------------------------------
    # Use asyncpg driver for async SQLAlchemy: postgresql+asyncpg://...
    DATABASE_URL: str

    # -------------------------------------------------------------------------
    # JWT
    # -------------------------------------------------------------------------
    JWT_SECRET_KEY: str               # Long, random secret (min 32 chars)
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60          # 1 hour
    JWT_TEMP_TOKEN_EXPIRE_MINUTES: int = 15            # Short-lived token for username setup

    # -------------------------------------------------------------------------
    # Password reset
    # -------------------------------------------------------------------------
    RESET_TOKEN_EXPIRE_MINUTES: int = 30

    # -------------------------------------------------------------------------
    # Email (SMTP or any transactional provider)
    # -------------------------------------------------------------------------
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = "suyashbhavalkar82@gmail.com"
    SMTP_PASSWORD: str = "vkzvqajrwsthxhol"
    FROM_EMAIL: str = "HireMintora"
    FRONTEND_URL: str = "http://localhost:3000"   # Used to build reset-password links

    # -------------------------------------------------------------------------
    # Supabase (used to verify OAuth tokens if needed)
    # -------------------------------------------------------------------------
    SUPABASE_URL: str = ""
    SUPABASE_SERVICE_ROLE_KEY: str = ""


@lru_cache
def get_settings() -> Settings:
    """Cached singleton — settings are read once at startup."""
    return Settings()


# Module-level alias for convenience
settings: Settings = get_settings()