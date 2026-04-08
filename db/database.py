"""
database.py - SQLAlchemy async engine, session factory, and dependency injection.
"""

from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.config import settings

# Create async engine — connection pooling is handled by SQLAlchemy + asyncpg
engine = create_async_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,          # Log SQL in dev; disable in production
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,           # Verify connections before use (handles dropped connections)
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    expire_on_commit=False,       # Prevent lazy-load errors after commit in async context
    autoflush=False,
    autocommit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency that yields a database session per request.
    Rolls back on exception; always closes the session.
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()