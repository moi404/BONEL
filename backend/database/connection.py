"""Database connection setup.

Default backend is SQLite (MVP). PostgreSQL remains supported by setting
``BONEL_DATABASE_URL`` accordingly (install ``requirements-web.txt``).
"""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.config import settings
from backend.database import models  # noqa: F401  (registers tables on Base.metadata)
from backend.database.base import Base


def _ensure_sqlite_parent(url: str) -> None:
    prefix = "sqlite:///"
    if not url.startswith(prefix):
        return
    raw = url[len(prefix):]
    if raw == ":memory:":
        return
    Path(raw).parent.mkdir(parents=True, exist_ok=True)


_database_url = settings.sqlalchemy_url
_ensure_sqlite_parent(_database_url)

_engine_kwargs: dict = {"future": True}
if _database_url.startswith("sqlite"):
    _engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(_database_url, **_engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def init_db() -> None:
    """Create tables if they do not exist."""
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
