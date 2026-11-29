"""Quản lý Engine và Session SQLAlchemy cho Backend SecTunnel."""

from __future__ import annotations

from collections.abc import Generator
from typing import Annotated

from fastapi import Depends
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .config import get_settings
from .models import Base

_engine = None
_SessionLocal = None


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        url = get_settings().database_url
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        poolclass = StaticPool if url in ("sqlite://", "sqlite:///:memory:") else None
        kwargs = {"connect_args": connect_args}
        if poolclass is not None:
            kwargs["poolclass"] = poolclass
        _engine = create_engine(url, **kwargs)
        _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False, expire_on_commit=False)
        Base.metadata.create_all(bind=_engine)
    return _engine


def reset_engine(new_url: str | None = None):
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None
    if new_url is not None:
        import os

        os.environ["DATABASE_URL"] = new_url
    return get_engine()


def get_db() -> Generator[Session, None, None]:
    get_engine()
    assert _SessionLocal is not None
    db = _SessionLocal()
    try:
        yield db
    finally:
        db.close()


Database = Annotated[Session, Depends(get_db)]
