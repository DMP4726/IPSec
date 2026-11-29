"""Pytest fixtures cho Backend SecTunnel IPSec."""

from __future__ import annotations

import os
import pytest
from sqlalchemy.orm import Session

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["DEBUG_AUTH"] = "1"

from app.db.models import Base
from app.db.seed import seed_default_data
from app.db.session import reset_engine


@pytest.fixture()
def fresh_database():
    engine = reset_engine("sqlite:///:memory:")
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with Session(engine) as db:
        seed_default_data(db)
    yield
