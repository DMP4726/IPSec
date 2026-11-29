"""Cấu hình kết nối Database (SQLite/PostgreSQL) và chế độ Auth."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    debug_auth: bool
    jwt_secret: str
    default_psk: str


def get_settings() -> Settings:
    return Settings(
        database_url=os.environ.get("DATABASE_URL", "sqlite:///./sectunnel_dev.db"),
        debug_auth=os.environ.get("DEBUG_AUTH", "1") == "1",
        jwt_secret=os.environ.get("SECTUNNEL_JWT_SECRET", "sectunnel-dev-hmac-secret-2026"),
        default_psk=os.environ.get("SECTUNNEL_DEFAULT_PSK", "EnterpriseSecureKey_2026!GlobalDefense"),
    )
