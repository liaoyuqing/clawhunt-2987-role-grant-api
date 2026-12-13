"""Runtime configuration.

Every value is read from environment variables; nothing secret is committed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return int(raw)


@dataclass(frozen=True)
class Settings:
    database_url: str
    jwt_secret: str
    jwt_ttl_seconds: int
    step_up_max_age_seconds: int
    expiry_scan_interval_seconds: int
    db_schema: str | None


@lru_cache(maxsize=1)
def load_settings() -> Settings:
    database_url = os.environ.get("DATABASE_URL", "")
    if not database_url:
        raise RuntimeError("DATABASE_URL is required, e.g. postgresql+psycopg://<user>:<password>@<host>:<port>/<db>")
    jwt_secret = os.environ.get("IAM_JWT_SECRET", "")
    if not jwt_secret:
        raise RuntimeError("IAM_JWT_SECRET is required")
    schema = os.environ.get("IAM_DB_SCHEMA") or None
    return Settings(
        database_url=database_url,
        jwt_secret=jwt_secret,
        jwt_ttl_seconds=_int_env("IAM_JWT_TTL_SECONDS", 3600),
        step_up_max_age_seconds=_int_env("IAM_STEP_UP_MAX_AGE_SECONDS", 300),
        expiry_scan_interval_seconds=_int_env("IAM_EXPIRY_SCAN_INTERVAL_SECONDS", 300),
        db_schema=schema,
    )


def reset_settings_cache() -> None:
    """Test helper: drop the cached settings so new env vars take effect."""
    load_settings.cache_clear()
