"""Test harness: a disposable PostgreSQL 16 schema, real Alembic migration, real HTTP calls.

Set TEST_DATABASE_URL (or DATABASE_URL) to a PostgreSQL 16 DSN. Each session
creates its own schema, runs "alembic upgrade head" inside it, and drops it on
exit, so the shared test database is left untouched.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import psycopg
import pytest

ROOT = Path(__file__).resolve().parents[1]
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or os.environ.get("DATABASE_URL") or ""

if not TEST_DATABASE_URL:
    pytest.skip(
        "TEST_DATABASE_URL is required: point it at a PostgreSQL 16 database (see README)",
        allow_module_level=True,
    )

SCHEMA = f"t2987_{uuid.uuid4().hex[:10]}"

os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["IAM_DB_SCHEMA"] = SCHEMA
os.environ.setdefault("IAM_JWT_SECRET", "local-test-signing-key")

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.config import load_settings  # noqa: E402
from app.db import dispose_engine, get_session_factory  # noqa: E402
from app.main import app  # noqa: E402
from app.models import (  # noqa: E402
    ORG_LEVEL,
    SITE_LEVEL,
    Organization,
    Role,
    Site,
    User,
    UserRole,
    UserSiteMembership,
)
from app.security import create_access_token  # noqa: E402


def _psycopg_dsn(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://").replace("postgresql+psycopg2://", "postgresql://")


@pytest.fixture(scope="session", autouse=True)
def migrated_schema() -> str:
    dsn = _psycopg_dsn(TEST_DATABASE_URL)
    with psycopg.connect(dsn, autocommit=True, connect_timeout=15) as conn:
        conn.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')
        conn.execute(f'CREATE SCHEMA "{SCHEMA}"')

    env = os.environ.copy()
    env["DATABASE_URL"] = TEST_DATABASE_URL
    env["IAM_DB_SCHEMA"] = SCHEMA
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, f"alembic upgrade failed:\n{result.stdout}\n{result.stderr}"

    yield SCHEMA

    dispose_engine()
    with psycopg.connect(dsn, autocommit=True, connect_timeout=15) as conn:
        conn.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')


@pytest.fixture()
def db(migrated_schema: str) -> Session:
    session = get_session_factory()()
    session.execute(
        text(
            "TRUNCATE auth_events, user_roles, user_site_memberships, roles, users, sites, orgs CASCADE"
        )
    )
    session.commit()
    try:
        yield session
    finally:
        session.close()


@dataclass
class Fixture:
    org_id: uuid.UUID
    other_org_id: uuid.UUID
    site_a: uuid.UUID
    site_b: uuid.UUID
    site_other_org: uuid.UUID
    admin_id: uuid.UUID
    hr_id: uuid.UUID
    alice_id: uuid.UUID
    bob_id: uuid.UUID
    admin_sys_admin_grant: uuid.UUID
    hr_grant: uuid.UUID

    def token(self, db: Session, user_id: uuid.UUID, *, amr=("pwd",), issued_at: datetime | None = None) -> str:
        user = db.get(User, user_id)
        assert user is not None
        return create_access_token(user.id, user.org_id, user.token_version, amr=tuple(amr), issued_at=issued_at)

    def headers(self, db: Session, user_id: uuid.UUID, *, amr=("pwd",), issued_at: datetime | None = None) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(db, user_id, amr=amr, issued_at=issued_at)}"}


def _add_role(db: Session, org_id: uuid.UUID, code: str, name: str, scope: str, permissions: list[str]) -> Role:
    role = Role(org_id=org_id, code=code, name=name, scope=scope, permissions=permissions, is_system=code == "sys_admin")
    db.add(role)
    db.flush()
    return role


@pytest.fixture()
def fx(db: Session) -> Fixture:
    org = Organization(name="Northwind Members Club")
    other_org = Organization(name="Other Group")
    db.add_all([org, other_org])
    db.flush()

    site_a = Site(org_id=org.id, code="SHA-01", name="Shanghai Bund Club")
    site_b = Site(org_id=org.id, code="BJS-02", name="Beijing Club")
    site_other = Site(org_id=other_org.id, code="SZ-09", name="Shenzhen Club")
    db.add_all([site_a, site_b, site_other])
    db.flush()

    admin = User(org_id=org.id, email="admin@example-members.test", display_name="Ada Admin")
    hr = User(org_id=org.id, email="hr@example-members.test", display_name="Hana HR")
    alice = User(org_id=org.id, email="alice@example-members.test", display_name="Alice Front Desk")
    bob = User(org_id=org.id, email="bob@example-members.test", display_name="Bob Beijing")
    outsider = User(org_id=other_org.id, email="carl@example-other.test", display_name="Carl Other Group")
    db.add_all([admin, hr, alice, bob, outsider])
    db.flush()

    db.add_all(
        [
            UserSiteMembership(org_id=org.id, user_id=alice.id, site_id=site_a.id),
            UserSiteMembership(org_id=org.id, user_id=bob.id, site_id=site_b.id),
        ]
    )

    sys_admin_role = _add_role(
        db, org.id, "sys_admin", "System administrator", ORG_LEVEL, ["iam.role.assign", "iam.role.read", "iam.sys_admin"]
    )
    _add_role(db, org.id, "hr_admin", "HR administrator", ORG_LEVEL, ["iam.role.assign"])
    _add_role(db, org.id, "front_desk", "Club front desk", SITE_LEVEL, ["site.checkin"])
    _add_role(db, org.id, "auditor", "Read-only auditor", ORG_LEVEL, [])
    hr_role = db.query(Role).filter_by(org_id=org.id, code="hr_admin").one()

    admin_grant = UserRole(
        org_id=org.id,
        user_id=admin.id,
        role_id=sys_admin_role.id,
        site_id=None,
        granted_by=admin.id,
        granted_at=datetime.now(timezone.utc),
        reason="bootstrap",
    )
    hr_grant = UserRole(
        org_id=org.id,
        user_id=hr.id,
        role_id=hr_role.id,
        site_id=None,
        granted_by=admin.id,
        granted_at=datetime.now(timezone.utc),
        reason="bootstrap",
    )
    db.add_all([admin_grant, hr_grant])
    db.commit()

    return Fixture(
        org_id=org.id,
        other_org_id=other_org.id,
        site_a=site_a.id,
        site_b=site_b.id,
        site_other_org=site_other.id,
        admin_id=admin.id,
        hr_id=hr.id,
        alice_id=alice.id,
        bob_id=bob.id,
        admin_sys_admin_grant=admin_grant.id,
        hr_grant=hr_grant.id,
    )


@pytest.fixture()
def api() -> TestClient:
    with TestClient(app) as client:
        yield client
