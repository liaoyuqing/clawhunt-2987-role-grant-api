"""The five-minute expiry sweeper: unit behaviour, CLI entry point, idempotency."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.config import load_settings
from app.models import AuthEvent, Role, User, UserRole
from app.services.role_grants import revoke_expired_grants

ROOT = Path(__file__).resolve().parents[1]


def _make_grant(db, fx, *, expires_in_seconds: float, user_id=None) -> UserRole:
    role = db.query(Role).filter_by(org_id=fx.org_id, code="auditor").one()
    now = datetime.now(timezone.utc)
    grant = UserRole(
        org_id=fx.org_id,
        user_id=user_id or fx.alice_id,
        role_id=role.id,
        site_id=None,
        granted_by=fx.admin_id,
        granted_at=now - timedelta(hours=1),
        expires_at=now + timedelta(seconds=expires_in_seconds),
        reason="timed grant",
    )
    db.add(grant)
    db.commit()
    return grant


def test_default_sweep_interval_is_five_minutes():
    assert load_settings().expiry_scan_interval_seconds == 300


def test_sweeper_revokes_only_grants_whose_expiry_passed(db, fx):
    expired = _make_grant(db, fx, expires_in_seconds=-1)
    future = _make_grant(db, fx, expires_in_seconds=3600, user_id=fx.bob_id)

    revoked = revoke_expired_grants(db, now=datetime.now(timezone.utc))
    db.commit()
    revoked_ids = {row.id for row in revoked}

    assert revoked_ids == {expired.id}
    db.expire_all()
    assert db.query(UserRole).filter_by(id=expired.id).one().revoked_at is not None
    assert db.query(UserRole).filter_by(id=future.id).one().revoked_at is None


def test_sweeper_is_idempotent(db, fx):
    _make_grant(db, fx, expires_in_seconds=-1)
    first = revoke_expired_grants(db, now=datetime.now(timezone.utc))
    db.commit()
    second = revoke_expired_grants(db, now=datetime.now(timezone.utc))
    db.commit()
    assert len(first) == 1
    assert second == []


def test_sweeper_bumps_token_version_once_per_grant(db, fx):
    _make_grant(db, fx, expires_in_seconds=-1)
    before = db.get(User, fx.alice_id).token_version
    revoke_expired_grants(db, now=datetime.now(timezone.utc))
    db.commit()
    db.expire_all()
    after = db.get(User, fx.alice_id).token_version
    assert after == before + 1


def test_cli_process_expires_a_grant_that_passes_during_the_test(db, fx, migrated_schema):
    grant = _make_grant(db, fx, expires_in_seconds=10)
    env = os.environ.copy()
    env["IAM_DB_SCHEMA"] = migrated_schema

    first = subprocess.run(
        [sys.executable, "-m", "app.tasks.expiry_scan", "--once"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert first.returncode == 0, first.stderr
    first_report = json.loads(first.stdout.strip().splitlines()[-1])
    assert first_report["revoked"] == 0

    time.sleep(11)
    second = subprocess.run(
        [sys.executable, "-m", "app.tasks.expiry_scan", "--once"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert second.returncode == 0, second.stderr
    second_report = json.loads(second.stdout.strip().splitlines()[-1])
    assert second_report["revoked"] == 1
    assert second_report["grant_ids"] == [str(grant.id)]
    assert second_report["interval_seconds"] == 300

    db.expire_all()
    assert db.query(UserRole).filter_by(id=grant.id).one().revoked_at is not None
    event = db.query(AuthEvent).filter_by(event_type="role_revoked").one()
    assert event.payload["cause"] == "expired"
    assert event.actor_user_id is None


def test_expired_grant_is_reported_as_expired_by_the_listing(api, db, fx):
    _make_grant(db, fx, expires_in_seconds=-1)
    listed = api.get(
        f"/api/iam/users/{fx.alice_id}/roles?include_revoked=true", headers=fx.headers(db, fx.hr_id)
    )
    assert listed.status_code == 200
    statuses = [item["status"] for item in listed.json()["roles"]]
    assert statuses == ["expired"]