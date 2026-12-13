"""The four acceptance criteria, one test each (real PostgreSQL 16 + real migration + real HTTP)."""

from __future__ import annotations

import json
import os
import uuid
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.config import load_settings
from app.models import AuthEvent, Role, User, UserRole
from app.services.role_grants import revoke_expired_grants

ROOT = Path(__file__).resolve().parents[1]


def _active_sys_admins(db, org_id) -> int:
    db.expire_all()
    rows = db.execute(
        select(UserRole.id)
        .join(Role, Role.id == UserRole.role_id)
        .where(
            UserRole.org_id == org_id,
            Role.code == "sys_admin",
            UserRole.revoked_at.is_(None),
            (UserRole.expires_at.is_(None)) | (UserRole.expires_at > datetime.now(timezone.utc)),
        )
    ).all()
    return len(rows)


def test_ac1_self_grant_and_self_revoke_return_403_self_assignment_forbidden(api, db, fx):
    headers = fx.headers(db, fx.hr_id)

    grant = api.post(
        f"/api/iam/users/{fx.hr_id}/roles",
        json={"role_code": "auditor", "reason": "self service"},
        headers=headers,
    )
    assert grant.status_code == 403, grant.text
    assert grant.json()["code"] == "self_assignment_forbidden"

    revoke = api.request("DELETE", f"/api/iam/users/{fx.hr_id}/roles/{fx.hr_grant}", headers=headers)
    assert revoke.status_code == 403, revoke.text
    assert revoke.json()["code"] == "self_assignment_forbidden"

    # Nothing was mutated by the rejected attempts.
    db.expire_all()
    assert db.query(UserRole).filter_by(id=fx.hr_grant).one().revoked_at is None
    assert db.query(AuthEvent).filter(AuthEvent.reason == "self service").count() == 0


def test_ac2_revoking_the_last_sys_admin_returns_409(api, db, fx):
    headers = fx.headers(db, fx.hr_id)

    blocked = api.request("DELETE", f"/api/iam/users/{fx.admin_id}/roles/{fx.admin_sys_admin_grant}", headers=headers)
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["code"] == "last_sys_admin"
    db.expire_all()
    assert db.query(UserRole).filter_by(id=fx.admin_sys_admin_grant).one().revoked_at is None
    assert _active_sys_admins(db, fx.org_id) == 1

    # With a second active sys_admin the same call succeeds.
    fresh_otp = fx.headers(db, fx.hr_id, amr=("pwd", "otp"))
    second = api.post(
        f"/api/iam/users/{fx.bob_id}/roles",
        json={"role_code": "sys_admin", "reason": "backup admin"},
        headers=fresh_otp,
    )
    assert second.status_code == 201, second.text
    allowed = api.request("DELETE", f"/api/iam/users/{fx.admin_id}/roles/{fx.admin_sys_admin_grant}", headers=headers)
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["status"] == "revoked"
    assert _active_sys_admins(db, fx.org_id) == 1


def test_ac3_granting_sys_admin_without_recent_totp_returns_401_step_up_required(api, db, fx):
    payload = {"role_code": "sys_admin", "reason": "promote"}

    no_otp = api.post(f"/api/iam/users/{fx.alice_id}/roles", json=payload, headers=fx.headers(db, fx.hr_id))
    assert no_otp.status_code == 401, no_otp.text
    assert no_otp.json()["code"] == "step_up_required"

    stale = fx.headers(
        db, fx.hr_id, amr=("pwd", "otp"), issued_at=datetime.now(timezone.utc) - timedelta(seconds=301)
    )
    stale_resp = api.post(f"/api/iam/users/{fx.alice_id}/roles", json=payload, headers=stale)
    assert stale_resp.status_code == 401, stale_resp.text
    assert stale_resp.json()["code"] == "step_up_required"

    fresh = fx.headers(db, fx.hr_id, amr=("pwd", "otp"))
    ok = api.post(f"/api/iam/users/{fx.alice_id}/roles", json=payload, headers=fresh)
    assert ok.status_code == 201, ok.text
    assert ok.json()["role_code"] == "sys_admin"


def test_ac4_expired_grant_is_revoked_by_sweeper_and_old_token_stops_working(
    api, db, fx, migrated_schema
):
    now = datetime.now(timezone.utc)
    hr_headers = fx.headers(db, fx.hr_id)

    expiring = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={
            "role_code": "front_desk",
            "site_id": str(fx.site_a),
            "expires_at": (now + timedelta(seconds=12)).isoformat(),
            "reason": "short shift cover",
        },
        headers=hr_headers,
    )
    assert expiring.status_code == 201, expiring.text
    grant_id = expiring.json()["id"]

    # A second, long-lived role makes Alice an operator so her token can call the API.
    permanent = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "hr_admin", "reason": "acting operator"},
        headers=hr_headers,
    )
    assert permanent.status_code == 201, permanent.text

    alice_token = fx.token(db, fx.alice_id)
    before = api.get(f"/api/iam/users/{fx.alice_id}/roles", headers={"Authorization": f"Bearer {alice_token}"})
    assert before.status_code == 200, before.text
    assert {item["role_code"] for item in before.json()["roles"]} == {"front_desk", "hr_admin"}

    # Past expires_at, nothing has revoked the row yet: only the sweeper does that.
    time.sleep(13)
    db.expire_all()
    assert db.query(UserRole).filter_by(id=uuid.UUID(grant_id)).one().revoked_at is None
    still_valid = api.get(
        f"/api/iam/users/{fx.alice_id}/roles", headers={"Authorization": f"Bearer {alice_token}"}
    )
    assert still_valid.status_code == 200

    # The five-minute sweeper (same function the scheduler process calls) expires the grant.
    revoked = revoke_expired_grants(db, now=datetime.now(timezone.utc))
    db.commit()
    assert [row.id for row in revoked] == [uuid.UUID(grant_id)]

    swept = api.get(f"/api/iam/users/{fx.alice_id}/roles", headers={"Authorization": f"Bearer {alice_token}"})
    assert swept.status_code == 401, swept.text
    assert swept.json()["code"] == "token_revoked"

    db.expire_all()
    grant = db.query(UserRole).filter_by(id=uuid.UUID(grant_id)).one()
    assert grant.revoked_at is not None
    assert grant.expires_at <= datetime.now(timezone.utc)

    events = (
        db.query(AuthEvent)
        .filter(AuthEvent.subject_user_id == fx.alice_id, AuthEvent.event_type == "role_revoked")
        .all()
    )
    assert len(events) == 1
    assert events[0].payload["cause"] == "expired"
    assert events[0].role_code == "front_desk"
    assert events[0].site_id == fx.site_a

    # Newly issued token carries the bumped version and works again.
    new_token = fx.token(db, fx.alice_id)
    after = api.get(f"/api/iam/users/{fx.alice_id}/roles", headers={"Authorization": f"Bearer {new_token}"})
    assert after.status_code == 200, after.text
    assert [item["role_code"] for item in after.json()["roles"]] == ["hr_admin"]

    # The sweeper process entry point works on its own too.
    env = os.environ.copy()
    env["IAM_DB_SCHEMA"] = migrated_schema
    cli = subprocess.run(
        [sys.executable, "-m", "app.tasks.expiry_scan", "--once"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert cli.returncode == 0, cli.stderr
    report = json.loads(cli.stdout.strip().splitlines()[-1])
    assert report["event"] == "expiry_scan"
    assert report["revoked"] == 0
    assert report["interval_seconds"] == 300