"""End-to-end smoke run against a live server, using only fictional data.

Start the API first (alembic upgrade head, uvicorn app.main:app), then:

    python scripts/smoke_http.py

It seeds a throw-away organization, mints its own tokens, walks the four
acceptance cases over real HTTP, and prints one line per step. It also launches
the expiry sweeper as a subprocess, so the timing path is the production one.
Exit code 0 means every expected status matched.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.db import session_scope  # noqa: E402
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

BASE_URL = os.environ.get("SMOKE_BASE_URL", "http://127.0.0.1:8091")

failures: list[str] = []


def show(step: str, expected: int, response: httpx.Response, note: str = "") -> dict:
    ok = response.status_code == expected
    try:
        body = response.json()
    except ValueError:
        body = {}
    code = body.get("code", "")
    mark = "OK  " if ok else "FAIL"
    extra = f" code={code}" if code else ""
    suffix = f"  # {note}" if note else ""
    print(f"{mark} {step}: status={response.status_code} (expected {expected}){extra}{suffix}")
    if not ok:
        failures.append(f"{step}: got {response.status_code} expected {expected} body={body}")
    return body


def main() -> int:
    with session_scope() as session:
        org = Organization(name="Smoke Member Space Group")
        session.add(org)
        session.flush()
        site = Site(org_id=org.id, code="SMK-01", name="Smoke Riverside Club")
        session.add(site)
        session.flush()

        admin = User(org_id=org.id, email="smoke.admin@example-members.test", display_name="Smoke Admin")
        hr = User(org_id=org.id, email="smoke.hr@example-members.test", display_name="Smoke HR")
        alice = User(org_id=org.id, email="smoke.alice@example-members.test", display_name="Smoke Alice")
        session.add_all([admin, hr, alice])
        session.flush()
        session.add(UserSiteMembership(org_id=org.id, user_id=alice.id, site_id=site.id))

        sys_admin = Role(org_id=org.id, code="sys_admin", name="System administrator", scope=ORG_LEVEL,
                         permissions=["iam.role.assign", "iam.sys_admin"], is_system=True)
        hr_admin = Role(org_id=org.id, code="hr_admin", name="HR administrator", scope=ORG_LEVEL,
                        permissions=["iam.role.assign"])
        front_desk = Role(org_id=org.id, code="front_desk", name="Club front desk", scope=SITE_LEVEL,
                          permissions=["site.checkin"])
        auditor = Role(org_id=org.id, code="auditor", name="Auditor", scope=ORG_LEVEL, permissions=["audit.read"])
        session.add_all([sys_admin, hr_admin, front_desk, auditor])
        session.flush()

        now = datetime.now(timezone.utc)
        session.add(UserRole(org_id=org.id, user_id=admin.id, role_id=sys_admin.id, granted_by=admin.id,
                             granted_at=now, reason="bootstrap"))
        session.add(UserRole(org_id=org.id, user_id=hr.id, role_id=hr_admin.id, granted_by=admin.id,
                             granted_at=now, reason="bootstrap"))
        session.add(UserRole(org_id=org.id, user_id=alice.id, role_id=hr_admin.id, granted_by=admin.id,
                             granted_at=now, reason="bootstrap"))
        session.flush()
        admin_id, hr_id, alice_id = admin.id, hr.id, alice.id
        site_id = site.id
        org_id = org.id

    def token_for(user_id, *, otp: bool = False) -> str:
        with session_scope() as session:
            user = session.get(User, user_id)
            tv = user.token_version
        return create_access_token(user_id, org_id, tv, amr=("pwd", "otp") if otp else ("pwd",))

    client = httpx.Client(base_url=BASE_URL, timeout=30.0)
    hr_token = token_for(hr_id)
    alice_token = token_for(alice_id)
    hr_h = {"Authorization": f"Bearer {hr_token}"}

    print("--- AC1: self assignment")
    show("grant own role to self",
         403, client.post(f"/api/iam/users/{hr_id}/roles", json={"role_code": "auditor"}, headers=hr_h),
         "self_assignment_forbidden")

    print("--- AC2: last sys_admin")
    with session_scope() as session:
        admin_grant = (
            session.query(UserRole)
            .filter(UserRole.user_id == admin_id, UserRole.revoked_at.is_(None))
            .one()
        )
        admin_grant_id = admin_grant.id
    show("revoke the last sys_admin",
         409, client.request("DELETE", f"/api/iam/users/{admin_id}/roles/{admin_grant_id}",
                             json={"reason": "smoke"}, headers=hr_h),
         "last_sys_admin")

    print("--- AC3: step-up for sys_admin")
    show("grant sys_admin without otp",
         401, client.post(f"/api/iam/users/{alice_id}/roles", json={"role_code": "sys_admin"}, headers=hr_h),
         "step_up_required")
    show("grant sys_admin with fresh otp (control)",
         201, client.post(f"/api/iam/users/{alice_id}/roles", json={"role_code": "sys_admin"},
                          headers={"Authorization": f"Bearer {token_for(hr_id, otp=True)}"}))
    alice_token = token_for(alice_id)

    print("--- AC4: expiry sweep and token invalidation")
    expiring = show("grant 8-second front_desk grant",
                    201, client.post(f"/api/iam/users/{alice_id}/roles",
                                     json={"role_code": "front_desk", "site_id": str(site_id),
                                           "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=8)).isoformat(),
                                           "reason": "smoke shift"},
                                     headers=hr_h))
    grant_id = expiring.get("id")

    show("old access token right after grant",
         401, client.get(f"/api/iam/users/{alice_id}/roles", headers={"Authorization": f"Bearer {alice_token}"}),
         "token_revoked")

    alice_token = token_for(alice_id)
    listed = client.get(f"/api/iam/users/{alice_id}/roles", headers={"Authorization": f"Bearer {alice_token}"})
    print(f"OK   fresh token lists roles: status={listed.status_code} count={listed.json().get('count')}")
    if listed.status_code != 200:
        failures.append(f"fresh token listing: {listed.status_code} {listed.text}")

    print("     waiting 9s for the grant to pass expires_at ...")
    time.sleep(9)
    alice_token_before_sweep = alice_token
    sweep = subprocess.run([sys.executable, "-m", "app.tasks.expiry_scan", "--once"],
                           cwd=str(ROOT), env=os.environ.copy(), capture_output=True, text=True, timeout=120)
    report = json.loads(sweep.stdout.strip().splitlines()[-1])
    print(f"OK   sweeper: exit={sweep.returncode} revoked={report['revoked']} "
          f"interval_seconds={report['interval_seconds']} grant_matches={report['grant_ids'] == [grant_id]}")
    if sweep.returncode != 0 or report["revoked"] != 1 or report["grant_ids"] != [grant_id]:
        failures.append(f"sweeper report: {report} exit={sweep.returncode} {sweep.stderr[-400:]}")

    show("token issued before the sweep",
         401, client.get(f"/api/iam/users/{alice_id}/roles",
                         headers={"Authorization": f"Bearer {alice_token_before_sweep}"}),
         "token_revoked")

    alice_token = token_for(alice_id)
    after = client.get(f"/api/iam/users/{alice_id}/roles", headers={"Authorization": f"Bearer {alice_token}"})
    codes = [row["role_code"] for row in after.json().get("roles", [])]
    print(f"OK   after sweep: status={after.status_code} roles={codes} front_desk_gone={'front_desk' not in codes}")
    if after.status_code != 200 or "front_desk" in codes:
        failures.append(f"after sweep listing: {after.status_code} {codes}")

    show("duplicate live grant",
         409, client.post(f"/api/iam/users/{alice_id}/roles", json={"role_code": "sys_admin"},
                          headers={"Authorization": f"Bearer {token_for(hr_id, otp=True)}"}),
         "duplicate_grant")

    client.close()
    print(f"\nRESULT: {'PASS' if not failures else 'FAIL'} ({len(failures)} failure(s))")
    for item in failures:
        print("  -", item)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())