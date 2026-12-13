"""Seed one fictional organization so the API can be exercised by hand.

    python scripts/seed_demo.py

Prints the demo UUIDs and two access tokens (one plain, one TOTP-stepped-up).
Every value is fictional; nothing here touches real member data.
"""

from __future__ import annotations

import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db import session_scope  # noqa: E402
from app.models import ORG_LEVEL, SITE_LEVEL, Organization, Role, Site, User, UserRole, UserSiteMembership  # noqa: E402
from app.security import create_access_token  # noqa: E402


def main() -> int:
    with session_scope() as session:
        org = Organization(name="Demo Member Space Group")
        session.add(org)
        session.flush()

        site = Site(org_id=org.id, code="DEMO-01", name="Demo Riverside Club")
        session.add(site)
        session.flush()

        admin = User(org_id=org.id, email="demo.admin@example-members.test", display_name="Demo Admin")
        hr = User(org_id=org.id, email="demo.hr@example-members.test", display_name="Demo HR")
        staff = User(org_id=org.id, email="demo.staff@example-members.test", display_name="Demo Staff")
        session.add_all([admin, hr, staff])
        session.flush()
        session.add(UserSiteMembership(org_id=org.id, user_id=staff.id, site_id=site.id))

        sys_admin = Role(org_id=org.id, code="sys_admin", name="System administrator", scope=ORG_LEVEL,
                         permissions=["iam.role.assign", "iam.role.read", "iam.sys_admin"], is_system=True)
        hr_admin = Role(org_id=org.id, code="hr_admin", name="HR administrator", scope=ORG_LEVEL,
                        permissions=["iam.role.assign"])
        front_desk = Role(org_id=org.id, code="front_desk", name="Club front desk", scope=SITE_LEVEL,
                          permissions=["site.checkin"])
        session.add_all([sys_admin, hr_admin, front_desk])
        session.flush()

        session.add_all(
            [
                UserRole(org_id=org.id, user_id=admin.id, role_id=sys_admin.id, granted_by=admin.id,
                         granted_at=datetime.now(timezone.utc), reason="bootstrap"),
                UserRole(org_id=org.id, user_id=hr.id, role_id=hr_admin.id, granted_by=admin.id,
                         granted_at=datetime.now(timezone.utc), reason="bootstrap"),
            ]
        )
        session.flush()

        plain = create_access_token(hr.id, org.id, hr.token_version)
        stepped_up = create_access_token(hr.id, org.id, hr.token_version, amr=("pwd", "otp"))
        print(f"org_id={org.id}")
        print(f"site_id={site.id}")
        print(f"admin_id={admin.id}")
        print(f"hr_id={hr.id}")
        print(f"staff_id={staff.id}")
        print(f"hr_token={plain}")
        print(f"hr_token_with_otp={stepped_up}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
