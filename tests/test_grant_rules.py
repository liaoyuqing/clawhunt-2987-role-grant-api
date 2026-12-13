"""Rule coverage for the grant/list/revoke API (rules 1-5 and the audit trail)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import AuthEvent, Role, User, UserRole


def _count_events(db, event_type: str) -> int:
    db.expire_all()
    return len(db.execute(select(AuthEvent.id).where(AuthEvent.event_type == event_type)).all())


def test_site_role_grant_succeeds_and_is_listed(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    resp = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "front_desk", "site_id": str(fx.site_a), "reason": "front desk rotation"},
        headers=headers,
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["role_code"] == "front_desk"
    assert body["scope"] == "site"
    assert body["site_id"] == str(fx.site_a)
    assert body["granted_by"] == str(fx.hr_id)
    assert body["status"] == "active"
    assert resp.headers["X-Token-Version"] == "2"

    listed = api.get(f"/api/iam/users/{fx.alice_id}/roles", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert listed.json()["roles"][0]["role_code"] == "front_desk"


def test_site_role_requires_membership_of_that_club(api, db, fx):
    resp = api.post(
        f"/api/iam/users/{fx.bob_id}/roles",
        json={"role_code": "front_desk", "site_id": str(fx.site_a)},
        headers=fx.headers(db, fx.hr_id),
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["code"] == "site_membership_required"


def test_role_scope_must_match_site_id(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    site_role_without_site = api.post(
        f"/api/iam/users/{fx.alice_id}/roles", json={"role_code": "front_desk"}, headers=headers
    )
    assert site_role_without_site.status_code == 422
    assert site_role_without_site.json()["code"] == "role_scope_mismatch"

    org_role_with_site = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "auditor", "site_id": str(fx.site_a)},
        headers=headers,
    )
    assert org_role_with_site.status_code == 422
    assert org_role_with_site.json()["code"] == "role_scope_mismatch"


def test_duplicate_grant_returns_409_and_is_case_of_single_live_row(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    payload = {"role_code": "auditor", "reason": "audit q4"}
    first = api.post(f"/api/iam/users/{fx.alice_id}/roles", json=payload, headers=headers)
    assert first.status_code == 201, first.text

    second = api.post(f"/api/iam/users/{fx.alice_id}/roles", json=payload, headers=headers)
    assert second.status_code == 409, second.text
    assert second.json()["code"] == "duplicate_grant"

    # A different club is a different grant scope for a site role.
    third = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "front_desk", "site_id": str(fx.site_a)},
        headers=headers,
    )
    assert third.status_code == 201, third.text
    fourth = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "front_desk", "site_id": str(fx.site_a)},
        headers=headers,
    )
    assert fourth.status_code == 409
    assert fourth.json()["code"] == "duplicate_grant"


def test_revoke_then_regrant_is_allowed(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    grant = api.post(f"/api/iam/users/{fx.alice_id}/roles", json={"role_code": "auditor"}, headers=headers)
    grant_id = grant.json()["id"]

    revoked = api.request("DELETE", f"/api/iam/users/{fx.alice_id}/roles/{grant_id}", json={"reason": "left the audit team"}, headers=headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked"
    assert revoked.json()["revoked_by"] == str(fx.hr_id)
    assert revoked.json()["reason"] == "left the audit team"

    again = api.post(f"/api/iam/users/{fx.alice_id}/roles", json={"role_code": "auditor"}, headers=headers)
    assert again.status_code == 201, again.text

    repeat_revoke = api.request("DELETE", f"/api/iam/users/{fx.alice_id}/roles/{grant_id}", headers=headers)
    assert repeat_revoke.status_code == 409
    assert repeat_revoke.json()["code"] == "grant_already_revoked"


def test_revoke_unknown_grant_returns_404(api, db, fx):
    resp = api.request(
        "DELETE", f"/api/iam/users/{fx.alice_id}/roles/{uuid.uuid4()}", headers=fx.headers(db, fx.hr_id)
    )
    assert resp.status_code == 404
    assert resp.json()["code"] == "grant_not_found"


def test_permission_point_is_enforced(api, db, fx):
    # Alice has no grant at all: authentication succeeds, authorisation does not.
    resp = api.get(f"/api/iam/users/{fx.alice_id}/roles", headers=fx.headers(db, fx.alice_id))
    assert resp.status_code == 403
    assert resp.json()["code"] == "permission_denied"

    missing = api.get(f"/api/iam/users/{fx.alice_id}/roles")
    assert missing.status_code == 401
    assert missing.json()["code"] == "missing_token"


def test_cross_org_target_is_not_visible(api, db, fx):
    outsider = db.query(User).filter(User.org_id == fx.other_org_id).one()
    resp = api.post(
        f"/api/iam/users/{outsider.id}/roles",
        json={"role_code": "auditor"},
        headers=fx.headers(db, fx.hr_id),
    )
    assert resp.status_code == 404
    assert resp.json()["code"] == "user_not_found"


def test_unknown_role_returns_404(api, db, fx):
    resp = api.post(
        f"/api/iam/users/{fx.alice_id}/roles", json={"role_code": "nope"}, headers=fx.headers(db, fx.hr_id)
    )
    assert resp.status_code == 404
    assert resp.json()["code"] == "role_not_found"


def test_token_version_bump_invalidates_previous_tokens(api, db, fx):
    old_token = fx.token(db, fx.alice_id)  # tv = 1
    headers = fx.headers(db, fx.hr_id)
    api.post(f"/api/iam/users/{fx.alice_id}/roles", json={"role_code": "auditor"}, headers=headers)

    stale = api.get(f"/api/iam/users/{fx.alice_id}/roles", headers={"Authorization": f"Bearer {old_token}"})
    assert stale.status_code == 401
    assert stale.json()["code"] == "token_revoked"


def test_audit_events_capture_actor_role_site_and_reason(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    grant = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "front_desk", "site_id": str(fx.site_a), "reason": "opening shift"},
        headers=headers,
    )
    assert grant.status_code == 201

    db.expire_all()
    granted = db.query(AuthEvent).filter_by(event_type="role_granted").one()
    assert granted.actor_user_id == fx.hr_id
    assert granted.subject_user_id == fx.alice_id
    assert granted.role_code == "front_desk"
    assert granted.site_id == fx.site_a
    assert granted.reason == "opening shift"
    assert granted.org_id == fx.org_id

    api.request("DELETE", f"/api/iam/users/{fx.alice_id}/roles/{grant.json()['id']}", json={"reason": "shift ended"}, headers=headers)
    db.expire_all()
    revoked = db.query(AuthEvent).filter_by(event_type="role_revoked").one()
    assert revoked.actor_user_id == fx.hr_id
    assert revoked.role_code == "front_desk"
    assert revoked.reason == "shift ended"
    assert revoked.payload["cause"] == "manual"


def test_revoked_grants_are_hidden_unless_requested(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    grant = api.post(f"/api/iam/users/{fx.bob_id}/roles", json={"role_code": "auditor"}, headers=headers)
    api.request("DELETE", f"/api/iam/users/{fx.bob_id}/roles/{grant.json()['id']}", headers=headers)

    default_view = api.get(f"/api/iam/users/{fx.bob_id}/roles", headers=headers)
    assert default_view.json()["count"] == 0

    history = api.get(f"/api/iam/users/{fx.bob_id}/roles?include_revoked=true", headers=headers)
    assert history.json()["count"] == 1
    assert history.json()["roles"][0]["status"] == "revoked"


def test_expires_at_must_be_future_and_timezone_aware(api, db, fx):
    headers = fx.headers(db, fx.hr_id)
    past = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "auditor", "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()},
        headers=headers,
    )
    assert past.status_code == 422
    assert past.json()["code"] == "expires_at_in_past"

    naive = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "auditor", "expires_at": "2030-01-01T00:00:00"},
        headers=headers,
    )
    assert naive.status_code == 422
    assert naive.json()["code"] == "expires_at_timezone_required"

    future = api.post(
        f"/api/iam/users/{fx.alice_id}/roles",
        json={"role_code": "auditor", "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()},
        headers=headers,
    )
    assert future.status_code == 201, future.text
    assert future.json()["expires_at"] is not None


def test_expired_grant_is_lazily_closed_before_a_new_grant(api, db, fx):
    role = db.query(Role).filter_by(org_id=fx.org_id, code="auditor").one()
    expired = UserRole(
        org_id=fx.org_id,
        user_id=fx.alice_id,
        role_id=role.id,
        site_id=None,
        granted_by=fx.admin_id,
        granted_at=datetime.now(timezone.utc) - timedelta(hours=3),
        expires_at=datetime.now(timezone.utc) - timedelta(hours=2),
        reason="old temp grant",
    )
    db.add(expired)
    db.commit()

    resp = api.post(
        f"/api/iam/users/{fx.alice_id}/roles", json={"role_code": "auditor"}, headers=fx.headers(db, fx.hr_id)
    )
    assert resp.status_code == 201, resp.text

    db.expire_all()
    old = db.query(UserRole).filter_by(id=expired.id).one()
    assert old.revoked_at is not None
    causes = [event.payload.get("cause") for event in db.query(AuthEvent).filter_by(event_type="role_revoked").all()]
    assert causes == ["expired"]