"""Business rules for granting, listing and revoking roles.

Rules implemented here (mirrored in README):
 1. site-scoped roles may only be granted for a club the employee belongs to
 2. nobody may grant or revoke their own roles (403 self_assignment_forbidden)
 3. granting sys_admin needs a TOTP step-up no older than IAM_STEP_UP_MAX_AGE_SECONDS
 4. the organization must keep at least one active sys_admin (409 last_sys_admin)
 5. one live grant per (user, role, site) (409 duplicate_grant)
 6. grants with expires_at are revoked by the 5-minute sweeper (and lazily on write paths)
 7. every grant/revocation bumps users.token_version and appends an auth_events row
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import load_settings
from app.errors import ApiError
from app.models import ORG_LEVEL, SITE_LEVEL, Role, User, UserRole, UserSiteMembership
from app.security import Principal
from app.services.auth_events import ROLE_GRANTED, ROLE_REVOKED, record_role_event

PERMISSION_ASSIGN = "iam.role.assign"
SYS_ADMIN_ROLE = "sys_admin"
MAX_REASON_LENGTH = 500


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _bump_token_version(session: Session, user: User) -> None:
    session.execute(update(User).where(User.id == user.id).values(token_version=User.token_version + 1))
    session.refresh(user, attribute_names=["token_version"])


def grant_status(grant: UserRole, now: datetime | None = None) -> str:
    now = now or utcnow()
    if grant.revoked_at is not None:
        return "revoked"
    if grant.expires_at is not None and grant.expires_at <= now:
        return "expired"
    return "active"


def _serialize(grant: UserRole, role: Role, now: datetime) -> dict[str, object]:
    return {
        "id": grant.id,
        "user_id": grant.user_id,
        "role_code": role.code,
        "role_name": role.name,
        "scope": role.scope,
        "site_id": grant.site_id,
        "granted_by": grant.granted_by,
        "granted_at": grant.granted_at,
        "expires_at": grant.expires_at,
        "revoked_at": grant.revoked_at,
        "revoked_by": grant.revoked_by,
        "reason": grant.reason,
        "status": grant_status(grant, now),
    }


# --------------------------------------------------------------------------- reads


def list_grants_of_user(
    session: Session, *, org_id: uuid.UUID, user_id: uuid.UUID, include_revoked: bool = False
) -> list[dict[str, object]]:
    now = utcnow()
    stmt = (
        select(UserRole, Role)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.org_id == org_id, UserRole.user_id == user_id)
        .order_by(UserRole.granted_at.desc())
    )
    rows = session.execute(stmt).all()
    items: list[dict[str, object]] = []
    for grant, role in rows:
        item = _serialize(grant, role, now)
        if item["status"] == "active" or include_revoked:
            items.append(item)
    return items


def serialize_grant(grant: UserRole, role: Role, now: datetime | None = None) -> dict[str, object]:
    """Public helper so the router can render a grant after committing."""
    return _serialize(grant, role, now or utcnow())


def latest_grant(session: Session, *, user_id: uuid.UUID, role_id: uuid.UUID) -> UserRole:
    grant = session.execute(
        select(UserRole)
        .where(UserRole.user_id == user_id, UserRole.role_id == role_id, UserRole.revoked_at.is_(None))
        .order_by(UserRole.granted_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if grant is None:
        raise ApiError(404, "grant_not_found", "role grant does not exist for this user")
    return grant


def get_grant_by_id(session: Session, *, grant_id: uuid.UUID) -> UserRole:
    grant = session.get(UserRole, grant_id)
    if grant is None:
        raise ApiError(404, "grant_not_found", "role grant does not exist for this user")
    return grant


def get_grant_for_user(
    session: Session, *, org_id: uuid.UUID, user_id: uuid.UUID, grant_id: uuid.UUID
) -> tuple[UserRole, Role]:
    row = session.execute(
        select(UserRole, Role)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.id == grant_id, UserRole.user_id == user_id, UserRole.org_id == org_id)
    ).first()
    if row is None:
        raise ApiError(404, "grant_not_found", "role grant does not exist for this user")
    return row[0], row[1]


# --------------------------------------------------------------------------- writes


def revoke_expired_grants(
    session: Session,
    *,
    now: datetime | None = None,
    org_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    limit: int = 500,
) -> list[UserRole]:
    """Revoke every grant whose expires_at has passed. Returns the revoked rows.

    FOR UPDATE SKIP LOCKED keeps the 5-minute sweeper and a concurrent request
    from revoking the same row twice.
    """
    now = now or utcnow()
    stmt = (
        select(UserRole)
        .where(UserRole.revoked_at.is_(None), UserRole.expires_at.is_not(None), UserRole.expires_at <= now)
        .with_for_update(skip_locked=True)
        .limit(limit)
    )
    if org_id is not None:
        stmt = stmt.where(UserRole.org_id == org_id)
    if user_id is not None:
        stmt = stmt.where(UserRole.user_id == user_id)

    expired = list(session.execute(stmt).scalars())
    for grant in expired:
        role = session.get(Role, grant.role_id)
        grant.revoked_at = now
        grant.revoked_by = actor_user_id
        subject = session.get(User, grant.user_id)
        if subject is not None:
            _bump_token_version(session, subject)
        record_role_event(
            session,
            org_id=grant.org_id,
            event_type=ROLE_REVOKED,
            actor_user_id=actor_user_id,
            subject_user_id=grant.user_id,
            role_id=grant.role_id,
            role_code=role.code if role else "",
            site_id=grant.site_id,
            reason=grant.reason,
            payload={
                "cause": "expired",
                "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
            },
        )
    session.flush()
    return expired


def grant_role(
    session: Session,
    *,
    actor: Principal,
    target: User,
    role_code: str,
    site_id: uuid.UUID | None,
    expires_at: datetime | None,
    reason: str | None,
) -> Role:
    now = utcnow()

    if target.org_id != actor.org_id:
        raise ApiError(403, "cross_org_forbidden", "target user belongs to another organization")
    if target.id == actor.user_id:
        raise ApiError(403, "self_assignment_forbidden", "you cannot grant a role to yourself")
    if reason is not None and len(reason) > MAX_REASON_LENGTH:
        raise ApiError(422, "reason_too_long", "reason must be at most 500 characters")

    role = session.execute(
        select(Role).where(Role.org_id == actor.org_id, Role.code == role_code, Role.deleted_at.is_(None))
    ).scalar_one_or_none()
    if role is None:
        raise ApiError(404, "role_not_found", "role is not defined for this organization")

    if role.scope == SITE_LEVEL and site_id is None:
        raise ApiError(422, "role_scope_mismatch", "site-scoped roles require site_id")
    if role.scope == ORG_LEVEL and site_id is not None:
        raise ApiError(422, "role_scope_mismatch", "org-scoped roles must not carry site_id")

    if role_code == SYS_ADMIN_ROLE:
        settings = load_settings()
        age = actor.step_up_age_seconds(now)
        if not actor.used_otp or age > settings.step_up_max_age_seconds:
            raise ApiError(
                401,
                "step_up_required",
                "granting sys_admin requires a TOTP verification within the last 5 minutes",
                step_up_max_age_seconds=settings.step_up_max_age_seconds,
            )

    if role.scope == SITE_LEVEL:
        member = session.execute(
            select(UserSiteMembership.id).where(
                UserSiteMembership.user_id == target.id,
                UserSiteMembership.site_id == site_id,
                UserSiteMembership.org_id == actor.org_id,
            )
        ).first()
        if member is None:
            raise ApiError(400, "site_membership_required", "target user is not attached to this club")

    if expires_at is not None:
        if expires_at.tzinfo is None:
            raise ApiError(422, "expires_at_timezone_required", "expires_at must carry a timezone offset")
        if expires_at <= now:
            raise ApiError(422, "expires_at_in_past", "expires_at must be in the future")

    # Lazy sweep so an expired grant never blocks a fresh grant via the unique index.
    revoke_expired_grants(session, now=now, org_id=actor.org_id, user_id=target.id)

    duplicate = session.execute(
        select(UserRole.id).where(
            UserRole.user_id == target.id,
            UserRole.role_id == role.id,
            UserRole.revoked_at.is_(None),
            UserRole.site_id.is_(None) if site_id is None else UserRole.site_id == site_id,
        )
    ).first()
    if duplicate is not None:
        raise ApiError(409, "duplicate_grant", "this role is already granted to the user for that club")

    grant = UserRole(
        org_id=actor.org_id,
        user_id=target.id,
        role_id=role.id,
        site_id=site_id,
        granted_by=actor.user_id,
        granted_at=now,
        expires_at=expires_at,
        reason=reason,
    )
    session.add(grant)
    _bump_token_version(session, target)
    record_role_event(
        session,
        org_id=actor.org_id,
        event_type=ROLE_GRANTED,
        actor_user_id=actor.user_id,
        subject_user_id=target.id,
        role_id=role.id,
        role_code=role.code,
        site_id=site_id,
        reason=reason,
        payload={"expires_at": expires_at.isoformat() if expires_at else None},
    )
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise ApiError(409, "duplicate_grant", "this role is already granted to the user for that club") from exc
    return role


def revoke_role(
    session: Session,
    *,
    actor: Principal,
    target: User,
    grant_id: uuid.UUID,
    reason: str | None,
) -> Role:
    now = utcnow()
    if target.org_id != actor.org_id:
        raise ApiError(403, "cross_org_forbidden", "target user belongs to another organization")
    if target.id == actor.user_id:
        raise ApiError(403, "self_assignment_forbidden", "you cannot revoke your own roles")
    if reason is not None and len(reason) > MAX_REASON_LENGTH:
        raise ApiError(422, "reason_too_long", "reason must be at most 500 characters")

    grant, role = get_grant_for_user(session, org_id=actor.org_id, user_id=target.id, grant_id=grant_id)

    if grant.revoked_at is not None:
        raise ApiError(409, "grant_already_revoked", "role grant was already revoked")

    if role.code == SYS_ADMIN_ROLE:
        # Lock every active sys_admin row of the org so two concurrent revocations
        # cannot both observe "2 admins" and drop the group to zero.
        locked = session.execute(
            select(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                UserRole.org_id == actor.org_id,
                Role.code == SYS_ADMIN_ROLE,
                UserRole.revoked_at.is_(None),
                (UserRole.expires_at.is_(None)) | (UserRole.expires_at > now),
            )
            .with_for_update()
        ).all()
        if len(locked) <= 1:
            raise ApiError(409, "last_sys_admin", "the organization must keep at least one active sys_admin")

    grant.revoked_at = now
    grant.revoked_by = actor.user_id
    if reason is not None:
        grant.reason = reason
    _bump_token_version(session, target)
    record_role_event(
        session,
        org_id=actor.org_id,
        event_type=ROLE_REVOKED,
        actor_user_id=actor.user_id,
        subject_user_id=target.id,
        role_id=role.id,
        role_code=role.code,
        site_id=grant.site_id,
        reason=reason,
        payload={"cause": "manual", "grant_id": str(grant.id)},
    )
    session.flush()
    return role