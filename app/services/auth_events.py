"""Append-only audit writes for role grants."""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app.models import AuthEvent

ROLE_GRANTED = "role_granted"
ROLE_REVOKED = "role_revoked"


def record_role_event(
    session: Session,
    *,
    org_id: uuid.UUID,
    event_type: str,
    actor_user_id: uuid.UUID | None,
    subject_user_id: uuid.UUID,
    role_id: uuid.UUID,
    role_code: str,
    site_id: uuid.UUID | None,
    reason: str | None,
    payload: dict | None = None,
) -> AuthEvent:
    event = AuthEvent(
        org_id=org_id,
        event_type=event_type,
        actor_user_id=actor_user_id,
        subject_user_id=subject_user_id,
        role_id=role_id,
        role_code=role_code,
        site_id=site_id,
        reason=reason,
        payload=payload or {},
    )
    session.add(event)
    return event
