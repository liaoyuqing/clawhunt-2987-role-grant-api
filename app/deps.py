"""FastAPI dependencies: bearer token, token_version check, permission check."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Callable

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.errors import ApiError
from app.models import Role, User, UserRole
from app.security import Principal, decode_access_token
from app.services.role_grants import utcnow

_bearer = HTTPBearer(auto_error=False)


def get_db() -> Session:
    yield from get_session()


def get_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_db),
) -> Principal:
    if credentials is None or not credentials.credentials:
        raise ApiError(401, "missing_token", "Authorization: Bearer <access token> is required")
    principal = decode_access_token(credentials.credentials)

    user = session.get(User, principal.user_id)
    if user is None or user.deleted_at is not None or not user.is_active:
        raise ApiError(401, "invalid_token", "token subject is not an active user")
    if user.org_id != principal.org_id:
        raise ApiError(401, "invalid_token", "token organization does not match the subject")
    if int(user.token_version) != principal.token_version:
        raise ApiError(401, "token_revoked", "access token was invalidated by a role change; sign in again")
    return principal


def require_permission(permission: str) -> Callable[..., Principal]:
    def dependency(
        principal: Principal = Depends(get_principal),
        session: Session = Depends(get_db),
    ) -> Principal:
        now = utcnow()
        stmt = (
            select(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                UserRole.user_id == principal.user_id,
                UserRole.revoked_at.is_(None),
                (UserRole.expires_at.is_(None)) | (UserRole.expires_at > now),
                Role.permissions.contains([permission]),
            )
            .limit(1)
        )
        if session.execute(stmt).first() is None:
            raise ApiError(403, "permission_denied", f"operator lacks permission {permission}")
        return principal

    return dependency


def load_target_user(session: Session, *, org_id: uuid.UUID, user_id: uuid.UUID) -> User:
    user = session.get(User, user_id)
    if user is None or user.deleted_at is not None or user.org_id != org_id:
        raise ApiError(404, "user_not_found", "user does not exist in this organization")
    return user
