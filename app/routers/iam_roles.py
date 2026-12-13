"""IAM role-grant endpoints (permission point: iam.role.assign)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.deps import get_db, load_target_user, require_permission
from app.schemas import RoleGrantList, RoleGrantOut, RoleGrantRequest, RoleRevokeRequest
from app.security import Principal
from app.services import role_grants as service

router = APIRouter(prefix="/api/iam", tags=["iam"])

assign_permission = require_permission(service.PERMISSION_ASSIGN)


@router.get("/users/{user_id}/roles", response_model=RoleGrantList)
def list_user_roles(
    user_id: uuid.UUID,
    include_revoked: bool = Query(default=False, description="include revoked and expired grants"),
    principal: Principal = Depends(assign_permission),
    session: Session = Depends(get_db),
) -> RoleGrantList:
    target = load_target_user(session, org_id=principal.org_id, user_id=user_id)
    items = service.list_grants_of_user(
        session, org_id=principal.org_id, user_id=target.id, include_revoked=include_revoked
    )
    return RoleGrantList(
        user_id=target.id,
        count=len(items),
        roles=[RoleGrantOut.model_validate(item) for item in items],
    )


@router.post("/users/{user_id}/roles", response_model=RoleGrantOut, status_code=status.HTTP_201_CREATED)
def grant_user_role(
    user_id: uuid.UUID,
    payload: RoleGrantRequest,
    response: Response,
    principal: Principal = Depends(assign_permission),
    session: Session = Depends(get_db),
) -> RoleGrantOut:
    target = load_target_user(session, org_id=principal.org_id, user_id=user_id)
    role = service.grant_role(
        session,
        actor=principal,
        target=target,
        role_code=payload.role_code,
        site_id=payload.site_id,
        expires_at=payload.expires_at,
        reason=payload.reason,
    )
    session.commit()
    grant = service.latest_grant(session, user_id=target.id, role_id=role.id)
    response.headers["X-Token-Version"] = str(target.token_version)
    return RoleGrantOut.model_validate(service.serialize_grant(grant, role))


@router.delete("/users/{user_id}/roles/{user_role_id}", response_model=RoleGrantOut)
def revoke_user_role(
    user_id: uuid.UUID,
    user_role_id: uuid.UUID,
    payload: RoleRevokeRequest | None = None,
    principal: Principal = Depends(assign_permission),
    session: Session = Depends(get_db),
) -> RoleGrantOut:
    target = load_target_user(session, org_id=principal.org_id, user_id=user_id)
    reason = payload.reason if payload is not None else None
    role = service.revoke_role(
        session, actor=principal, target=target, grant_id=user_role_id, reason=reason
    )
    session.commit()
    grant = service.get_grant_by_id(session, grant_id=user_role_id)
    return RoleGrantOut.model_validate(service.serialize_grant(grant, role))
