"""Request/response schemas for the IAM role-grant API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

GrantStatus = Literal["active", "revoked", "expired"]


class RoleGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role_code: str = Field(min_length=1, max_length=64)
    site_id: uuid.UUID | None = None
    expires_at: datetime | None = None
    reason: str | None = Field(default=None, max_length=500)


class RoleRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class RoleGrantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    role_code: str
    role_name: str
    scope: Literal["org", "site"]
    site_id: uuid.UUID | None
    granted_by: uuid.UUID
    granted_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    revoked_by: uuid.UUID | None
    reason: str | None
    status: GrantStatus


class RoleGrantList(BaseModel):
    user_id: uuid.UUID
    count: int
    roles: list[RoleGrantOut]
