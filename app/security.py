"""Access-token minting and verification (HS256 JWT).

Claims:
  sub      subject user id (UUID string)
  org_id   organization id
  tv       users.token_version the token was minted with
  amr      authentication methods, e.g. ["pwd"] or ["pwd", "otp"]
  iat/exp  issued-at / expiry epoch seconds

A token whose tv no longer matches users.token_version is rejected, so a grant or
revocation invalidates every access token the subject already holds.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import jwt

from app.config import load_settings


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    token_version: int
    amr: tuple[str, ...] = field(default_factory=tuple)
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def used_otp(self) -> bool:
        return "otp" in self.amr

    def step_up_age_seconds(self, now: datetime | None = None) -> float:
        now = now or datetime.now(timezone.utc)
        return (now - self.issued_at).total_seconds()


def create_access_token(
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    token_version: int,
    *,
    amr: tuple[str, ...] = ("pwd",),
    issued_at: datetime | None = None,
    ttl_seconds: int | None = None,
    secret: str | None = None,
) -> str:
    settings = load_settings()
    iat = issued_at or datetime.now(timezone.utc)
    ttl = settings.jwt_ttl_seconds if ttl_seconds is None else ttl_seconds
    payload = {
        "sub": str(user_id),
        "org_id": str(org_id),
        "tv": token_version,
        "amr": list(amr),
        "iat": int(iat.timestamp()),
        "exp": int((iat + timedelta(seconds=ttl)).timestamp()),
    }
    return jwt.encode(payload, secret or settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> Principal:
    settings = load_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], options={"verify_aud": False})
    except jwt.ExpiredSignatureError as exc:
        from app.errors import ApiError

        raise ApiError(401, "token_expired", "access token has expired") from exc
    except jwt.PyJWTError as exc:
        from app.errors import ApiError

        raise ApiError(401, "invalid_token", "access token is missing or malformed") from exc

    try:
        user_id = uuid.UUID(str(payload["sub"]))
        org_id = uuid.UUID(str(payload["org_id"]))
        token_version = int(payload["tv"])
        amr = tuple(str(item) for item in payload.get("amr", []))
        issued_at = datetime.fromtimestamp(int(payload["iat"]), tz=timezone.utc)
    except (KeyError, TypeError, ValueError) as exc:
        from app.errors import ApiError

        raise ApiError(401, "invalid_token", "access token is missing or malformed") from exc

    return Principal(
        user_id=user_id,
        org_id=org_id,
        token_version=token_version,
        amr=amr,
        issued_at=issued_at,
    )
