# Member Space IAM - staff role assignment API

A small FastAPI + SQLAlchemy 2.0 + Alembic service that grants, lists and revokes
staff roles inside one member-space group (organization), with club-level scoping,
step-up protection for the super-admin role, and a five-minute expiry sweeper.

All data in this repository is fictional. No customer name, host, account or
password appears here; every setting is read from environment variables.

## 1. What it does

| Endpoint | Purpose |
| --- | --- |
| `GET /api/iam/users/{user_id}/roles` | List a user's grants (active only by default, `?include_revoked=true` for history) |
| `POST /api/iam/users/{user_id}/roles` | Grant a role, optionally scoped to a club and/or time-limited |
| `DELETE /api/iam/users/{user_id}/roles/{user_role_id}` | Revoke one grant, with an optional reason in the body |

Every endpoint requires a Bearer access token whose subject holds the
`iam.role.assign` permission (checked through the `roles.permissions` JSONB
column of the caller's active grants). The target user is always resolved inside
the caller's own organization, so a foreign user id simply looks absent.

### Data model

```
orgs(id, name, created_at, updated_at, deleted_at)
sites(id, org_id, code, name, ...)
users(id, org_id, email, display_name, token_version, ...)
user_site_memberships(id, org_id, user_id, site_id, ...)
roles(id, org_id, code, name, scope[org|site], permissions jsonb, ...)
user_roles(id, org_id, user_id, role_id, site_id, granted_by, granted_at,
           expires_at, revoked_at, revoked_by, reason, ...)
auth_events(id, org_id, event_type, actor_user_id, subject_user_id, role_code,
            site_id, reason, payload jsonb, created_at)
```

`user_roles` carries a partial unique index over
`(user_id, role_id, COALESCE(site_id, '00000000-...'))` restricted to rows with
`revoked_at IS NULL`, so a live grant cannot be duplicated while revoked and
expired history is preserved. A second index on `(expires_at)` where
`revoked_at IS NULL` keeps the sweep cheap.

## 2. Rules enforced

| # | Rule | Result |
| --- | --- | --- |
| R1 | A `site`-scoped role may only be granted at a club the member already belongs to | `400 site_membership_required`; a site role without `site_id` or an org role with one is `422 role_scope_mismatch` |
| R2 | Nobody may grant or revoke their own roles | `403 self_assignment_forbidden` |
| R3 | Granting `sys_admin` needs a step-up: the caller's token must carry `otp` in `amr` and be at most 300 s old | `401 step_up_required` |
| R4 | The organization must keep at least one live `sys_admin` | `409 last_sys_admin` (the surviving rows are locked `FOR UPDATE` while counting) |
| R5 | The same role may not be granted twice at the same scope while live | `409 duplicate_grant` (also the fallback for a racing insert: the partial index raises `IntegrityError`) |
| R6 | A grant with `expires_at` is closed by the five-minute sweeper | row gets `revoked_at`, an audit event with `payload.cause = "expired"` |
| R7 | Every grant and revoke bumps the target's `users.token_version` | every access token issued for that user before the change returns `401 token_revoked` |
| R8 | Every grant and revoke writes an audit row | `auth_events` with event type `role_granted` / `role_revoked`, actor, role, club, reason |

Additional validation: `expires_at` must carry a timezone (`422
expires_at_timezone_required`) and lie in the future (`422 expires_at_in_past`);
a reason longer than 500 characters is `422 reason_too_long`.

### Error codes

| HTTP | code |
| --- | --- |
| 400 | `site_membership_required` |
| 401 | `missing_token`, `invalid_token`, `token_revoked`, `step_up_required` |
| 403 | `permission_denied`, `self_assignment_forbidden`, `cross_org_forbidden` |
| 404 | `user_not_found`, `role_not_found`, `grant_not_found` |
| 409 | `duplicate_grant`, `last_sys_admin`, `grant_already_revoked` |
| 422 | `role_scope_mismatch`, `expires_at_timezone_required`, `expires_at_in_past`, `reason_too_long` |

Every error body is `{"code": "...", "message": "..."}` (plus `details` when useful).

## 3. Running it

```bash
python -m venv .venv && . .venv/bin/activate       # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
export DATABASE_URL='postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME'
export IAM_JWT_SECRET='at-least-32-random-bytes'
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```bash
curl -s http://127.0.0.1:8000/healthz
curl -s -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:8000/api/iam/users/$USER_ID/roles
```

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | (required) | SQLAlchemy URL, `postgresql+psycopg://...` |
| `IAM_JWT_SECRET` | (required) | HS256 signing key for access tokens |
| `IAM_JWT_TTL_SECONDS` | `3600` | access token lifetime |
| `IAM_STEP_UP_MAX_AGE_SECONDS` | `300` | maximum age of an `otp` step-up |
| `IAM_EXPIRY_SCAN_INTERVAL_SECONDS` | `300` | sweeper cadence |
| `IAM_DB_SCHEMA` | unset | put every table in this schema (used by the tests) |

`scripts/seed_demo.py` inserts one fictional organization, two clubs, four roles
and three users, then prints their ids plus two ready-made tokens. It is for
local demos only; never point it at production data.

## 4. Expiry sweeper

```bash
python -m app.tasks.expiry_scan --once          # one pass, prints a JSON report
python -m app.tasks.expiry_scan --loop          # every IAM_EXPIRY_SCAN_INTERVAL_SECONDS
python -m app.tasks.expiry_scan --loop --interval 60
```

A pass selects live grants with `expires_at <= now()` using
`FOR UPDATE SKIP LOCKED` (so two workers never fight), stamps `revoked_at`,
bumps the target's `token_version` and appends a `role_revoked` audit event with
`payload.cause = "expired"`. Output looks like:

```json
{"event": "expiry_scan", "scanned_at": "...", "revoked": 1,
 "grant_ids": ["..."], "interval_seconds": 300}
```

Expired-but-not-yet-swept grants are also closed lazily: a listing reports them
as `expired`, and a new grant on the same scope closes the stale row first, so
`duplicate_grant` only fires for a genuinely live duplicate.

## 5. Tests

The suite talks to a real PostgreSQL 16 instance. It needs a database where the
role may create and drop schemas:

```bash
export TEST_DATABASE_URL='postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME'
export IAM_JWT_SECRET='local-test-signing-key'
pytest -v
```

Each run creates a throw-away schema, migrates it with Alembic in a subprocess,
runs the tests, then drops the schema. `DATABASE_URL` is accepted instead of
`TEST_DATABASE_URL`; without either the suite skips. Coverage:

`tests/test_acceptance.py` - the four acceptance cases (self assignment, last
super admin, missing step-up, expiry + token invalidation).
`tests/test_grant_rules.py` - scope, membership, duplicates, revoke/regrant,
permission point, cross-org invisibility, audit content, token versioning.
`tests/test_expiry_sweep.py` - sweeper filters, idempotency, token bump, CLI.

## 6. Layout

```
app/            config, db, models, security, schemas, deps, errors, routers, services, tasks
alembic/        env.py and the single initial migration
tests/          conftest (schema-per-run fixtures) and the three test modules
scripts/        seed_demo.py
evidence/       captured command output backing the delivery report
```
