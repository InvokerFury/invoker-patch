# ADR-0005: Server-side sessions with Argon2id and CSRF tokens

Status: Accepted (2026-12-20)

## Decision
- Passwords: Argon2id (RFC 9106 second recommended parameters: m=19 MiB, t=2, p=1).
- Browser auth: opaque random session token in an `HttpOnly; Secure; SameSite=Strict`
  cookie named `__Host-invoker_session`, so that no other host of the domain
  can set it (`invoker_session` without `auth.cookie_secure`); only its SHA-256 hash is stored. Idle and absolute expiry.
- CSRF: per-session token returned at login, required in `X-CSRF-Token` on
  state-changing requests made with a cookie.
- API tokens: `ipt_` prefixed random tokens, hash stored, scoped to a user's
  permissions, sent as `Authorization: Bearer`.
- Authorization is enforced in the API for every route; UI checks are cosmetic.

## Consequences
Sessions can be revoked instantly. Requires a DB lookup per request (indexed).
