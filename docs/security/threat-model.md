# Threat model (Sprint 1 scope, living document)

## Assets
Administrator accounts, session and API tokens, the audit trail, and (from Sprint 2)
the ability to change packages on every managed server.

## Trust boundaries
1. Browser ↔ API (HTTPS via reverse proxy).
2. API ↔ PostgreSQL.
3. Agent ↔ API (Sprint 2: mTLS, signed typed jobs).
4. External intelligence feeds → worker (Sprint 4: untrusted data).

## Threats and controls (implemented)

| Threat | Control | Test |
|---|---|---|
| Password guessing | Argon2id, per-user+IP and per-IP rate limits, generic errors, dummy hash for unknown users | `failed_logins_are_rate_limited_and_audited` |
| Session theft via XSS | HttpOnly cookie, strict CSP without inline script, Leptos escaping | manual header check |
| CSRF | SameSite=Strict + per-session token header on unsafe methods | `login_session_and_csrf` |
| Privilege escalation via role/user admin | Grantor must hold every granted permission; built-in roles immutable; password reset requires superset | `privilege_escalation_is_blocked` |
| Lock-out of all admins | Last active administrator cannot be demoted or deactivated | `last_administrator_is_protected` |
| Token over-reach | Token scope ∩ owner's current permissions; tokens cannot mint tokens | `api_tokens_are_scoped` |
| Repudiation | Audit row written in the same transaction; UPDATE blocked by trigger | `audit_log_records_actions` |
| SQL injection | Bind parameters only; sqlx 0.9 `SqlSafeStr` gate on dynamic SQL | code review rule |
| Secret leakage in logs | DB URL redacted in Debug; Authorization/Cookie marked sensitive; token Debug hides plaintext | unit tests |
| Stolen enrollment token | Hashed at rest, limited uses, expiry (≤30 days), revocable, IP rate limit on enrollment, audited | `enrollment_heartbeat_inventory_and_revocation`, `enrollment_rejects_bad_input` |
| Agent impersonation | mTLS with per-agent cert from internal CA; identity taken from server-set SAN, CSR subject ignored | `listener_requires_client_certificate` |
| Compromised or decommissioned agent | Revocation checked in DB on every request | `enrollment_heartbeat_inventory_and_revocation` |
| Replay of agent requests | ±300 s timestamp + per-agent nonce cache | same test (replayed nonce → 403) |
| Malicious inventory payload | Size limits, control-char rejection, decompressed body limit (32 MiB), typed parsing | `agent-protocol` unit tests |
| Forced weak first password | Temporary passwords set `must_change_password`; API blocks other routes until changed | `user_lifecycle_with_forced_password_change` |

## Known gaps (tracked)
- Rate limiter state is per process; multiple replicas multiply the limit.
- No MFA or OIDC yet.
- `/metrics` is unauthenticated; restrict at the proxy.
- Container image and release artifacts are not yet signed (Sprint 10).
