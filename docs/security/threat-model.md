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
| Poisoned or hostile intelligence feed | HTTPS only with certificate verification; CVE id/date/score validation; control chars stripped and length caps; feed text stored as data only, never executed or templated | `invalid_ids_are_rejected_and_text_is_cleaned`, `kev_sync_tracks_inclusion_removal_and_changes` |
| Feed outage or truncated feed wiping intelligence | Transactional apply; integrity checks (declared count, invalid-row ratio); shrink guard (>10 % drop refused); older EPSS refused; failures keep last-known-good data | `failures_keep_last_known_good_data`, `epss_sync_records_material_moves` |
| Oversized or compressed-bomb feed | Streaming download cap and decompressed-size cap (`intel.max_download_bytes`) | `gzip_is_detected_and_bounded` |
| Stale intelligence shown as current | Per-source freshness; API `current` flag false when any enabled source is stale | `cve_intelligence_endpoints` |
| Missing permission check on a new route | Security suite walks every route in the OpenAPI document (and fails if the router has an undocumented route): anonymous gets 401, a user with no role gets 403, cookie sessions without a valid CSRF token cannot change anything | `apps/api-server/tests/security.rs` |
| Injection or crash through query, path or body | Typed extractors and bound SQL parameters; hostile strings (SQL, path traversal, NUL, bidi, oversized bodies) sent to every route must never give 5xx or database error text | `hostile_input_never_causes_a_server_error`, `oversized_bodies_are_rejected` |
| Credential disclosure through the API | Secrets sealed at rest, never returned by list, get or audit endpoints | `secrets_never_come_back` |
| Metrics scraping by outsiders | Optional bearer token on `/metrics` (`server.metrics_token`), constant-time compare | `metrics_token_is_enforced_when_set` |
| Tampered release artifact or image | Keyless Sigstore signatures, SLSA provenance and SBOM per release; draft release reviewed before publishing | `docs/deployment/releases.md` (verification steps) |
| Loss of signing or sealing keys in a disaster | Backup includes agent PKI and secrets key file, mode 0600, restore refuses foreign paths and overwrites | DR drill in `docs/operations/disaster-recovery.md` |
| Forced weak first password | Temporary passwords set `must_change_password`; API blocks other routes until changed | `user_lifecycle_with_forced_password_change` |

## Known gaps (tracked)
- Rate limiter state is per process; multiple replicas multiply the limit.
- No MFA or OIDC yet.
- `/metrics` is open unless `server.metrics_token` is set; restrict it at the proxy otherwise.
- Request bodies are parsed before the permission check, so a user without the permission can get 400/422
  instead of 403 for a malformed body. Nothing is read or changed; the suite accepts this only for writes.
- Agents have no self-update; upgrade them with your own tooling and verify the signed binary first.
