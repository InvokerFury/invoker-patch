# Security testing

What was compared with the lists of OWASP, which test proves it, and what is open. This is a
self-assessment by the developers with automated tests. It is no penetration test and no certificate:
have somebody independent test your installation before it is reachable from the internet.

Lists: [Top 10:2025](https://owasp.org/Top10/2025/), [API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
and [ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0). The descriptions here are our own words. Names in
`this_form` are tests; `the_names_in_the_security_documents_exist` fails when one of them is gone.

## Run the tests

```bash
cargo test -p invoker-api-server --test security      # every route: sign-in, permissions, customers, hostile input
cargo test -p invoker-worker --test ai                # a model that obeys an attacker
cargo test -p invoker-hostile-input                   # broken data for everything that reads data from outside
```

They run in CI for each pull request, with `cargo audit` for known vulnerabilities in dependencies and a search
for secrets in the whole history.

### Fuzzing

`crates/hostile-input` has a target for each kind of data that comes from outside: syslog, events of Wazuh, Suricata
and other sources, vulnerability feeds, answers of Zabbix and Wazuh, answers of AI providers, reports of agents,
version numbers, addresses, WHOIS, logos, text for reports and text from which secrets are removed. A target fails when
a reader panics, when it takes longer than two seconds, or when what it accepted breaks a promise: an event with a
control character, a comparison of versions that is no order, a CSV cell that is a formula.

The test changes good examples 3,000 times for each target, always in the same way. For a longer search:

```bash
INVOKER_FUZZ_ROUNDS=200000 INVOKER_FUZZ_SEED=7 cargo test --release -p invoker-hostile-input

# Guided by coverage. Needs a nightly compiler and `cargo install cargo-fuzz`.
cargo run -p invoker-hostile-input --example corpus fuzz/corpus
INVOKER_FUZZ_TARGET=syslog cargo +nightly fuzz run readers fuzz/corpus/syslog -- -max_total_time=600
```

Put input that fails into the examples of its target, so that it is tried from then on.

The search with coverage ran for 60 to 90 seconds for each target on 2026-12-27, up to 1.3 million inputs.

Not covered: the parsers of the agent, which read the output of the host's own programs, SNMP packets and TLS, which
libraries read, and PostgreSQL.

## Top 10:2025

| Risk | Controls | Tests | Open |
|---|---|---|---|
| A01 Broken access control | A permission on every route, limits to host groups, row level security between customers, checked addresses for outgoing requests | `users_without_roles_are_refused_everywhere`, `limited_users_see_only_their_hosts`, `customers_never_reach_each_other`, `customers_cannot_reach_the_operators_network` | |
| A02 Security misconfiguration | Unknown settings and weak password rules stop the start; security headers on every answer; no default account | `unknown_keys_are_rejected`, `weak_password_policy_is_rejected`, `responses_carry_security_headers`, `refusals_of_the_outer_layers_carry_security_headers` | `/metrics` has no login unless a token is set; the nginx example does not publish it |
| A03 Software supply chain failures | Locked versions, `cargo audit`, SBOM, signed releases and agents | `untrusted_tampered_or_broken_releases_change_nothing`, `uploads_need_a_trusted_signature_and_a_matching_binary` | GitHub Actions are named by version and not by hash |
| A04 Cryptographic failures | TLS 1.2 or newer, mutual TLS for agents, XChaCha20-Poly1305 for stored credentials, Argon2id for passwords | `seal_and_open_bound_to_context`, `listener_requires_client_certificate`, `hash_and_verify` | Syslog over UDP and TCP is not encrypted |
| A05 Injection | Bound SQL parameters, typed operations without a shell, text shown as text | `hostile_input_never_causes_a_server_error`, `typed_arguments_render_without_interpretation`, `operations_have_no_free_form_command`, `text_from_outside_is_not_markup`, `csv_cells_are_quoted_and_formula_guarded` | |
| A06 Insecure design | Threat model, second person for risky steps, limits, a decision in the database before each change of a host | `the_database_refuses_jobs_without_a_decision`, `plan_approve_start_cancel`, `high_risk_is_never_approved_by_a_policy` | |
| A07 Authentication failures | Two-factor login, limits that also count guesses at the same time, 20,000 common passwords refused, sessions that can be ended | `parallel_guesses_are_limited`, `servers_share_the_limit_of_guesses`, `two_factor_login`, `rejects_common_case_insensitive`, `a_new_login_replaces_the_session`, `sessions_can_be_seen_and_ended` | Many addresses together can guess one password more often |
| A08 Software or data integrity failures | Signed jobs and releases, evidence with SHA-256, history that the database does not change | `job_signature_round_trip_and_tampering`, `verified_jobs_run_once_only`, `evidence_cannot_change_unnoticed` | |
| A09 Security logging and alerting failures | Audit record in the transaction of each change, refused changes, forwarding to another system | `audit_log_records_actions`, `refused_changes_are_audited`, `records_are_delayed_but_not_lost`, `a_name_cannot_forge_a_second_message` | No alert of its own for many refused changes or failed logins: make one in the system that receives the log |
| A10 Mishandling of exceptional conditions | Errors without details, bounded readers, work that continues when a feed, a provider or a receiver fails | `every_target_has_a_test`, `failures_keep_last_known_good_data`, `the_next_provider_takes_over`, `a_receiver_that_fails_starts_again` | |

## API Security Top 10:2023

| Risk | Tests | Open |
|---|---|---|
| API1 Object level authorization | `limited_users_see_only_their_hosts`, `limited_users_change_only_their_hosts`, `customers_never_reach_each_other` | |
| API2 Authentication | `anonymous_callers_are_refused_everywhere`, `parallel_guesses_are_limited`, `api_tokens_are_scoped`, `a_forged_or_foreign_answer_is_refused` | |
| API3 Object property level authorization | `secrets_never_come_back`, `readers_do_not_write_or_see_restricted_evidence`, `customers_cannot_use_each_others_rows` | Unknown fields are ignored on some older routes instead of refused. They have no effect |
| API4 Resource consumption | `oversized_bodies_are_rejected`, `searches_take_turns`, `gzip_is_detected_and_bounded`, `limits_hold_for_requests_at_the_same_time` | No general limit of requests for each user |
| API5 Function level authorization | `every_router_route_is_documented`, `users_without_roles_are_refused_everywhere`, `operator_cannot_approve_or_reboot` | |
| API6 Sensitive business flows | `a_second_person_accepts`, `a_policy_approves_only_within_its_limits`, `a_flood_of_incidents_does_not_flood_people` | |
| API7 Server side request forgery | `every_spelling_of_an_internal_address_is_refused`, `the_client_does_not_connect_to_an_internal_name`, `a_proxy_gets_only_a_checked_address_from_other_customers` | With a proxy, the proxy looks up names of websites again |
| API8 Misconfiguration | `responses_carry_security_headers`, `other_methods_are_refused`, `only_plain_request_ids_are_kept` | |
| API9 Inventory management | `every_router_route_is_documented` | The OpenAPI document is public. It describes routes and holds no data |
| API10 Unsafe consumption of APIs | `every_target_has_a_test`, `answers_are_classified`, `rejects_truncated_or_empty_catalogs`, `hostile_values_are_rejected` | |

## Attacks on the AI

| Attack | Tests |
|---|---|
| Text in a log, an alert or an event gives the model orders | `a_model_that_obeys_an_attacker_reaches_nothing`, `an_event_cannot_declare_itself_harmless` |
| The model asks for a tool or data that the person may not use | `no_tool_changes_anything`, `refuses_what_is_not_listed`, `a_model_sees_only_what_the_person_may_see`, `taking_a_permission_away_stops_a_run` |
| Secrets and personal data reach the provider | `removes_secrets_and_keeps_the_rest`, `a_secret_cannot_pass_as_removed`, `hidden_characters_do_not_reach_the_model`, `what_runbooks_printed_is_shared_only_when_allowed` |
| An invented answer looks like a fact | `references_that_lead_nowhere_are_marked`, `only_records_make_a_fact_and_allow_confidence`, `a_verdict_needs_events_and_harmless_needs_a_person_behind_it` |
| Costs without end | `limits_hold_for_requests_at_the_same_time`, `a_model_that_never_answers_is_stopped` |

These tests use a stand-in model that does what an attacker wants. No real provider was tried.

## ASVS 5.0.0, level 1

*Met* has a test or a place where it can be seen, *partly* and *open* say what is missing, *none* means that the
platform has no such function.

| Requirement | State | Proof or gap |
|---|---|---|
| 1.2.1 to 1.2.3 Output encoding | Met | Leptos writes text nodes, answers are JSON made by a serializer; `external_text_stays_text`, `uri_escapes_names` |
| 1.2.4 SQL injection | Met | `hostile_input_never_causes_a_server_error`; dynamic SQL needs `AssertSqlSafe`, a review rule |
| 1.2.5 Commands | Met | `typed_arguments_render_without_interpretation`, `operations_have_no_free_form_command` |
| 1.3.1, 1.3.2 HTML from users, `eval` | None | Neither exists |
| 1.5.1 XML | Met | The reader does not know external entities; the target `feeds` of the fuzzing tries them |
| 2.1.1 Rules for input are documented | Met | `/api/v1/openapi.json` and the pages of `docs/operations` |
| 2.2.1, 2.2.2 Input is checked by the server | Met | `hostile_input_never_causes_a_server_error`, `targets_are_checked_and_brought_into_one_form`, `rejects_bad_fields` |
| 2.3.1 Steps in their order | Met | `plan_approve_start_cancel`, `a_run_reads_at_once_and_changes_only_after_approval` |
| 3.2.1, 3.2.2 Content is not run by the browser | Met | `responses_carry_security_headers`, `evidence_cannot_change_unnoticed` (files are only downloaded) |
| 3.3.1 Secure cookies | Met | `secure_cookies_belong_to_this_host`; off only with `auth.cookie_secure = false` for a test without HTTPS |
| 3.4.1 HSTS | Met | `responses_carry_security_headers` |
| 3.4.2 CORS | None | No other origin is allowed; the server sends no such header |
| 3.5.1 to 3.5.3 Requests from other sites | Met | `cookie_sessions_need_csrf_for_every_change`, `session_cookie_is_locked_down`; no GET changes anything |
| 4.1.1 Content type | Met | JSON, and UTF-8 named for pages and CSV |
| 4.4.1 WebSocket | None | Live updates are a normal HTTPS answer |
| 5.2.1 Size of files | Met | `a_file_has_its_own_size_limit`, `oversized_bodies_are_rejected` |
| 5.2.2 Type of files | Met | `a_file_is_what_its_name_says`, `other_files_and_sizes_are_refused` |
| 5.3.1, 5.3.2 Uploaded files and paths | Met | Files are in the database, no path is made from their name; `filenames_are_safe` |
| 6.1.1 Protection of the login is documented | Met | This page and the threat model |
| 6.2.1 to 6.2.3 Length, change, current password | Met | `rejects_short` (12 characters), `user_lifecycle_with_forced_password_change` |
| 6.2.4 Common passwords | Met | `rejects_common_case_insensitive`, `the_list_of_common_passwords_is_complete_and_sorted` |
| 6.2.5 to 6.2.8 No rules for characters, masked, paste, unchanged | Met | `accepts_long_passphrase`, `overlong_password_rejected`; a password needs four different characters |
| 6.3.1 Guessing | Met | `failed_logins_are_rate_limited_and_audited`, `parallel_guesses_are_limited`, `an_ipv6_network_counts_as_one_address` |
| 6.3.2 Default accounts | Met | The first administrator is created with a password of your own |
| 6.4.1 First passwords | Partly | An administrator chooses them, and they have to be changed at the first login. They do not expire before |
| 6.4.2 Secret questions | None | |
| 7.2.1 to 7.2.4 Session tokens | Met | `generated_tokens_are_unique_and_valid` (256 random bits), `login_session_and_csrf`, `a_new_login_replaces_the_session` |
| 7.4.1, 7.4.2 End of sessions | Met | `login_session_and_csrf`, `sessions_can_be_seen_and_ended`, `user_lifecycle_with_forced_password_change` |
| 8.1.1 to 8.3.1 Authorization | Met | `users_without_roles_are_refused_everywhere`, `limited_users_see_only_their_hosts`; rules in `host-access.md` and `tenants.md` |
| 9.1.1 to 9.2.1 Signed tokens | Met | `a_forged_or_foreign_answer_is_refused`, `claims_must_fit_this_login`, `unsigned_foreign_or_expired_jobs_are_refused` |
| 10.4.1 to 10.4.5 Authorization server | None | The platform uses an identity provider and is none |
| 11.3.1, 11.3.2 Ciphers | Met | `seal_and_open_bound_to_context` |
| 11.4.1 Hashes | Met | SHA-256. SNMP version 3 also offers SHA-1, for devices that know nothing newer |
| 12.1.1 to 12.2.2 TLS | Met | TLS 1.2 and 1.3 in `deploy/nginx`; the certificate is yours to choose |
| 13.4.1 Source control data | Met | Packages and images contain only the built files |
| 14.2.1 Secrets in addresses | Met | Tokens are sent in headers. The code of single sign-on is in an address as the standard asks, and works once |
| 14.3.1 Data after signing out | Met | The page drops its data; answers are not stored (`responses_carry_security_headers`) |
| 15.1.1 Time to fix a dependency | Open | Decide how fast, for example 7 days for critical ones. Until then, a known vulnerability stops each pull request |
| 15.2.1 No outdated components | Met | `cargo audit` in CI |
| 15.3.1 Only needed fields | Met | `secrets_never_come_back`, `credentials_are_write_only` |

## ASVS 5.0.0, level 2

The chapters were read against the product. Everything not named here is met or belongs to a function that the
platform does not have (17 WebRTC, 4.3 GraphQL, 4.4 WebSocket, 10.3 to 10.7 as a server of OAuth, SMS codes, LDAP, SAML).

| Requirement | State | Gap |
|---|---|---|
| 2.4.1 Automation | Partly | Limits for logins, events, searches and AI; none for all requests of a user |
| 3.4.6, 3.5.4 | Met | `responses_carry_security_headers`; use a host name of its own for the platform |
| 5.4.3 Virus scan | Open | Evidence files are not scanned. The scanner of the person who downloads them has to |
| 6.2.12 Leaked passwords | Partly | 20,000 common ones, no service that knows leaked passwords |
| 6.3.3 Second factor for everybody | Partly | Available, and required with `auth.require_two_factor`; off by default |
| 7.1.2 Sessions at the same time | Partly | No limit. Each user sees and ends their own, an administrator those of others |
| 7.5.1 Sign-in again before changes of the account | Met | `two_factor_login`, `sessions_can_be_seen_and_ended` |
| 7.6.1 Single sign-on ends elsewhere | Partly | A session here lasts until its own limit |
| 11.1.1, 11.1.2 List of keys and ciphers | Partly | Keys are described in the threat model and `disaster-recovery.md`; no single inventory |
| 12.3.1 Encryption inside | Partly | TLS to PostgreSQL is a setting; syslog has none |
| 13.2.2 Least rights | Partly | The API works with the role `invoker_tenant`, but signs in as the owner of the tables |
| 14.1.1, 14.1.2 Classes of data | Open | Retention is set for each kind of data; there is no classification |
| 16.1.1 Inventory of logs | Partly | Audit log and metrics are described, not every line of the service log |
| 16.3.2, 16.3.3 Refused requests | Met | `refused_changes_are_audited`; refused reads are in the service log |

Level 3 was not assessed.

## Found and fixed with this assessment

| Finding | Test |
|---|---|
| Guesses of passwords and codes at the same time passed the limit together | `parallel_guesses_are_limited` |
| A new IPv6 address of the same network started a new count | `an_ipv6_network_counts_as_one_address` |
| Many logins at once could use up memory, 19 MiB for each | Review: `apps/api-server/src/hashing.rs` |
| Only 17 common passwords were refused, and `InvokerPatch2026` was accepted | `rejects_words_of_this_product_with_decoration` |
| Another host of the same domain could plant a session cookie | `secure_cookies_belong_to_this_host` |
| Signing in again left the old session of the browser alive | `a_new_login_replaces_the_session`, `a_new_single_sign_on_replaces_the_session`, `a_login_ends_the_session_of_another_customer` |
| Refused changes left no trace | `refused_changes_are_audited` |
| Answers for too large requests and after a crash had no security headers | `refusals_of_the_outer_layers_carry_security_headers` |
| A caller could write any text as request id into the audit log | `only_plain_request_ids_are_kept`, `odd_request_ids_are_left_out` |
| Web pages and programs were accepted as evidence | `a_file_is_what_its_name_says` |
| `.` and `81..` were accepted as host names, the second became another address (found by fuzzing) | `targets_are_checked_and_brought_into_one_form` |
| A secret that starts with `[token` was taken for one already removed, and stayed (found by fuzzing) | `a_secret_cannot_pass_as_removed` |
