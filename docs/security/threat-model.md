# Threat model (living document)

## Assets
Administrator accounts, session and API tokens, the audit trail, and
the ability to change packages on every managed server.

## Trust boundaries
1. Browser ↔ API (HTTPS via reverse proxy).
2. API ↔ PostgreSQL.
3. Agent ↔ API (mTLS, signed typed jobs).
4. External intelligence feeds → worker (untrusted data).
5. Worker → AI provider (receives redacted data; its answers are untrusted).
6. Security products and devices → API (webhooks with a token, syslog without proof of the sender; event text is untrusted).

## Threats and controls (implemented)

| Threat | Control | Test |
|---|---|---|
| Password guessing | Argon2id, per-user+IP and per-IP rate limits, generic errors, dummy hash for unknown users | `failed_logins_are_rate_limited_and_audited` |
| Session theft via XSS | HttpOnly cookie, strict CSP without inline script, Leptos escaping | manual header check |
| CSRF | SameSite=Strict + per-session token header on unsafe methods | `login_session_and_csrf` |
| A scan that changes the host or runs foreign code | The job carries only one of two profile names; the agent picks content from a root-owned directory and runs `oscap` without `--remediate` and without remote resources | `requests_and_the_schedule_are_checked`, `benchmark` unit tests, code review rule |
| Credentials in container settings leaving the host | The agent never reads environment, commands or mounts into the report and keeps one label (Compose project) | `keeps_the_state_and_leaves_secrets_on_the_host` |
| Changing containers through the Docker socket | The agent has three fixed GET requests and no job type for Docker, and leaves the socket of a stopped engine alone, because systemd would start it | `only_reads_and_never_wakes_a_stopped_engine` |
| Hostile file uploaded as logo | PNG only, decoded with limits on file size, pixels and memory; the stored file is written again from the pixels, at most 512 KB, and the public answer is cached; SVG refused; changes need `settings.write` and are audited | `branding`, `reporting::logo` unit tests |
| Privilege escalation via role/user admin | Grantor must hold every granted permission; built-in roles immutable; password reset requires superset | `privilege_escalation_is_blocked` |
| User seeing or patching hosts of another team | Users limited to host groups; handlers refuse limited users unless they apply the limit | `limited_users_see_only_their_hosts` and `limited_users_change_only_their_hosts` walk every route |
| Customer seeing or changing data of another customer | The database limits the connection of every request to one customer (row level security with the role `invoker_tenant`); before sign-in it sees none; permissions are checked as before | `customers_never_reach_each_other` asks every route for every id of another customer; `every_table_is_protected_or_shared` fails for a new table without a policy |
| Naming a row of another customer in a valid request (role, channel, group, host) | A policy checks every reference between protected rows when they are written | `customers_cannot_use_each_others_rows` |
| A host of one customer changing what others see, such as the severity of an advisory or the name of a system | What hosts report is stored per customer; the role of requests cannot write the tables that feeds fill | `reports_of_a_host_stay_with_its_customer` |
| Customer changing what all customers share | Branding, proxy, audit forwarding, agent releases, feeds, benchmark schedule and customers themselves need a user of the operator besides the permission | `customers_cannot_use_each_others_rows` |
| Taking over a host by enrolling its machine id at another customer | A host is identified by customer and machine id: the result is a new host there | `customers_cannot_use_each_others_rows` |
| Worker sending one customer's alert, report or ticket to another | Rules, channels, exceptions, schedules and integrations are matched within the customer | `apps/worker/tests/tenants.rs`, `a_report_stays_with_its_customer` |
| External checks used to scan the operator's network, to reach a metadata service or to read an answer | Closed set of typed checks; customers other than the operator reach only public addresses, checked again when connecting; a proxy gets the checked address for ports and certificates; a name that the server does not know is refused; no redirects for websites; of an answer only the status, the certificate or an end date is used; at most 100 checks for each customer, at most one a minute; `hosts.write`, audited. The operator's own users with that permission can learn which internal ports are open | `other_customers_reach_only_public_addresses`, `a_website_works_with_the_right_status`, `an_internal_address_is_refused`, `a_proxy_gets_only_a_checked_address_from_other_customers`, `targets_are_checked_and_brought_into_one_form`, `reading_and_changing_need_their_permissions` |
| A domain registry, or somebody in its place, sends wrong or endless answers | The addresses of registries come only from IANA; RDAP over verified HTTPS, redirects only to public names; size and time limits; only a date is read. WHOIS is not encrypted: a wrong date there can hide or cause an alert, nothing else | `rdap_is_asked_first_and_whois_when_it_has_no_date`, `dates_of_registries_are_read` |
| Customer using a webhook, mail server or integration to reach the operator's network or a cloud metadata service | Only public addresses for customers other than the operator, checked before each request and again when connecting; redirects are not followed | `customers_cannot_reach_the_operators_network`, `every_spelling_of_an_internal_address_is_refused`, `the_client_does_not_connect_to_an_internal_name`, `a_customer_cannot_name_a_server_of_the_internal_network` |
| Several customers on a database that cannot keep them apart | A second customer is refused without the role, and the API does not start when there are several | manual check, see `docs/operations/tenants.md` |
| Access after a customer is paused | Sessions, tokens and login check the customer each time; hosts get no new jobs | `a_paused_customer_is_locked_out_and_gets_no_jobs`, `a_paused_customer_gets_no_jobs_or_messages` |
| Taking over a limited administrator through a password or 2FA reset | These need every permission of the account's roles, also those its limit switches off | `a_limited_administrator_is_protected_like_one` |
| Stored channel credential sent to an attacker's server | It must be entered again when the server, URL or kind of authentication changes | `webhook_channels` |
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
| Made-up or oversized metrics from a compromised host | A host writes only its own rows; values, lengths and counts are checked; one sample per 10 s and none older than a day or ahead of the clock; writes have their own limit on database connections | `samples_are_validated`, `bad_reports_and_questions_are_refused`, `samples_of_an_agent_reach_the_dashboard` |
| Metrics showing hosts of another team | `metrics.read` with the limit to host groups on every route | `limited_users_see_only_their_hosts` |
| A compromised agent inventing full filesystems to flood the notification channels | At most 10 open alerts of a kind per host; a filesystem that disappears ends its alert only after 30 minutes | `one_host_cannot_flood_the_channels` |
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
| Stolen password | Two-factor login (TOTP, RFC 6238): each code works once, wrong codes are limited per user over all addresses, secrets sealed with the master key, recovery codes stored as hashes | `two_factor_login`, `second_factor_guesses_are_limited_over_all_addresses` |
| Forged or replayed single sign-on | Authorization code flow with PKCE, state and nonce sealed in a cookie of the same browser; ID token accepted only with an RS256/ES256 signature of the provider and the right issuer, audience, expiry and nonce | `a_forged_or_foreign_answer_is_refused`, `claims_must_fit_this_login` |
| Taking over a local account by its name at the provider | Never matched by name or email; the owner connects the account with the password | `an_existing_account_is_only_connected_by_its_owner` |
| Forced weak first password | Temporary passwords set `must_change_password`; API blocks other routes until changed | `user_lifecycle_with_forced_password_change` |
| Arbitrary command execution through a patch job | Closed set of typed operations; package and advisory names validated by type; arguments passed without a shell | `agent-protocol` and agent unit tests |
| Forged, replayed or misdirected job | Ed25519 signature pinned at enrollment, addressed to one agent, expiry and replay check | agent job tests |
| One person pushing a harmful patch | Second-person approval, separate `patches.*` and `reboot.authorize` permissions, audit trail | `plan_approve_start_cancel` |
| Transaction differs from what was approved | Digest of the exact plan approved per host; the agent simulates again and refuses a difference | CI dry-run and apply step |
| Risk hidden by accepting a CVE | A second person approves, at most 365 days, ends by itself when the CVE becomes known to be exploited; findings stay visible and are counted separately; audited | `a_second_person_accepts`, `exceptions_apply_and_end` |
| Code, a program or a model goes around the approval | PostgreSQL refuses a job that changes a host without a decision for exactly that host and change; decisions cannot be changed or deleted | `the_database_refuses_jobs_without_a_decision` |
| Policy used to act without control | Only service restarts outside production with low or medium criticality; a limit per 24 hours; a second person approves the policy and every change of it; not with an API token; the strictest policy wins; approval counts only for the version that was reviewed; the times of its window are fixed | `a_policy_approves_only_within_its_limits`, `a_policy_does_not_act_outside_its_window`, `unsafe_policies_are_refused`, `high_risk_is_never_approved_by_a_policy` |
| Service restarts used to stop a host's work | No start or stop operation; the agent restarts only services that its own check finds outdated, refuses those the system depends on, and takes only plain service names; second person approves | `only_outdated_unprotected_services_restart`, `only_plain_service_names`, `a_second_person_restarts_outdated_services` |
| Runbooks used as a remote shell | Closed set of typed steps, each one program with fixed arguments; only a checked service name, a number or a choice from a list comes from the server; signed job; `runbooks.write` is for administrators | `only_known_steps_with_checked_values`, `runbooks_keep_versions_and_only_typed_steps` |
| A restart in a runbook used to install packages, to stop what the system needs, or to hide a sensitive service behind another name | The agent asks systemd for the real name, all names, the type and the state, and refuses protected services, package updates, tasks, aliases and services that are switched off | `only_real_services_are_restarted_by_their_own_name`, `services_the_system_needs_are_protected`, `a_protected_service_stops_the_run` |
| A change of the host hidden in a runbook that "only reads", or changed after its approval | Whether a step changes the host is part of its type; the run keeps the approved steps; PostgreSQL refuses other steps and any step it does not know as reading; policies for restarts apply too | `a_run_reads_at_once_and_changes_only_after_approval`, `a_runbook_is_no_way_around_policies` |
| Secrets in logs that a runbook read | Permission of its own; known forms are replaced before storing, also a key whose beginning was cut off; limited length, cut at a line; not copied into alerts; deleted after 30 days; shown as text; sent to an AI only when the customer turned that on | `lost_runs_are_closed_and_output_is_deleted`, `a_run_reads_at_once_and_changes_only_after_approval`, `a_key_without_its_beginning_is_removed`, `a_long_output_starts_with_a_whole_line`, `what_runbooks_printed_is_shared_only_when_allowed`, `removes_secrets_and_keeps_the_rest` |
| A log line makes the AI repair something for an attacker | It can only name an existing runbook; code checks the name and service; a person sends the form under their own permissions, and a restart needs its approval | `no_tool_changes_anything`, `what_runbooks_printed_is_shared_only_when_allowed` |
| Service checks used to run code, probe the network or read data | Closed set of typed checks on the host's own addresses; only GET, no redirects; of an answer only the status is read and sent; path and host name take no control characters, so they cannot add to the request; `hosts.write`, audited. Whoever has it can make hosts send a GET request to their own ports: a local program that acts on GET without a login is at risk, as it is from every local user | `checks_are_typed_and_stay_on_the_host`, `bad_checks_and_readers_are_refused`, `checks_say_what_is_wrong` |
| A host reporting results for checks or hosts that are not its own | The host comes from its certificate; results are stored only for the checks assigned to it, under the version it was given; lengths and counts are limited | `a_check_reaches_the_host_and_its_result_comes_back`, `only_hosts_in_scope_get_a_check` |
| Events sent for a source or customer by somebody else | A webhook needs its token (256 random bits, stored as a hash, shown once, replaceable, dead at once when the source is off, deleted or its customer paused); the token decides the customer, never the body. Syslog only for the operator and from listed addresses | `what_a_webhook_refuses`, `customers_have_their_own_events`, `syslog_over_udp_and_tcp` |
| Events of one team or customer shown to another | `security_events.read` with the limit to host groups; row level security, also on each partition by its own name | `limited_users_see_only_their_hosts`, `customers_never_reach_each_other`, `customers_have_their_own_events` |
| Hostile text in an event (markup, control characters, a faked address or time) | Stored as data, control characters removed, lengths limited, shown as text only; an address is taken from its place in the message and not from a user name; an impossible time is replaced and marked | `finish_cuts_and_removes_secrets`, `a_user_name_does_not_replace_the_address`, `broken_messages`, `times_and_pages` |
| Secrets inside events | Known forms are removed before storing, also fields named like a secret | `finish_cuts_and_removes_secrets`, `json_fields_named_like_a_secret`, `events_keep_addresses_but_no_secrets` |
| A flood of events, or an expensive search, stops patching and monitoring | Limit for each source and minute, body and batch limits, syslog queue of fixed size, few database connections for writing, four searches at a time of at most 15 seconds, storage by day with a retention. A receiver that fails on a message starts again | `what_a_webhook_refuses`, `searches_take_turns`, `a_receiver_that_fails_starts_again`, `partitions_come_and_go` |
| Text on a host or in an alert makes the AI act for an attacker (prompt injection) | Whatever the model does, it has only a closed list of tools that read; input is checked before use; the person's present permissions, host groups and customer apply to each use; host text is marked as data; the answer is plain text for that person only, so no link or image carries data away; references are given by code and unknown ones marked | `a_model_that_obeys_an_attacker_reaches_nothing`, `a_model_sees_only_what_the_person_may_see`, `taking_a_permission_away_stops_a_run`, `no_tool_changes_anything`, `refuses_what_is_not_listed`, `references_that_lead_nowhere_are_marked`, `only_records_make_a_fact_and_allow_confidence`, `a_diagnosis_starts_from_the_records_of_the_host`, `a_diagnosis_without_history_or_rights_says_so`, `a_diagnosis_sees_what_is_stopped_old_or_cut`, `a_diagnosis_is_about_a_host_that_the_person_may_see` |
| Secrets or data reaching an AI provider | Off by default; only a provider that the customer itself entered; known forms of passwords, tokens, keys, email addresses and card numbers are replaced; the page names the provider before one asks | `ai_is_off_until_it_is_turned_on`, `an_answer_names_records_and_is_audited`, `removes_secrets_and_keeps_the_rest` |
| A stored AI key is read, or sent to another server | Sealed with the master key, never returned or logged; needed again when the kind, address or certificate changes; customers reach public addresses only | `a_key_is_never_shown_and_goes_nowhere_else`, `errors_say_what_to_do_and_hide_the_key`, `a_customer_cannot_use_an_internal_address` |
| AI used to run up costs or to block the platform | Limits per month and minute, counted under a lock before each request; limits for open questions, requests and time of each; a loop of its own in the worker | `limits_hold_for_requests_at_the_same_time`, `a_model_that_never_answers_is_stopped`, `the_next_provider_takes_over` |
| Passwords in process arguments reaching the server | The agent reads names only, never `/proc/<pid>/cmdline` | code review rule |
| Health checks used to run code or probe the network | Only a service name or a port number, checked by the agent on its own addresses; no command, script or other host; at most 20 per group; inside signed jobs | `checks_are_typed`, the health checks part of `groups_environments_and_filters` in `apps/api-server/tests/groups.rs` |
| Audit forwarding turned off, redirected or flooded to hide an action | `settings.write` and `audit.read` only; turning it off or changing the destination is recorded and sent to the receiver in use before; records are queued in the transaction of the action and leave the queue only after sending; TLS certificates are always checked; names with line breaks cannot forge a message | `audit_forwarding_setting`, `the_old_receiver_hears_that_it_was_replaced`, `records_are_delayed_but_not_lost`, `tls_needs_a_trusted_certificate_for_the_host`, `a_name_cannot_forge_a_second_message` |
| Text from outside (host names, CVE descriptions) becomes markup, a mention or a search command in Jira or ServiceNow | Text is sent without the characters that end a plain block; the project key is checked, and searches use a hash; only the error fields of the two APIs are shown, never another answer; a ServiceNow row is used only when its mark is the right one | `text_from_outside_is_not_markup`, `servicenow_opens_one_ticket_and_adds_to_it`, `settings_are_checked`, `jira_opens_one_ticket_and_adds_to_it` |
| A stored Jira or ServiceNow credential is sent to another server | The credential is needed again when the address or the user changes; redirects are not followed | `settings_are_checked`, `answers_are_classified` |
| Proxy setting used to redirect traffic or to read its password | `settings.write` only and audited; HTTPS and agent connections stay verified end to end; the password is encrypted, never returned, and not sent to another address or user; the test asks only for a configured feed; a host's own proxy is set on the host, never by the server | `proxy_setting`, `a_client_follows_the_setting`, `bad_settings_are_refused_without_repeating_a_password` |
| Patch job breaking a host | `allow_removals` opt-in, protected packages and kernels, disk check, canary, failure limit | `protected_packages_and_kernels_cannot_be_removed`, worker rollout tests |
| Malicious agent update | Release signed offline; each agent checks its own trusted keys; downgrade refused; automatic rollback | agent update tests |

## Known gaps (tracked)
- Row level security stops a query that forgets the customer. It does not stop somebody who can run SQL of their own
  on the API's connection, who could switch the role back.
- The worker and the command line tools are not limited to a customer by the database, except for work started for one.
- Customers can learn that a user name or email address is in use in the installation, because both are unique.
- With an outbound proxy, the name in a customer's webhook or website check is looked up by the server and again by the proxy. The proxy has to
  refuse internal destinations itself.
- Live updates tell every signed-in dashboard that something of a kind changed, also when it was another customer's.
  They carry no data.
- Single sign-on does not end sessions here when the provider signs a user out or blocks them. They end at the idle
  or absolute limit; an administrator can disable the account at once.
- Whoever has `hosts.write` can move a host to an environment or group that an automatic policy covers.
  Services with unknown names, such as an own database, count as medium risk outside production. It is audited, and the
  policy still approves only restarts of services that the host reports as outdated.
- Deleting or turning off a strict policy takes one person. An automatic policy that a second person approved before may
  then act.
- The search for secrets in text sent to an AI provider knows common forms only. A password in an unknown form, for example
  as a plain word in an alert, is sent.
- Text on a host can make an AI answer wrong. It cannot reach data or actions, but a person can be misled. The page says
  that answers can be wrong and links the records.
- Syslog has no encryption and no proof of the sender: in the same network, UDP messages can be forged. It is off by
  default and for the operator only.
- Whoever controls a source can send false events or hide real ones in many. Events are claims, and no action follows
  from one.
- Rate limiter state is per process; multiple replicas multiply the limit.
- Two-factor login is optional unless `auth.require_two_factor` is set.
- `/metrics` is open unless `server.metrics_token` is set; restrict it at the proxy otherwise.
- Request bodies are parsed before the permission check, so a user without the permission can get 400/422
  instead of 403 for a malformed body. Nothing is read or changed; the suite accepts this only for writes.
- A server compromise still allows signed, typed patch jobs on every host (updates, installs and removals from the
  repositories each host already trusts, and reboots). It does not allow arbitrary commands or agent binaries.
- The agent's list of protected packages is fixed; other business-critical packages rely on the approver reading the plan.
