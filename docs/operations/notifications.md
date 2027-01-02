# Notifications

Invoker Patch sends alerts to **Telegram**, **email (SMTP)**, **Slack**,
**Microsoft Teams**, **Discord**, **ntfy** and **webhook** channels, opens
tickets in **Jira** and **ServiceNow**, and
keeps every alert in the dashboard. Delivery is built so that an alert is
never silently lost.

## How an alert travels

1. **Event.** The change that causes an alert (a new finding, a failed
   patch, …) writes a row to `alert_events` *in the same database
   transaction* (transactional outbox). If the transaction rolls back, so
   does the alert; if it commits, the alert exists even when every channel
   and the worker are down.
2. **Deduplication.** Each event has a `dedup_key` (for example
   `vuln:<host>:<cve>`). While an event with that key is unresolved, the
   same problem seen again only increments `occurrences`; nothing is sent.
   An unchanged inventory scan therefore never re-notifies.
3. **Routing.** The worker matches new events against the enabled alert
   rules (event kind, minimum severity, host criticality, specific hosts,
   KEV only) and creates one `notification_deliveries` row per channel.
   A channel that is added in the dashboard comes with a rule that sends it
   every alert, see [Every alert without a rule of your own](#every-alert-without-a-rule-of-your-own).
   **Without a rule that matches, an alert is recorded but sent to nobody.**
   A test message needs no rule, so a test that arrives does not prove that
   alerts do. When a rule is added or changed, or a channel is changed, open
   alerts that nobody was told of are compared with the rules again.
   A rule that is muted (`muted_until` in the future) records its
   deliveries as `suppressed`: visible, never sent. During a
   [maintenance period](maintenance.md) of the host, website or device, a
   monitoring alert waits as `held` until the period is over. So does an
   alert that something cannot be reached while what is
   [in front of it](alert-dependencies.md) is down.
4. **Delivery.** Due deliveries are claimed with `FOR UPDATE SKIP LOCKED`
   (several workers can run) and sent. On failure:
   - Network errors, HTTP 5xx and rate limits are retried with exponential
     backoff (`base_backoff_secs` doubling up to `max_backoff_secs`, ±20 %
     jitter; `retry_after` from Telegram and `Retry-After` headers are honoured).
   - Refusals that retrying cannot fix (bad token, bot removed from the
     chat, SMTP permanent errors, credential that cannot be decrypted) go
     straight to the dead-letter state.
   - After `max_attempts` a delivery is dead-lettered.
   A delivery whose worker crashed mid-send is taken again after its lock
   expires. Dead letters stay listed under *Notifications → Deliveries*
   and can be requeued once the channel is fixed
   (`POST /api/v1/notification-deliveries/{id}/retry`).
5. **Escalation.** A rule with `escalate_after_minutes` also notifies its
   escalation channels once, when an event is still open (not acknowledged
   or resolved) after that delay.
6. **Recovery.** When the problem goes away the original event is resolved
   and a recovery event is sent to the channels that were told about the
   problem, if their rule has `notify_recovery`. The same problem appearing
   later is a new event.

## Channel credentials

Bot tokens, passwords, signing keys and the webhook URLs of Slack, Teams and
Discord are **write-only**:

- They are encrypted (XChaCha20-Poly1305) with a master key before they
  are stored; the ciphertext is bound to its channel, so it cannot be
  copied to another channel.
- API responses show only a hint (`••••abcd`); audit records note whether a
  credential was set, kept, replaced or cleared, never its value.
- Send errors are reported without the URL, so a token never appears in
  logs, the dashboard or the audit trail.

The master key is never stored in the database. It comes from the first
of these sources that is set (API and worker must end up with the same key):

1. **Environment**: `INVOKER_SECRETS__MASTER_KEY`
   (`invoker-api generate-key` prints a new one).
2. **OpenBao** (optional): with `[secrets.openbao] enabled = true` the key
   is read from a KV v2 secret (`mount`/`path`, field `field`), using a
   token (`token_file`, e.g. written by OpenBao Agent, or `token`) or
   AppRole (`role_id` plus `secret_id_file` or `secret_id`). If OpenBao is
   enabled but cannot be read, startup fails rather than using another
   key. To store a key there:
   `bao kv put secret/invoker-patch master_key="$(invoker-api generate-key)"`.
3. **Key file** (default, nothing to set up): `secrets.key_file`
   (`/var/lib/invoker/secrets/master.key`). If it does not exist it is
   created on first start with a random key, mode 0600 in a 0700
   directory. Files readable by group or others are refused. In Docker
   Compose it lives in the `secrets` volume shared by API and worker.

Startup logs which source was used, never the key. Back up the key file (or
keep the key in your secret store) with the database: if it is lost,
channel credentials must be entered again. With `key_file = ""` and no
other source, channels that need a credential cannot be saved.

**Rotation.** Set the new key as `INVOKER_SECRETS__MASTER_KEY`, move the old
one to `INVOKER_SECRETS__PREVIOUS_KEYS='["<old key>"]'`, restart, then run
`invoker-api rotate-secrets`. When it reports every credential
re-encrypted, remove the old key.

## Channels

| Kind | Settings | Credential |
|---|---|---|
| `telegram` | `chat_id` (numeric id or `@channel`), optional `message_thread_id` | Bot token from @BotFather |
| `email` | `host`, `port`, `tls` (`tls`, `starttls`, `none`), optional `username`, `from`, `to` (list) | SMTP password (when `username` is set) |
| `slack` | none | Incoming webhook URL (`https://hooks.slack.com/services/...`) |
| `teams` | none | URL of a workflow that posts when a webhook request is received (Workflows app). The older Office 365 connectors were retired by Microsoft |
| `discord` | none | Webhook URL (`https://discord.com/api/webhooks/...`) |
| `ntfy` | `server` (default `https://ntfy.sh`), `topic` | Access token (optional) |
| `webhook` | `url`, `auth` (`none`, `signature`, `bearer`) | Signing key or bearer token |
| `jira` | `url`, `project` (key), `issue_type` (default `Task`), `username` | Jira Cloud: API token of the account in `username` (its email). Data Center: personal access token, without `username` |
| `servicenow` | `url`, `table` (`incident`, `change_request`), optional `username`, optional `assignment_group` (`sys_id`) | Password of `username`, or an API key without it |

Addresses must use https; plain http is accepted only to localhost. Redirects
are not followed. A server with a private CA works when that CA is in the
system trust store of the machines that run the API and the worker.

`tls = "none"` is only accepted for a relay on `localhost`.
`POST /api/v1/notification-channels/{id}/test` sends a test message now, with
the same credential and the same code as alerts, and returns the channel's
answer. `rules` in the answer is the number of alert rules that send to this
channel: with 0, tests arrive but alerts do not.

**Accepted is not received.** The answer that is kept with each message is that
of the service: for email the line of the mail server, such as
`250 2.0.0 Ok: queued as 4F2A`. Whether that server could hand the message to
the mailbox is only known there: search its log for the queue id, and look in
the spam folder.

Content from external data (CVE descriptions, package and host names) is
treated as text: control characters are removed, header injection is
impossible, and markup is escaped or sent as plain text. Mentions such as
`@everyone` or `<!channel>` in such content notify nobody.

### Tickets in Jira and ServiceNow

An alert rule decides what becomes a ticket. Good rules to start with:

- `vulnerability.kev` and `vulnerability.critical`, minimum severity critical.
- `patch.approval_needed`, `patch.failed` and `patch.health_failed`, minimum
  severity info.

What gets one ticket:

- all findings of one alert kind on one host (new CVEs become comments),
- one patch job, from the approval to its result,
- any other single problem.

While the ticket is open, what follows is added as a comment (Jira) or work
note (ServiceNow), also the end of the problem. **People close tickets; Invoker
Patch never does.** A resolved
or closed ticket counts as finished: if the problem returns, a new one is
opened. After a change of the project, new tickets go there. A problem that
ended before its ticket could be opened gets none.
The alert and *Notifications > Deliveries* link to the ticket.

Setting up:

- **Jira Cloud:** use an account that may browse the project, create issues and
  comment. For a token with scopes, the address is
  `https://api.atlassian.com/ex/jira/<cloud id>`; alerts then show the ticket
  number without a link. API tokens expire after a year at most: a failing
  channel shows `HTTP 401`.
- An issue type with more required fields than project, type and summary cannot
  be used. Jira's message names the field.
- **ServiceNow:** the user or API key needs to read, create and update the
  table (for incidents usually the role `itil`), including `correlation_id`.
  Critical alerts get impact 2 and urgency 1.
- *Test* opens a real ticket, which you can close.

A ticket is found again by a label (Jira) or `correlation_id` (ServiceNow) that
starts with `invoker-`. If the answer to a comment is lost, that comment can
appear twice.

### Webhook format

A `webhook` channel receives a JSON `POST` and must answer with a 2xx status:

```json
{
  "version": 1,
  "event_id": 1042,
  "purpose": "alert",
  "severity": "critical",
  "title": "web01: 2 vulnerabilities in CISA KEV",
  "summary": "...",
  "host": "web01",
  "cve_id": null,
  "kev": true,
  "occurrences": 1,
  "link": "https://patch.example.com/hosts/..."
}
```

`purpose` is `alert`, `escalation` or `recovery`. `event_id` is null for a test
message. A message can arrive twice when the answer was lost: use `event_id`
with `purpose` to recognise it. New fields may be added within version 1.

With `auth = "signature"` two headers are added:

- `X-Invoker-Timestamp`: Unix time in seconds.
- `X-Invoker-Signature`: `v1=` and the hex HMAC-SHA256 of
  `<timestamp>.<raw body>`, keyed with the signing key.

Compute the same value over the raw body, compare it in constant time, and refuse
timestamps more than five minutes old.

## Configuration

```toml
[notifications]
enabled = true            # deliver from this worker
public_url = "https://patch.example.com"  # links in messages
max_attempts = 8
base_backoff_secs = 30
max_backoff_secs = 3600
send_timeout_secs = 30
# watchdog_url = "https://hc-ping.com/<your check>"   # see below
```

## Is alerting itself working?

`GET /api/v1/notifications/health` lists what keeps alerts from reaching people.
The dashboard and every page of *Notifications* show the same as a warning
(`unmatched` under *Notifications* only):

| Problem | Meaning |
|---|---|
| `delivery_off` | `notifications.enabled` is off. Shown on those pages only |
| `no_channel`, `no_rule` | Alerts are recorded, but nobody is told |
| `worker_stuck` | A part of the worker (finding problems, sending) has not finished a pass for 5 minutes |
| `late` | Messages are due for more than 15 minutes |
| `channel_failing` | A channel gave up on a message, or has been trying for 15 minutes, and accepted nothing since |
| `unmatched` | An open alert of high or critical severity that no rule sends |

A failing channel also raises the alert `notifications.failing`, which the other
channels of the rules send. Have two channels of different kinds.

**No system can report its own death.** When the server, its database or its
network is down, nobody is told by Invoker Patch. Use one of these:

- `watchdog_url`: the worker calls this address once a minute while problems are
  looked for and messages go out. It stops when the worker or the database is down, a part
  of the worker is stuck, hosts cannot reach the server, messages are overdue, or
  every channel that the alert rules of the operator use fails. Create a
  check for it in a service that runs elsewhere (Healthchecks, Uptime Kuma,
  Dead Man's Snitch, ...) and let that one raise the alarm after about 5
  minutes without a call. Only https, or http to localhost. Nothing but the
  call is sent. Treat the address as a secret.
- `GET /health/alerting` of the worker (`intel.worker_bind`, default
  `127.0.0.1:9091`): 200 while alerting works, 503 with the reason otherwise.
- The [metrics](metrics.md) below with the examples in
  `deploy/monitoring/alerts.yml`.

## An alert did not arrive

Open the alert under *Notifications*: *Way to the channels* shows each step and
where it stopped (`GET /api/v1/alerts/{id}/trace`).

| State | Meaning | What to do |
|---|---|---|
| `generated` | Recorded, not yet compared with the rules | Takes seconds. Longer: check the worker |
| `unmatched` | No rule sent it. The trace says for each rule why | Add or change a rule; an open alert is then sent |
| `queued` | Waits for the worker, or for its next try | |
| `processing` | The worker is asking the service | |
| `retrying` | The service did not take it; the error and the next try are shown | Wait, or correct the channel |
| `held` | A maintenance period, or an outage in front of it | |
| `suppressed` | The rule was muted, or the problem ended first | |
| `delivered` | The service accepted it | Email: see *Accepted is not received* above |
| `dead_letter` | Given up | Correct the channel, then *Queue again* |

When the alert is not in the list at all, it was not raised: see
[host metrics](host-metrics.md#alerts) for the limits, and check that the host is not in maintenance.

On the server (systemd installation; with Docker use `docker compose logs worker`):

```bash
systemctl status invoker-worker
journalctl -u invoker-worker --since -15min | grep -iE "warn|error"
curl -s http://127.0.0.1:9091/health/alerting
curl -s http://127.0.0.1:9091/metrics | grep invoker_notification
# the last messages, without their content
sudo -u postgres psql invoker -c "SELECT d.id, e.kind, c.kind AS channel, d.status, d.attempts, d.last_error
  FROM notification_deliveries d JOIN alert_events e ON e.id = d.event_id
  JOIN notification_channels c ON c.id = d.channel_id ORDER BY d.id DESC LIMIT 20"
# can the server reach the services?
curl -sS -o /dev/null -w '%{http_code}\n' https://api.telegram.org
openssl s_client -connect smtp.example.com:587 -starttls smtp -brief < /dev/null
```

On a host: `systemctl status invoker-agent` and `journalctl -u invoker-agent -n 50`.

## Metrics

| Metric | Meaning |
|---|---|
| `invoker_notifications_sent_total{channel}` | Messages delivered |
| `invoker_notifications_failed_total{channel,status}` | Failed attempts (`failed` = will retry, `dead`) |
| `invoker_notification_deliveries{status}` | Deliveries by status (alert on `dead` > 0) |
| `invoker_notification_latency_seconds{channel}` | Time from when a message was due to when the service accepted it |
| `invoker_notification_oldest_waiting_seconds` | Age of the oldest message that is not sent |
| `invoker_notification_overdue` | Messages due for more than 15 minutes |
| `invoker_notification_channels_failing` | Channels that fail, as above |
| `invoker_notification_last_pass_timestamp_seconds` | When routing and sending last finished a pass |
| `invoker_notification_pass_failures_total` | Passes that ended with an error |
| `invoker_alert_events_routed_total`, `invoker_alert_events_unrouted` | Alerts compared with the rules, and waiting for it |
| `invoker_notification_deliveries_created_total` | Messages the rules made |
| `invoker_alert_scan_last_success_timestamp_seconds{scan}` | When the search for problems last finished without an error |
| `invoker_alert_scan_failures_total{part}` | Parts of the search that failed. The others go on |

## What raises alerts

| Kind | When | Severity | Lifecycle |
|---|---|---|---|
| `vulnerability.kev` | A host has open findings whose CVE is in CISA KEV | critical | Problem |
| `vulnerability.critical` | A host has open findings with critical platform risk | critical | Problem |
| `vulnerability.epss` | A host has open findings with EPSS ≥ `epss_alert_threshold` | high | Problem |
| `vulnerability.sla_overdue` | A host has open findings past their remediation target | highest among them | Problem |
| `host.reboot_required` | A host reports a pending reboot | medium | Problem |
| `host.end_of_life` | The OS release or an installed module stream is past the end of vendor support; one alert per item | high | Problem |
| `host.services_outdated` | Running services still use files that an update replaced; one alert per host | medium | Problem |
| `host.service_failed` | A systemd service is in the `failed` state; one alert per service | high | Problem |
| `host.container_unhealthy` | A Docker container fails its health check or keeps restarting; one alert per container | high | Problem |
| `host.offline` | A host has not been heard of for `offline_alert_minutes`. Time in which the Invoker server itself was away does not count | high | Problem |
| `host.load_high` | The mean load of 15 minutes reaches `load_alert_per_core` for each processor core | medium | Problem |
| `host.cpu_high` | The mean processor use of 15 minutes reaches `cpu_alert_percent` | medium | Problem |
| `host.memory_high` | The mean memory use of 15 minutes reaches `memory_alert_percent` | high | Problem |
| `host.check_failed` | A [service check](service-checks.md) failed twice in a row; one alert per check and host | of the check | Problem |
| `host.disk_full` | A filesystem reaches `disk_alert_percent`; one alert per filesystem | high | Problem |
| `host.disk_filling` | A filesystem is expected to be full within `disk_full_alert_days`; one alert per filesystem. See [host metrics](host-metrics.md#alerts) | medium | Problem |
| `host.swap_high` | The mean use of swap in 15 minutes reaches `swap_alert_percent` | medium | Problem |
| `host.limit_near` | Processes or open files reach `kernel_limit_alert_percent` of what the kernel allows | high | Problem |
| `host.inodes_low` | A filesystem has used `disk_alert_percent` of its inodes | high | Problem |
| `host.disk_slow` | Requests to a disk take `disk_latency_alert_ms` or longer for 15 minutes | medium | Problem |
| `host.disk_read_only` | A filesystem became read-only although `/etc/fstab` does not ask for it | high | Problem |
| `host.interface_down` | A network card that was in use has no link | medium | Problem |
| `host.interface_busy` | A network card uses `interface_alert_percent` of its speed for 15 minutes | medium | Problem |
| `host.interface_errors` | A network card has `interface_errors_alert` errors a second for 15 minutes | medium | Problem |
| `host.clock_off` | The clock of a host differs by `clock_alert_secs` from that of the server | medium | Problem |
| `host.rebooted` | A host was started again | medium, info around patching | Fact |
| `host.accounts_changed` | `/etc/passwd` of a host changed | medium, info around patching | Fact |
| `host.system_changed` | The name or the operating system version of a host changed | info | Fact |
| `external.unavailable` | A website or port under [external checks](external-checks.md) failed twice in a row; one alert per check | of the check | Problem |
| `external.certificate` | A checked certificate ends soon, has ended, is not trusted or cannot be read | of the check | Problem |
| `external.domain` | A checked domain registration ends soon, has ended or is not known to the registry | of the check | Problem |
| `network.device_down` | A [network device](network-devices.md) did not answer over SNMP twice in a row; one alert per device | of the device | Problem |
| `network.port_down` | A watched port of a network device is down or missing | of the device | Problem |
| `network.port_errors` | Many packets on a watched port of a network device have errors | of the device | Problem |
| `security.incident` | Security events opened an [incident](incidents.md), or made an open one more severe; one alert per incident, ends when a person closes it | of the incident | Problem |
| `vulnerability.new` | New findings on a host (since the last scan) | highest among them | Fact |
| `vulnerability.fix_available` | A fix became available for open findings | highest among them | Fact |
| `vulnerability.remediated` | Findings confirmed fixed by a new assessment | highest among them | Fact |
| `patch.approval_needed` | A job is planned and waits for a second person | info | Fact |
| `patch.schedule_missed` | A patch schedule could not create its job (high), or skipped it because the previous job is still open (medium) | medium, high | Fact |
| `patch.started` | A patch job was started | info | Fact |
| `patch.completed` | Every host was patched and verified | info | Fact |
| `patch.failed` | A job failed or completed with failures | high | Fact |
| `patch.cancelled` | A job was cancelled | low | Fact |
| `exception.approval_needed` | Someone asks to [accept a CVE](exceptions.md) | info | Fact |
| `exception.ended` | An accepted CVE counts again: expired, now exploited (critical), or its host or group is gone | medium, critical | Fact |
| `service_restart.approval_needed` | Someone asks to [restart services](service-restarts.md) | info | Fact |
| `service_restart.failed` | A requested restart failed, or the host did not answer | high | Fact |
| `runbook.approval_needed` | Someone asks to run a [runbook](runbooks.md) that changes a host | info | Fact |
| `runbook.failed` | A runbook that changes a host failed, or the host did not answer | high | Fact |
| `audit.forwarding_failed` | The [audit log](audit-forwarding.md) has not reached the syslog server for 5 minutes | high | Fact |
| `notifications.failing` | A channel does not deliver, see [above](#is-alerting-itself-working); one alert per channel | high | Problem |
| `server.clock_off` | The clock of the Invoker server differs by 10 seconds or more from the [time servers](time.md#time-servers-ntp) | high | Problem |
| `report.failed` | A scheduled report could not be sent | high | Fact |
| `patch.health_failed` | A host failed its [health checks](health-checks.md) after patching, or did not come back from the reboot | high | Fact |
| `patch.verification_failed` | A host's packages do not match its approved plan after patching | high | Problem |

`GET /api/v1/alert-kinds` lists them.

**Problems** are kept as one open alert per host and kind, listing the
affected CVEs. The scanner (every minute) compares the current state with
the open alert:

- unchanged: nothing is sent, however often inventories arrive;
- grown (a CVE was added to KEV, a new critical finding): the alert is
  replaced by a new one, which is sent, with the new CVEs named first;
- shrunk: the alert is updated in place, nothing is sent;
- empty: the alert is resolved and a recovery is sent to the channels that
  received it.

A newly enrolled host therefore produces one message per kind, not one per
CVE. A patch job's verification failure stays open until acknowledged.

A failed service reaches the server within a few minutes: the agent compares
the failed services at every heartbeat and sends its inventory early when they
changed, at most every five minutes. Services in
`notifications.ignored_services` (default `getty@*` and `run-*`) raise nothing.
A service that was stopped cleanly is not failed and raises nothing either.

**Facts** are sent once. Vulnerability facts are collected per host over a
time window that trails the clock by two minutes, so findings written by an
assessment still in progress are picked up by the next window instead of
being missed. A fix that happened before alerting was installed is not
announced.

Patch job alerts are written in the same transaction as the job change.
Vulnerability alerts are written in one transaction with the scanner's
watermark, so a crash repeats a window rather than losing it.

## Alert rules

### Every alert without a rule of your own

*Send every alert to this channel* in the form of a channel is on for a new
channel, except Jira and ServiceNow, where each alert would open a ticket. It
makes a rule named *All alerts: …* for all kinds, severities and hosts, with a
message when the problem is over. Alerts that are open and were sent to nobody
go out at once. In the API this is `"all_alerts": true` when a channel is
created or changed; without the field, a channel gets only what rules send.

- It can be muted like any rule. It is deleted with its channel.
- To choose yourself what a channel gets, turn it off there and add a rule.
  While it is on, a narrower rule for the same channel takes nothing away.
- If that rule is narrowed through the API it becomes an ordinary rule
  (`automatic` is then `false`).

### Rules of your own

A rule sends matching alerts to 1–20 channels:

| Field | Meaning |
|---|---|
| `event_kinds` | Kinds to send; empty means all |
| `min_severity` | Lowest severity sent (`info` … `critical`) |
| `criticalities` | Host criticalities (business criticality); empty means any |
| `group_ids`, `environments` | Host groups and environments; empty means any |
| `agent_ids` | Specific hosts; empty means any |
| `enabled` | Off: the rule sends nothing |
| `kev_only` | Vulnerabilities only when they are in CISA KEV. Other kinds are sent if `event_kinds` names them; with `event_kinds` empty the rule sends nothing but KEV vulnerabilities |
| `notify_recovery` | Also send the recovery when a problem ends |
| `escalate_after_minutes` + `escalation_channel_ids` | Still open (not acknowledged or resolved) after this delay: notify these channels too, once |
| `muted_until` | Suppress until then: alerts are recorded (`suppressed` in the history) but not sent. For planned work use a [maintenance period](maintenance.md) |

An alert that matches several rules is sent to each channel once.
Acknowledging an alert (`POST /api/v1/alerts/{id}/acknowledge`) stops its
escalation; it needs `vulnerabilities.triage` or `patches.execute`, so
read-only auditors cannot silence alerts. Every alert, sent or not, is
listed under *Notifications → Alerts* (`GET /api/v1/alerts`).

Resolved alerts and their delivery history are deleted after
`retention.alerts_days` (default 180).

## Dashboard

*Notifications* in the sidebar (with a count of open high and critical
alerts) has these tabs:

- **Alerts**: the feed, updated as alerts open and close, filtered by state and
  severity, with acknowledgement. An open alert shows the way of its messages
  and where they stopped.
- **Channels**: create and edit channels, choose whether they get every alert, send a test
  message, see each channel's last alert, last test and dead letters, and
  whether any rule sends to it. A stored
  credential is shown only as its last four characters; leave the field
  empty when editing to keep it.
- **Alert rules**: create, edit, turn off, mute for 4 hours, unmute and delete rules. Saving a rule compares open
  alerts that nobody was told of with it again. Single hosts (`agent_ids`) are chosen through the API; the form keeps them.
- **Alert limits**: from which figure on a host raises an alert, for all hosts or for a host group. See
  [host metrics](host-metrics.md#settings).
- **Dependencies**: what is reached through what, so that one outage is one message. See
  [alert dependencies](alert-dependencies.md).
- **Delivery history**: every message with its status, attempts, next
  retry, last error and the answer of the service; dead letters can be requeued.
