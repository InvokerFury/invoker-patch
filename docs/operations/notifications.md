# Notifications

Invoker Patch sends alerts to **Telegram** and **SMTP email** channels and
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
   A rule that is muted (`muted_until` in the future) records its
   deliveries as `suppressed`: visible, never sent.
4. **Delivery.** Due deliveries are claimed with `FOR UPDATE SKIP LOCKED`
   (several workers can run) and sent. On failure:
   - Network errors, HTTP 5xx and rate limits are retried with exponential
     backoff (`base_backoff_secs` doubling up to `max_backoff_secs`, ±20 %
     jitter; Telegram's `retry_after` is honoured).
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

Telegram bot tokens and SMTP passwords are **write-only**:

- They are encrypted (XChaCha20-Poly1305) with a master key before they
  are stored; the ciphertext is bound to its channel, so it cannot be
  copied to another channel.
- API responses show only a hint (`••••abcd`); audit records note whether a
  credential was set, kept, replaced or cleared, never its value.
- Send errors are reported without the URL, so a token never appears in
  logs, the dashboard or the audit trail.

The master key comes from the environment, never from the database:

```sh
invoker-api generate-key            # prints a new key
export INVOKER_SECRETS__MASTER_KEY=…  # API and worker need the same key
```

Keep it in your secret store (OpenBao/Vault, systemd credentials,
Docker secrets). Without it, channels that need a credential cannot be
saved, and if it is lost, channel credentials must be entered again.

**Rotation.** Set the new key as `INVOKER_SECRETS__MASTER_KEY`, move the old
one to `INVOKER_SECRETS__PREVIOUS_KEYS='["<old key>"]'`, restart, then run
`invoker-api rotate-secrets`. When it reports every credential
re-encrypted, remove the old key.

## Channels

| Kind | Settings | Credential |
|---|---|---|
| `telegram` | `chat_id` (numeric id or `@channel`), optional `message_thread_id` | Bot token from @BotFather |
| `email` | `host`, `port`, `tls` (`tls`, `starttls`, `none`), optional `username`, `from`, `to` (list) | SMTP password (when `username` is set) |

`tls = "none"` is only accepted for a relay on `localhost`.
`POST /api/v1/notification-channels/{id}/test` sends a test message now and
returns the channel's answer.

Content from external data (CVE descriptions, package and host names) is
treated as text: control characters are removed, header injection is
impossible, and Telegram markup is escaped.

## Configuration

```toml
[notifications]
enabled = true            # deliver from this worker
public_url = "https://patch.example.com"  # links in messages
max_attempts = 8
base_backoff_secs = 30
max_backoff_secs = 3600
send_timeout_secs = 30
```

## Metrics

| Metric | Meaning |
|---|---|
| `invoker_notifications_sent_total{channel}` | Messages delivered |
| `invoker_notifications_failed_total{channel,status}` | Failed attempts (`failed` = will retry, `dead`) |
| `invoker_notification_deliveries{status}` | Deliveries by status (alert on `dead` > 0) |
