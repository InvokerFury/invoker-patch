# Security events

> The dashboard has no pages for this any more: the focus is on monitoring. The API below,
> the collection and the stored data stay. Where this page names a page or a button, use the API.

Security products, firewalls and servers report what they see. Invoker SOC AI
collects these events, brings them into one form and makes them searchable. Severe ones
open [incidents](incidents.md), which raise alerts; the others only wait to be searched.
Find events with `GET /api/v1/soc/events`.

## Connect a source

| Source | How | Notes |
|---|---|---|
| Wazuh | [Integration](integrations.md#wazuh) with the indexer | Alerts from `min_rule_level` on are read with every poll and appear here by themselves |
| Wazuh, pushed | Webhook, format *Wazuh alerts* | For an integration script of the Wazuh manager that sends the alert as JSON |
| Suricata | Webhook, format *Suricata EVE* | Send `eve.json` with a log shipper. Only alerts are stored; flows and DNS records are ignored |
| Firewalls, switches, rsyslog, journald | Syslog | Operator of the installation only. FortiGate and other `key=value` messages, SSH logins, `sudo` and auditd are understood; other messages are stored with their text |
| Anything else | Webhook, format *JSON* | Own field names or those of the Elastic Common Schema, as Vector, Fluent Bit and Logstash can write them |

Not tried with real products yet: the parsers were written from the documented
formats and tested with sample messages. Zeek, Cloudflare and SafeLine have no parser
of their own; use a webhook with JSON.

### Webhook

1. Open *Event sources → Add source*, enter a name and choose the format.
2. Copy the token. It is shown once.
3. Run the command on the page to try it. The source changes to *Receiving*.

```
POST /api/v1/soc/ingest
Authorization: Bearer ipv_…

{"title": "Login refused", "severity": "high", "category": "authentication",
 "time": "2026-12-26T03:04:05Z", "host": "web-1", "source_ip": "203.0.113.9", "username": "root"}
```

The body is one event, a list, or one event on each line, at most 1000 in one request.
The answer counts what was stored, was there already, was refused and was ignored.
Status 429 says after how many seconds to send again. A request can be repeated: an
event that is already there is skipped. This needs an `id` or a `time` in the event;
without both, an event that is sent twice is stored twice.

| Field | Meaning |
|---|---|
| `title` (or `message`) | Required |
| `time` | RFC 3339 or seconds since 1970 |
| `id` | Of the event at its source. Recognises repeats. Only a hash of it is stored; do not use card numbers |
| `severity` | `info`, `low`, `medium`, `high`, `critical`, or 0 to 100. `info` when omitted. From `high` on it opens an [incident](incidents.md), unless the source says otherwise |
| `category` | `authentication`, `privilege`, `network`, `web`, `malware`, `file`, `process`, `configuration`, `system`, `other` |
| `outcome` | `success`, `failure`, `allowed`, `blocked` |
| `host`, `username`, `source_ip`, `source_port`, `destination_ip`, `destination_port` | Who and where |
| `rule_id`, `techniques`, `confidence`, `correlation_id` | Rule of the source, MITRE ATT&CK techniques such as `T1110.001`, 0 to 100, what belongs together |

### Syslog

It is off until the operator opens a port in the configuration of the API:

```toml
[security_events]
syslog_udp_bind = "10.0.0.2:5514"
syslog_tcp_bind = "10.0.0.2:5514"
```

Restart the API, then add a source of the kind *Syslog* with the addresses or networks
that send, and the time zone of devices that do not name one. Messages from other
addresses are dropped, with a line in the log of the API. RFC 5424 and RFC 3164 are
understood, over TCP with a length or one message on each line. A message is read up to
16 KB.

- **Syslog has no encryption and no proof of the sender.** Use it inside a trusted
  network and limit the port in the firewall. Over UDP anyone in that network can
  pretend to be the firewall. For other networks, send to an own rsyslog or Vector,
  and from there to a webhook over HTTPS.
- **Docker**: publish the port of the `api` service yourself. Docker can replace the
  address of the sender with its own; then all senders look the same. Use a webhook or
  the network mode `host` in that case.
- Ports below 1024, such as 514, need a rule in the firewall that redirects them.

## States of a source

| State | Meaning |
|---|---|
| Waiting for the first event | Nothing arrived since it was added |
| Receiving | An event arrived within the last day |
| Nothing for a day | It was quiet, or the sender stopped. Invoker cannot tell which |
| Refused events in the last hour | The reason is shown below the state |
| Syslog is off on this server | No port is open |

*Repeated* counts events that were there already, *Refused* those that could not be read
or were over the limit.

## Search

Everything given has to match. The period is the last 24 hours unless you choose
another. *Details* shows all fields and the original, with a button next to each value
that searches for the same address, user, rule or technique. A search that takes longer
than 15 seconds is ended: choose a shorter period or add a filter. Four searches run at
the same time; others wait up to five seconds and are then asked to try again.

- **Host**: an event belongs to an enrolled host when exactly one has the name in the
  event, with or without its domain. Others keep the name as text.
- **Time**: the time of the source. If it gave none, or one that is more than seven days
  old or in the future, the time of arrival is used and the details say so.
- **What is written in an event is a claim**, made by its source or by whoever caused it.
  It is shown as text only.

## Limits and retention

| Setting | Default | |
|---|---|---|
| `security_events.max_events_per_minute` | 6000 | For each source |
| `retention.security_events_days` | 30 | At least 7; 0 keeps them. Whole days are dropped |

Passwords, tokens and keys in known forms are removed before an event is stored. Email
addresses stay, because they often are the user names. Card numbers are removed. The
original is cut at 8000 characters.

`invoker_security_events_total{result}` counts stored, repeated and refused events, and
`invoker_syslog_unknown_senders_total` messages from unknown addresses. For volumes, see
[capacity](capacity.md#security-events).

## Permissions and API

`security_events.read` (administrators, security analysts, auditors) searches; users
limited to host groups see the events of their hosts only, and no sources.
`security_sources.write` (administrators) manages sources. The audit log has
`event_source.create`, `event_source.update`, `event_source.new_token` and
`event_source.delete`. Why it is built this way:
[ADR-0014](../architecture/adr/0014-security-event-store.md).

```
GET    /api/v1/soc/events            ?from=…&to=…&min_severity=high&ip=203.0.113.9&search=…
GET    /api/v1/soc/events/summary
GET    /api/v1/soc/events/{id}
GET    /api/v1/soc/sources
POST   /api/v1/soc/sources           {"name": "IDS", "kind": "webhook", "format": "suricata"}
PUT    /api/v1/soc/sources/{id}
POST   /api/v1/soc/sources/{id}/token
DELETE /api/v1/soc/sources/{id}
```
