# ADR-0014: Security events have one form and a store of their own

Status: Accepted (2026-12-26)

## Context
Detection, incidents and the AI analyst need events of Wazuh, firewalls, Linux
hosts and other products in one searchable place. These come in many formats, are
repeated, have wrong clocks, contain secrets, and are partly written by the
attacker. There can be far more of them than of anything else the platform stores.

## Decision
- **One form** (`crates/security-events`). Each source has a parser; everything
  after it knows one kind of event. What the source did not say stays empty. A
  technique of MITRE ATT&CK is only stored when the source named it.
- **PostgreSQL, but apart from the rest**: the table `security_events` with one
  partition for each UTC day, so that retention drops a day at once. It shares
  nothing with the metrics. Every query is in one module
  (`repo/security_events.rs`).
- **No second database for now.** ClickHouse or a search engine would hold more
  and search text faster. It would also be one more system to run, secure, back up
  and keep customers apart in, for every installation, including those with ten
  hosts. The [measured limits](../../operations/capacity.md#security-events) say
  when it is needed. The one module is the place to change then.
- **Repeats are recognised, not trusted.** The key is the source, the time and a
  fingerprint of the id that the source gave, or of the whole event. Senders can
  repeat a request, and polls of Wazuh can overlap. Events whose time was replaced
  are found by their fingerprint alone.
- **The time of the source counts** if it is within the last seven days and not
  more than five minutes ahead. Otherwise the time of arrival is used, and the
  event says so.
- **Secrets are removed before storing**, from the readable fields and the original.
- **A flood costs events, not the platform.** There is a limit for each source and
  minute, a queue of fixed size for syslog, few connections for writing, and four
  searches at a time of at most 15 seconds. What is refused is counted and shown at the source.
- **Webhooks for everyone, syslog for the operator.** A webhook has a token that
  belongs to one customer. A syslog message has only a sender address, and private
  addresses are the same at every customer, so it cannot prove whose it is.

## Consequences
- Text search reads all events of the period. Row level security does not let
  PostgreSQL use a text index safely. Addresses, users and hosts have indexes.
- An event older than seven days is stored with the time it arrived.
- Syslog is neither encrypted nor signed. A relay such as rsyslog or Vector can
  receive it with TLS and pass it on to a webhook.
- With several API processes, each has its own limit and its own syslog port.
