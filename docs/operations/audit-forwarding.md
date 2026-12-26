# Audit log to a syslog server or SIEM

Every login, change, approval and refused request is in the audit log. Invoker Patch can send each record on as it happens, to rsyslog, syslog-ng, Splunk, QRadar, Graylog, Elastic, Wazuh or another receiver.

## Set it up

*Audit log > Send to a SIEM*, needs `settings.write` and `audit.read`.

| Field | Choice |
|---|---|
| Transport | **TLS** (default, port 6514), TCP, or UDP. The certificate and the host name are always checked; add your private CA as PEM. The receiver needs a server certificate from that CA, not the CA certificate itself. TCP and UDP are not encrypted |
| Format | **JSON** in an RFC 5424 message, or **CEF** for ArcSight and QRadar |
| Message separation | **New line** works with most receivers. *Octet counting* is the RFC 5425 form, for example for the `syslog()` source of syslog-ng |

*Send a test message* uses the form as it is, before you save it.

Only records from then on are sent. Export older ones as CSV from the same page.

## What arrives

```text
<110>1 2026-12-25T20:15:00Z patch-server invoker-patch - patch_job.approve - {"id":4711,"actor_name":"bob","action":"patch_job.approve","outcome":"success","client_ip":"10.0.0.9",...}
```

Facility 13 (log audit); severity 6 for `success`, 4 for `failure` and `denied`. The records are the same as in the dashboard and hold no passwords or keys. Details of more than 32 KB (8 KB over UDP) are replaced by a note; the full record stays in the dashboard.

## When the receiver is down

A record waits until it was sent. The worker tries again after a few seconds, later once a minute, and sends the alert `audit.forwarding_failed` after 5 minutes. The panel shows the error and how many records wait.

- A record counts as sent when the receiver's machine has acknowledged the data. Syslog itself has no confirmation: if the receiver crashes, records it had taken but not stored are lost there. UDP loses records without a sign.
- A record can arrive twice after an interruption. Its `id` (`externalId` in CEF) is unique.
- Turning forwarding off is recorded and sent as the last record. After a change of the destination, the old one still gets that record and what waited for it, and the new one gets the same. A destination that is no longer used is tried for one more day.
- [Retention](retention.md) deletes old audit records also when they still wait, after at least 90 days.

The worker connects directly, not through the [outbound proxy](proxy.md). Client certificates are not supported.

## API

`GET`, `PUT /api/v1/audit-forwarding` and `POST /api/v1/audit-forwarding/test`.
