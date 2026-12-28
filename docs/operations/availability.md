# Availability (SLA)

*Monitoring > Availability (SLA)* shows for how long each host, website and port was up in a month, against a target such
as 99.9%. Servers, websites and ports, and [applications](applications.md) each have their own tab. The same figures can be downloaded as PDF or CSV there and under *Reports*, or sent by email on a schedule.

## How uptime is counted

`uptime = up / (up + down)`. Three kinds of time are kept apart:

| Time | Counts as |
|---|---|
| The host sent heartbeats | up |
| The host was silent for longer than `agent.offline_after_secs` | down, from its last heartbeat on |
| The host was silent while Invoker was patching or restarting it, or during a [maintenance period](maintenance.md) | planned: shown, but not part of the uptime |
| No API server could be reached, or no worker was running | not measured: neither up nor down |

- A silence shorter than `agent.offline_after_secs` (at least three heartbeats) is not seen as an outage.
- A host is also down when only its network or its agent fails: the server cannot tell the difference.
- When a patch job gives up on a host that does not come back, the time from then on is an outage.
- Websites and ports use the results of the [external checks](external-checks.md). A failure lasts until the next good
  answer, so a check every minute is more exact than one every 15 minutes. A failure
  during a [maintenance period](maintenance.md) is planned time.
- *Not measured* is never shown as 100%. Each row says how much of the period was measured when it is below 99%.
- Counting starts with the version that has this page. Earlier months stay empty for hosts.
- A host that is revoked later stays in the months in which it was measured, so a finished month does not change.
- Days and months are in UTC.

*Met* means that the downtime is at most what the target allows for the measured time. Percentages are rounded down, so a
missed target never looks met.

## Download and schedule

The files hold what the page shows: only servers, only websites and ports, or what belongs to
applications or to one of them. Without a choice they
hold everything. Servers are listed with their IP addresses.

- `GET /api/v1/availability?from=2026-12-01&to=2026-12-31&target=99.9`: figures and uptime of each day
  (`metrics.read`).
- `GET /api/v1/reports/availability?format=pdf&from=...&to=...&target=99.9`: the report (`reports.read` and `metrics.read`, audited).
- Both take `show=hosts`, `show=checks`, `show=applications` and `application_id=...`.
- `GET /api/v1/availability/applications?from=...&to=...&target=99.9`: uptime of each application.
- *Reports > Scheduled reports*: kind *Availability (SLA)*, for example each month over the last 30 days.

A period has at most 366 days. With a host group, environment or operating system chosen, websites and ports are left
out, because they belong to no host. Users limited to host groups see their hosts only.

## Storage

One row for each host and day (`host_availability_daily`). `retention.availability_days` (800, 0 = keep) applies to it and
to the hourly figures of websites and ports, which are kept for at least as long as `retention.metrics_hourly_days`.
