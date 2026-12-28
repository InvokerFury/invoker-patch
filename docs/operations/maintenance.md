# Maintenance periods

*Monitoring > Maintenance* tells Invoker when work is planned. While a period is open for a host, website or network
device:

- its problems are recorded and shown, marked *in maintenance*, but nobody is notified;
- downtime counts as planned, so it does not lower the uptime in the [SLA report](availability.md).

When the period ends, problems that are still there are sent within a few seconds, by the alert rules as they are then. What ended in the meantime is not
sent, and neither is its end. Nobody else is told either (escalation) about a problem during a period; the delay starts
at the end of the period for alerts that it held back.

A period is not a [maintenance window](patching.md#maintenance-windows). A window says when patch jobs may install
packages. While Invoker patches a host, its downtime is planned without a period, but alerts are sent.

## What a period has

| Field | Meaning |
|---|---|
| When | Once, for at most 90 days, or every week on some days for 15 minutes to 24 hours. A weekly one may run past midnight, and keeps its offset from UTC: check it when daylight saving time changes |
| For | Everything, or hosts, host groups, environments, websites and domains, and network devices. Whatever is in any of the lists is covered |
| Name, reason | Shown in the list; the name is in the audit log |

An open period keeps its start, so figures that were counted do not change later. *End now* ends one that takes place
once. Deleting an open one ends it as well.

## Alerts that are sent at any time

Only alerts that something does not work are held back: a host that is silent or was rebooted, resources, disks,
services, checks, websites, certificates, domains and network devices. Alerts about accounts and other changes of a
host, vulnerabilities, incidents, patch jobs and integrations are sent as always. An attacker, or a mistake, must not
be hidden by planned work.

While a switch or another [thing in front](alert-dependencies.md) is down during its period, messages that what is behind
it cannot be reached wait too.

To silence one alert rule instead, whatever it is about, [mute it](notifications.md#alert-rules).

## Uptime

A host that is silent, or a website or port whose check fails, during the period adds planned time. A host that stays up
adds uptime as usual. An outage that began before the period and goes on after it is one outage. Hosts are counted about
once a minute, with the period that is open at that moment, so a figure can be off by a few minutes at the start and end.
What is added to an open period is covered from then on, not from its start.

A host group that a period names cannot be deleted before the period is over.

## API and permissions

| Request | Permission |
|---|---|
| `GET /api/v1/maintenance-periods` | `metrics.read` |
| `POST /api/v1/maintenance-periods`, `PUT`, `DELETE .../{id}`, `POST .../{id}/end` | `maintenance.write` |

```json
{"name": "Database upgrade", "ends_at": "2027-01-10T18:00:00Z", "agent_ids": ["..."]}
{"name": "Backup night", "environments": ["staging"],
 "weekly": {"days_of_week": [6], "start_time": "22:00", "duration_minutes": 120, "utc_offset_minutes": 420}}
```

Each change is audited (`maintenance_period.create`, `.update`, `.end`, `.delete`). Users limited to host groups cannot
see or change periods, but see that one of their hosts is in maintenance. `GET /api/v1/alerts?held=true` lists what is
held back now, also by an [outage in front](alert-dependencies.md), and deliveries have the status `held`.

A customer can have 200 periods that are not over. The list shows the last 50 that are.
