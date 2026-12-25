# Patch compliance

Compliance is measured against the remediation targets in `[risk.sla]`
(defaults: critical 1 day, high 7, medium 30, low 90 days from first
detection). These are starting points, not a regulatory requirement; set
them to your own policy.

## Definitions

- **Compliant host**: assessed successfully, and no open finding is past its
  SLA target.
- **Not assessed**: never assessed, or the last assessment failed
  (`unsupported`, `no_data`, `error`). These hosts are counted separately and
  are excluded from the percentage, so an unassessed fleet never shows as
  compliant. Fix their assessment first (see the host's Vulnerabilities tab).
- **Compliance %** = compliant hosts / assessed hosts.
- **Overdue**: open findings whose SLA target has passed, by platform risk
  level.
- **Aging**: open findings by days since first detection (0-7, 8-30, 31-90,
  over 90).
- **Unpatched critical assets**: hosts with business criticality high or
  critical that have an open high or critical risk finding with a fix
  available.
- **Remediated within SLA (30 days)**: findings resolved in the last 30 days
  by their target. Resolution is confirmed by a new inventory and
  reassessment, never by a package manager exit code.
- **Mean time to remediate (90 days)**: mean days from detection to
  resolution of findings resolved in the last 90 days.
- **Patch success rate (30 days)**: verified targets / (verified + failed,
  timed out, verification failed or plan failed targets).

## API

All need `reports.read` and accept `group_id`, `environment`, `os_distro`
and `agent_id` to narrow the scope.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/compliance/summary` | The figures above |
| `GET /api/v1/compliance/hosts` | Per host: compliant, open, overdue, oldest overdue target; least compliant first |
| `GET /api/v1/compliance/history?days=90` | Daily trend (1-730 days) |

## History

The worker writes one row per active host per UTC day to
`host_compliance_daily` every hour (the last run of the day wins). Trends by
group or environment use current membership. Retention:
`retention.compliance_days` (default 730).

## Reports

`GET /api/v1/reports/{kind}?format=csv|pdf` exports a report (needs
`reports.read`; every export is written to the audit log with its filters).

| Kind | Rows |
|---|---|
| `vulnerabilities` | Findings with host, environment, groups, OS, CVE, severity, CVSS, EPSS, KEV, package, installed and fixed versions, risk, state, first detected, SLA target, resolution. `status` = `open` (default), `resolved`, `all`. |
| `compliance` | Per host: compliant, open findings, past SLA, critical and high risk, KEV, oldest missed target, reboot pending, last assessed; plus the summary figures. |
| `patches` | Patch job results per host: job, status, selection, result, changes, reboot, creator, approver, start, finish, verification, error. `status` = a host result such as `verified` or `failed`. |

Filters: `from` / `to` (`YYYY-MM-DD`, UTC, inclusive: detection date for
vulnerabilities, finish date for patch results), `group_id`, `environment`,
`os_distro`, `agent_id`, `severity` (CVE severity), `cve_id`, `status`.

- CSV: up to 100,000 rows. Cells that a spreadsheet would treat as a
  formula (`=`, `+`, `-`, `@`) are prefixed with `'`.
- PDF: A4 landscape, up to 2,000 rows; long values are shortened (the
  CSV has them in full). When more rows match, the PDF says how many were
  left out, and the `X-Report-Omitted-Rows` header gives the number for
  both formats.
- Vulnerability and compliance reports state whether the vulnerability
  intelligence is current, and name the sources that are stale or failing.


### Scheduled reports

Under *Reports > Scheduled reports*, or with `/api/v1/report-schedules`, a report is
sent by email daily, weekly or monthly:

- The time is local time in the time zone of the schedule. A monthly report on day
  29 to 31 is sent on the last day of a shorter month.
- It is sent through an existing email channel (*Notifications > Channels*), to
  the recipients of that channel or to its own list of up to 50 addresses.
- The mail holds the headline figures; the report is attached as PDF (2,000 rows) or
  CSV (50,000 rows). An attachment over 7 MB is refused: limit the report to a
  group, an environment, a severity or a period.
- Temporary failures are retried like notifications. When a report is given
  up, the schedule shows the reason and a `report.failed` alert is raised.
- Reports missed while the worker was down are sent once.
- Seeing schedules needs `reports.read`; changing them also needs
  `notifications.write`, because a schedule sends data out of the platform. A
  recipient needs no account. Changes and sends are in the audit log.
- A host group or channel that a schedule uses cannot be deleted.
## Dashboard

- **Overview** shows the compliance tiles first (for users with
  `reports.read`).
- **Compliance** (`/compliance`): group and environment filters scope every
  figure; compliance tiles, the daily trend (crosshair tooltip and a table
  view), findings by age, and hosts ordered least compliant first.
- **Reports** (`/reports`): choose the report, dates, severity, CVE,
  status, group and environment, then download CSV or PDF.
