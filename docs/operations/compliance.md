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
