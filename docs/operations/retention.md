# Data retention

| Data | Retention | Mechanism |
|---|---|---|
| Sessions | Deleted 7 days after expiry or revocation | API maintenance task every 5 minutes |
| Audit log | `retention.audit_days` (default 400, minimum 90, 0 = keep) | Worker retention pass every `retention.interval_secs` (6 h); BRIN index on `occurred_at` |
| Identity changes of hosts | `retention.inventory_history_days` (default 365, 0 = keep) | Worker retention pass; of other systems that used the identity of a host, the last 20 are kept |
| Package inventory history | `retention.inventory_history_days` (default 365, 0 = keep) | Worker retention pass; BRIN index on `observed_at`; first inventory of a host is a baseline and writes no history |
| CVE history | `retention.cve_history_days` (default 730, 0 = keep) | Worker retention pass; only material changes are written (KEV added/removed, EPSS moves of at least 0.1, NVD severity/CVSS changes and newly published CVEs) |
| CVE records (`cves`) | Kept | One row per CVE (about 320k with EPSS); updated in place, never deleted when a feed fails |
| Package inventory (current) | Replaced in place on each changed inventory | Rows only for currently installed packages |
| Heartbeats | Not stored as rows | Only `agents.last_seen_at` and `health` are updated |
| Host metrics, every sample (`host_metrics`) | `retention.metrics_days` (default 14, at least 2, 0 = keep) | One partition for each UTC day; the worker drops whole days. The API creates the partitions from yesterday until three days ahead |
| Host metrics, hourly (`host_metrics_hourly`) | `retention.metrics_hourly_days` (default 180, 0 = keep) | One row per host and hour (about 8,800 a year for each host); worker retention pass |
| CPU and memory of containers (`container_metrics`, `container_metrics_hourly`) | The same two settings | One row for 5 minutes, one partition for each day; and one row an hour. A container that always runs has 288 rows a day |
| Filesystems, disks and network cards (`device_metrics`, `device_metrics_hourly`) | The same two settings | One row for each device and 5 minutes, one partition for each day; and one row an hour. A device has 288 rows a day |
| Filesystems by day (`host_filesystem_daily`) | `retention.metrics_hourly_days`, at least 31 days | One row per host, filesystem and UTC day, for the forecast; worker retention pass |
| Service checks, result of each host (`service_check_results`) | One row per host and check, replaced in place | Deleted with the host or the check |
| Uptime of hosts by day (`host_availability_daily`) | `retention.availability_days` (default 800, 0 = keep) | One row per host and UTC day, for [availability reports](availability.md); worker retention pass |
| External checks by hour (`external_check_hours`) | the longer of `retention.availability_days` and `retention.metrics_hourly_days`; 0 in either = keep | One row per website or port and hour; deleted earlier with the check or when it gets another target |
| Traffic of network ports (`snmp_traffic`) | steps of 10 minutes: `retention.metrics_days` (default 14); by hour: `retention.metrics_hourly_days` (default 180); 0 = keep | One row per port that is up; deleted earlier with the port or device |
| Host metrics, newest sample (`host_metrics_latest`) | One row per host, replaced in place | Deleted with the host |
| Fleet package trend (`fleet_package_history`) | `retention.compliance_days` (default 730, 0 = keep) | One row per hour for the whole fleet, written by the worker |
| Compliance history (`host_compliance_daily`) | `retention.compliance_days` (default 730, 0 = keep) | One row per active host per UTC day, refreshed hourly by the worker (about 365k rows a year for 1,000 hosts) |
| Questions to the AI, diagnoses and triages (`ai_runs`) | `retention.ai_questions_days` (default 90, 0 = keep) | Question, answer and what was looked up; deleted earlier with the user |
| Requests to AI providers (`ai_calls`) | 400 days | Figures only: provider, model, tokens, cost. A few rows for each question |
| Output of runbooks (`runbook_runs.results`) | `retention.runbook_output_days` (default 30, 0 = keep) | At most 16 KB for each of ten steps. The run stays, with which steps worked |
| Security events (`security_events`) | `retention.security_events_days` (default 30, at least 7, 0 = keep) | One partition for each UTC day; the worker drops whole days. The API creates the partitions from seven days ago until three days ahead. Size: [capacity](capacity.md#security-events) |
| Incidents (`security_incidents` with events, steps), muted rules (`security_mutes`) | Kept | At most 500 events for each incident. They are the record of what was decided |
| Evidence for PCI DSS and ISO 27001 (`evidence`) | `retention.evidence_days` after it ended (default 1095, 0 = keep) | At most 1 GB of files for each customer; the figures that the platform collects are about 13 rows a week |
| Judgements of controls (`framework_controls`, `framework_control_history`), findings (`framework_findings`) | Kept | They are the record of earlier assessments |
| Risks and their history (`risks`, `risk_controls`, `risk_history`) | Kept | A closed risk shows why it was closed |
| Integration events (`integration_events`) | `retention.integration_events_days` (default 90, 0 = keep) | Resolved Zabbix problems and Wazuh alerts older than the period |

Export records as CSV before they expire: *Audit log → Export CSV*, or
`GET /api/v1/audit-logs/export` with an API token that holds `audit.read`.

The audit table blocks `UPDATE` with a trigger; only retention deletes rows.
New high-frequency tables must document their retention here before they merge.

## Available updates

- `package_updates` holds only the current set per host and is replaced on
  every changed report, so it does not grow over time.
- `vendor_advisories` keeps one row per advisory id ever seen (small);
  `last_seen_at` shows whether any host still references it.

## CVE intelligence

- `cves` is a current-state table: each sync updates rows in place. A daily
  EPSS snapshot touches every scored CVE (about 320k rows, roughly 9 s on a
  laptop-class database); autovacuum handles the dead tuples.
- `cve_history` grows only with material changes, so its volume is small
  (KEV adds a few entries a week; large EPSS moves are rare).
- `cve_sources` has one row per provider.
- `vendor_advisories` and `advisory_packages` mirror the vendors' current
  data (about 180k advisories and 4M package rows with all five ecosystems
  enabled). Rows are replaced in place when a vendor changes an advisory and
  are not purged; disable unused ecosystems with `intel.osv.ecosystems` to
  save space (Ubuntu alone is about 3.5M rows).
- `cve_references` holds at most 100 rows per CVE and is replaced when NVD
  modifies the CVE (roughly 1 to 2 million rows in total).

## Vulnerability assessment

- `vulnerability_assessments` holds one row per host, CVE and package. Open
  rows are updated in place by each assessment; resolved rows are deleted
  after `retention.inventory_history_days` (default 365, 0 = keep).
- `vulnerability_evidence` is replaced for open findings on every
  assessment and deleted with its finding.
- A typical Ubuntu host has several thousand open rows (most of them CVEs
  without a fix yet); RPM hosts have far fewer.
