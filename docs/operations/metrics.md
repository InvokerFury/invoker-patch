# Metrics, Prometheus and Grafana

This page is about the figures of Invoker Patch itself. For CPU, memory, disk
and network use of the managed hosts, see [host metrics](host-metrics.md).

Invoker Patch works without Prometheus or Grafana. When you run them, both
services expose Prometheus text on `/metrics`:

| Process | Address | Content |
|---|---|---|
| `invoker-api` | `server.bind` (default `127.0.0.1:8080`) | HTTP traffic, logins, agent channel, report exports |
| `invoker-worker` | `intel.worker_bind` (default `127.0.0.1:9091`) | Fleet gauges, CVE sync, assessment, patch rollout, notifications |

By default `/metrics` is open. Keep it on an internal network or block it at
the reverse proxy, or set `server.metrics_token` (environment
`INVOKER_SERVER__METRICS_TOKEN`, 32 to 256 printable characters, for example
`openssl rand -hex 32`). Both processes then require
`Authorization: Bearer <token>` and answer 401 otherwise; the commented
`authorization` blocks in `deploy/monitoring/prometheus.yml` show the scrape
side. Health endpoints stay open.

## Agent channel

`invoker_inventory_backpressure_total` counts inventory reports answered with 429 because
`agent.max_concurrent_inventory` writes were already running. A steady rise means the database is too slow
for the inventory schedule; see `capacity.md`.
`invoker_metrics_backpressure_total` counts the same for host metrics.

## Fleet gauges

The worker recomputes these from the database every 60 seconds, so they
describe the whole deployment, not one process. With several workers, query
them with `max()` (the example dashboard does). No label carries a host name,
so the number of series does not grow with the fleet.

| Metric | Labels | Meaning |
|---|---|---|
| `invoker_agents` | `state` = online, offline, revoked | Agents by heartbeat state (`agent.offline_after_secs`) |
| `invoker_hosts_reboot_required` | | Active hosts that report a pending reboot |
| `invoker_hosts_end_of_life` | | Active hosts whose OS release or a module stream is past the end of vendor support |
| `invoker_hosts_support_ending_soon` | | Active hosts whose OS support ends within 180 days |
| `invoker_hosts_with_security_updates` | | Active hosts with at least one security update |
| `invoker_security_updates_available` | | Security updates available across active hosts |
| `invoker_hosts_stale_update_data` | | Hosts whose repository metadata is older than 7 days |
| `invoker_vulnerable_cves` | `severity` = critical, high, medium, low, unscored | Distinct CVEs with an open finding, by source severity |
| `invoker_vulnerable_cves_kev` | | Of those, CVEs in CISA KEV |
| `invoker_open_findings` | `risk` = critical, high, medium, low | Open findings by platform risk level |
| `invoker_open_findings_overdue` | | Open findings past their SLA target |
| `invoker_hosts_affected` | | Hosts with at least one open finding |
| `invoker_hosts_assessed` / `invoker_hosts_unassessed` | | Hosts with and without a successful assessment |
| `invoker_hosts_compliant` | | Assessed hosts with no finding past its SLA |
| `invoker_compliance_ratio` | | Compliant / assessed, 0–1. `NaN` (no value) while no host is assessed |
| `invoker_unpatched_critical_assets` | | Critical hosts with an open critical-risk or KEV finding |
| `invoker_findings_resolved_30d` | | Findings resolved in the last 30 days |
| `invoker_intel_source_enabled` / `_stale` | `provider` | Source enabled; 1 while it has not synchronised within interval × `intel.stale_after_intervals` |
| `invoker_intel_source_age_seconds` | `provider` | Seconds since the last successful sync; `NaN` if never |
| `invoker_intel_source_consecutive_failures` | `provider` | Failed runs since the last success |
| `invoker_patch_jobs` | `status` | Patch jobs per status (every status is always present) |
| `invoker_patch_targets` | `status` | Patch job targets per status |
| `invoker_fleet_metrics_last_success_timestamp_seconds` | | When the gauges were last refreshed; alert if it stops moving |
| `invoker_fleet_metrics_duration_seconds` / `_failures_total` | | Refresh cost and failures |

## Event counters

| Metric | Process | Labels |
|---|---|---|
| `invoker_http_requests_total`, `invoker_http_request_duration_seconds` | API | `method`, `route`, `status` |
| `invoker_login_attempts_total` | API | `outcome` |
| `invoker_inventory_reports_total` | API | `unchanged` |
| `invoker_agent_release_downloads_total` | API | Agent updates handed to hosts |
| `invoker_agent_identity_conflicts_total` | API | Machines newly refused because they use the certificate of another |
| `invoker_metric_samples_total` | API | `result` = stored, skipped |
| `invoker_security_events_total` | API | `result` = stored, duplicate, refused |
| `invoker_syslog_unknown_senders_total` | API | Syslog messages from addresses that no source has |
| `invoker_incidents_opened_total` | Worker | |
| `invoker_incident_events_total` | Worker | `result` = placed, muted |
| `invoker_external_checks_total` | Worker | `kind`, `result` = ok, failing, unknown |
| `invoker_snmp_readings_total` | Worker | `result` = ok, failing, unknown |
| `invoker_agent_jobs_delivered_total`, `invoker_agent_job_results_total` | API | |
| `invoker_report_exports_total` | API | `kind`, `format` |
| `invoker_scheduled_reports_total` | worker | `status` (`sent`, `retrying`, `failed`) |
| `invoker_intel_sync_total`, `invoker_intel_sync_duration_seconds`, `invoker_intel_records`, `invoker_intel_last_success_timestamp_seconds` | worker | `provider`, `result` |
| `invoker_assessments_total`, `invoker_assessment_match_seconds` | worker | `result` |
| `invoker_patch_schedule_runs_total` | worker | `status` (`planned`, `skipped`, `failed`, `error`) |
| `invoker_patch_dispatched_total`, `invoker_patch_verified_total`, `invoker_patch_health_failed_total`, `invoker_patch_tick_errors_total` | worker | `result` |
| `invoker_notifications_sent_total`, `invoker_notifications_failed_total`, `invoker_notification_deliveries` | worker | `channel`, `status` |
| `invoker_notification_*`, `invoker_alert_events_*`, `invoker_alert_scan_*`: whether alerting itself works ([list](notifications.md#metrics)) | worker | `channel`, `scan`, `part` |
| `invoker_audit_forwarded_total`, `invoker_forecast_failures_total` | worker | |
| `invoker_evidence_collected_total`, `invoker_evidence_failures_total` | worker | |
| `invoker_compliance_snapshots_total`, `invoker_compliance_snapshot_failures_total`, `invoker_package_snapshot_failures_total`, `invoker_retention_deleted_rows_total` | worker | |

## Example stack

`deploy/monitoring/` holds a ready-made setup:

- `prometheus.yml`: scrapes `api:8080` and `worker:9091`.
- `alerts.yml`: example rules (fleet metrics stale, intelligence source
  stale, KEV present, findings past SLA, agents offline, alerting stuck, late
  or failing). The thresholds are
  starting points; tune them to your policy.
- `grafana/`: provisioned Prometheus data source and the
  **Invoker Patch overview** dashboard (fleet, vulnerabilities, patching,
  CVE intelligence and platform health).
- `docker-compose.monitoring.yml`: Prometheus and Grafana next to the main
  Compose stack.

```sh
echo 'GRAFANA_ADMIN_PASSWORD=<strong password>' >> deploy/docker/.env
docker compose -f deploy/docker/docker-compose.yml \
  -f deploy/monitoring/docker-compose.monitoring.yml \
  --env-file deploy/docker/.env up -d
```

Grafana then listens on `127.0.0.1:3000`. To use an existing Grafana,
import `deploy/monitoring/grafana/dashboards/invoker-overview.json` and
point it at a Prometheus data source with UID `invoker-prometheus` (or
change the UID in the file).

On a native install, add the two scrape targets to your Prometheus and set
`intel.worker_bind` to an address Prometheus can reach.
