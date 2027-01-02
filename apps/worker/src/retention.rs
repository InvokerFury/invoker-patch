//! Periodic deletion of historical records past their retention period.

use std::time::Duration;

use invoker_config::RetentionConfig;
use invoker_database::repo::{
    ai, alerts, availability, compliance, container_metrics, cves, device_metrics, external_checks,
    fleet, forecast, frameworks, identity, integrations, inventory, metrics as host_metrics,
    network_devices, runbooks, security_events, vulns,
};
use sqlx::PgPool;
use tokio::sync::watch;

use crate::forecast::HISTORY_DAYS;

/// Long enough to compare a month with the same one a year ago.
const AI_CALLS_DAYS: i64 = 400;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Purged {
    pub audit: u64,
    pub inventory_history: u64,
    pub cve_history: u64,
    /// Resolved vulnerability findings (same period as inventory history).
    pub resolved_findings: u64,
    /// Resolved alerts (their deliveries go with them).
    pub alerts: u64,
    /// Daily host compliance rows.
    pub compliance: u64,
    /// Hourly fleet package totals (same period as compliance).
    pub package_trend: u64,
    /// Resolved integration problems and old Wazuh alerts.
    pub integration_events: u64,
    /// Days of metric samples, each dropped as one table.
    pub metric_days: u64,
    /// Hourly metric figures.
    pub metrics_hourly: u64,
    /// Hourly figures of containers (same period).
    pub container_hours: u64,
    /// Hourly figures of disks, filesystems and network cards (same period).
    pub device_hours: u64,
    /// Daily figures of filesystems (same period as the hourly metrics).
    pub filesystem_days: u64,
    /// Daily uptime of hosts.
    pub availability: u64,
    /// Hourly figures of external checks (the longer of both periods).
    pub external_check_hours: u64,
    /// Traffic of network ports (same periods as the metrics).
    pub snmp_traffic: u64,
    /// Questions to the AI.
    pub ai_runs: u64,
    /// Figures of requests to AI providers.
    pub ai_calls: u64,
    /// Runs of runbooks whose output was deleted.
    pub runbook_outputs: u64,
    /// Days of security events, each dropped as one table.
    pub security_event_days: u64,
    /// Evidence for security frameworks.
    pub evidence: u64,
}

/// The steps that failed. One that fails must not keep the steps after it
/// from running: their tables would grow without end.
#[derive(Default)]
struct Failed(Vec<String>);

impl Failed {
    async fn step<T: Default, E: std::fmt::Display>(
        &mut self,
        name: &str,
        run: impl Future<Output = Result<T, E>>,
    ) -> T {
        run.await.unwrap_or_else(|e| {
            self.0.push(format!("{name}: {e:#}"));
            T::default()
        })
    }

    fn into_result(self, p: Purged) -> anyhow::Result<Purged> {
        if self.0.is_empty() {
            return Ok(p);
        }
        anyhow::bail!("{} (everything else was done)", self.0.join("; "))
    }
}

/// One retention pass. A period of 0 days keeps that data forever. Every
/// step runs; the error names those that failed.
pub async fn run_once(pool: &PgPool, cfg: &RetentionConfig) -> anyhow::Result<Purged> {
    let mut p = Purged::default();
    let mut failed = Failed::default();
    if cfg.audit_days > 0 {
        p.audit = failed
            .step(
                "invoker_audit::purge_older_than",
                invoker_audit::purge_older_than(pool, i64::from(cfg.audit_days)),
            )
            .await;
    }
    if cfg.inventory_history_days > 0 {
        p.inventory_history = failed
            .step(
                "inventory::purge_history_older_than",
                inventory::purge_history_older_than(pool, i64::from(cfg.inventory_history_days)),
            )
            .await;
        failed
            .step(
                "identity::purge_older_than",
                identity::purge_older_than(pool, i64::from(cfg.inventory_history_days)),
            )
            .await;
        p.resolved_findings = failed
            .step(
                "vulns::purge_resolved_older_than",
                vulns::purge_resolved_older_than(pool, i64::from(cfg.inventory_history_days)),
            )
            .await;
    }
    if cfg.cve_history_days > 0 {
        p.cve_history = failed
            .step(
                "cves::purge_history_older_than",
                cves::purge_history_older_than(pool, i64::from(cfg.cve_history_days)),
            )
            .await;
    }
    if cfg.alerts_days > 0 {
        p.alerts = failed
            .step(
                "alerts::purge_older_than",
                alerts::purge_older_than(pool, i64::from(cfg.alerts_days)),
            )
            .await;
    }
    if cfg.compliance_days > 0 {
        p.compliance = failed
            .step(
                "compliance::purge_older_than",
                compliance::purge_older_than(pool, i64::from(cfg.compliance_days)),
            )
            .await;
        p.package_trend = failed
            .step(
                "fleet::purge_older_than",
                fleet::purge_older_than(pool, i64::from(cfg.compliance_days)),
            )
            .await;
    }
    if cfg.integration_events_days > 0 {
        p.integration_events = failed
            .step(
                "integrations::purge_events_older_than",
                integrations::purge_events_older_than(pool, i64::from(cfg.integration_events_days)),
            )
            .await;
    }
    if cfg.metrics_days > 0 {
        p.metric_days = failed
            .step(
                "metrics::drop_older_than",
                host_metrics::drop_older_than(pool, cfg.metrics_days),
            )
            .await;
        failed
            .step(
                "container_metrics::drop_older_than",
                container_metrics::drop_older_than(pool, cfg.metrics_days),
            )
            .await;
        failed
            .step(
                "device_metrics::drop_older_than",
                device_metrics::drop_older_than(pool, cfg.metrics_days),
            )
            .await;
        p.snmp_traffic = failed
            .step(
                "network_devices::purge_traffic",
                network_devices::purge_traffic(pool, 10, i64::from(cfg.metrics_days)),
            )
            .await;
    }
    if cfg.metrics_hourly_days > 0 {
        p.metrics_hourly = failed
            .step(
                "metrics::purge_hourly_older_than",
                host_metrics::purge_hourly_older_than(pool, i64::from(cfg.metrics_hourly_days)),
            )
            .await;
        p.container_hours = failed
            .step(
                "container_metrics::purge_hourly_older_than",
                container_metrics::purge_hourly_older_than(
                    pool,
                    i64::from(cfg.metrics_hourly_days),
                ),
            )
            .await;
        p.device_hours = failed
            .step(
                "device_metrics::purge_hourly_older_than",
                device_metrics::purge_hourly_older_than(pool, i64::from(cfg.metrics_hourly_days)),
            )
            .await;
        p.snmp_traffic += failed
            .step(
                "network_devices::purge_traffic",
                network_devices::purge_traffic(pool, 60, i64::from(cfg.metrics_hourly_days)),
            )
            .await;
        // The forecast needs its days, however short the rest is kept.
        let days = i64::from(cfg.metrics_hourly_days).max(i64::from(HISTORY_DAYS) + 1);
        p.filesystem_days = failed
            .step(
                "forecast::purge_older_than",
                forecast::purge_older_than(pool, days),
            )
            .await;
    }
    if cfg.availability_days > 0 {
        p.availability = failed
            .step(
                "availability::purge_older_than",
                availability::purge_older_than(pool, i64::from(cfg.availability_days)),
            )
            .await;
        if cfg.metrics_hourly_days > 0 {
            let days = i64::from(cfg.availability_days.max(cfg.metrics_hourly_days));
            p.external_check_hours = failed
                .step(
                    "external_checks::purge_hours_older_than",
                    external_checks::purge_hours_older_than(pool, days),
                )
                .await;
        }
    }
    if cfg.ai_questions_days > 0 {
        p.ai_runs = failed
            .step(
                "ai::purge_runs_older_than",
                ai::purge_runs_older_than(pool, i64::from(cfg.ai_questions_days)),
            )
            .await;
    }
    if cfg.runbook_output_days > 0 {
        p.runbook_outputs = failed
            .step(
                "runbooks::purge_output_older_than",
                runbooks::purge_output_older_than(pool, i64::from(cfg.runbook_output_days)),
            )
            .await;
    }
    if cfg.security_events_days > 0 {
        p.security_event_days = failed
            .step(
                "security_events::drop_older_than",
                security_events::drop_older_than(pool, cfg.security_events_days),
            )
            .await;
    }
    if cfg.evidence_days > 0 {
        p.evidence = failed
            .step(
                "frameworks::purge",
                frameworks::purge(pool, cfg.evidence_days),
            )
            .await;
    }
    p.ai_calls = failed
        .step(
            "ai::purge_calls_older_than",
            ai::purge_calls_older_than(pool, AI_CALLS_DAYS),
        )
        .await;
    for (table, n) in [
        ("audit_logs", p.audit),
        ("package_inventory_history", p.inventory_history),
        ("cve_history", p.cve_history),
        ("vulnerability_assessments", p.resolved_findings),
        ("alert_events", p.alerts),
        ("host_compliance_daily", p.compliance),
        ("fleet_package_history", p.package_trend),
        ("evidence", p.evidence),
        ("integration_events", p.integration_events),
        ("host_metrics_hourly", p.metrics_hourly),
        ("container_metrics_hourly", p.container_hours),
        ("device_metrics_hourly", p.device_hours),
        ("host_filesystem_daily", p.filesystem_days),
        ("external_check_hours", p.external_check_hours),
        ("host_availability_daily", p.availability),
        ("snmp_traffic", p.snmp_traffic),
        ("ai_runs", p.ai_runs),
        ("ai_calls", p.ai_calls),
        ("runbook_runs", p.runbook_outputs),
    ] {
        metrics::counter!("invoker_retention_deleted_rows_total", "table" => table).increment(n);
    }
    failed.into_result(p)
}

pub async fn run_loop(pool: PgPool, cfg: RetentionConfig, mut stop: watch::Receiver<bool>) {
    loop {
        match run_once(&pool, &cfg).await {
            Ok(p) => tracing::info!(
                audit = p.audit,
                inventory_history = p.inventory_history,
                cve_history = p.cve_history,
                resolved_findings = p.resolved_findings,
                alerts = p.alerts,
                compliance = p.compliance,
                package_trend = p.package_trend,
                integration_events = p.integration_events,
                metric_days = p.metric_days,
                security_event_days = p.security_event_days,
                metrics_hourly = p.metrics_hourly,
                filesystem_days = p.filesystem_days,
                "retention pass complete"
            ),
            Err(e) => tracing::error!(error = %format!("{e:#}"), "retention pass failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(u64::from(cfg.interval_secs))) => {}
            _ = stop.changed() => break,
        }
    }
}
