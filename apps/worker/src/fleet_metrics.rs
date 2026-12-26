//! Fleet-wide Prometheus gauges for Grafana: agent health, open
//! vulnerabilities, compliance, intelligence freshness and patch job
//! status. The values come from the database, so they describe the whole
//! deployment no matter how many API or worker processes run; scrape one
//! worker only, or aggregate with `max`, to avoid double counting.
//!
//! Labels are bounded (fixed status and severity names, and one label per
//! configured intelligence provider). There are no per-host labels, so the
//! series count does not grow with the fleet.

use std::time::{Duration, Instant};

use invoker_database::repo::{agents, compliance, cves, patches, vulns};
use metrics::gauge;
use sqlx::PgPool;
use tokio::sync::watch;

/// How often the gauges are refreshed.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// Every patch job status, so a status that empties drops back to 0.
pub const JOB_STATUSES: &[&str] = &[
    "planning",
    "awaiting_approval",
    "approved",
    "rejected",
    "running",
    "completed",
    "completed_with_failures",
    "failed",
    "cancelled",
];

/// Every patch target status.
pub const TARGET_STATUSES: &[&str] = &[
    "planning",
    "planned",
    "nothing_to_do",
    "plan_failed",
    "queued",
    "running",
    "verifying",
    "checking",
    "verified",
    "failed",
    "plan_changed",
    "rejected",
    "timed_out",
    "verification_failed",
    "health_failed",
    "cancelled",
    "skipped",
];

#[derive(Clone, Copy)]
pub struct Settings {
    pub offline_after_secs: i64,
    pub stale_after_intervals: u32,
}

pub async fn run_loop(pool: PgPool, settings: Settings, mut stop: watch::Receiver<bool>) {
    loop {
        let started = Instant::now();
        match refresh(&pool, settings).await {
            Ok(()) => {
                gauge!("invoker_fleet_metrics_last_success_timestamp_seconds")
                    .set(time::OffsetDateTime::now_utc().unix_timestamp() as f64);
                gauge!("invoker_fleet_metrics_duration_seconds")
                    .set(started.elapsed().as_secs_f64());
            }
            Err(e) => {
                metrics::counter!("invoker_fleet_metrics_failures_total").increment(1);
                tracing::warn!(error = %e, "refreshing fleet metrics failed");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(INTERVAL) => {}
            _ = stop.changed() => break,
        }
    }
}

/// Query the database and set every fleet gauge once.
pub async fn refresh(pool: &PgPool, s: Settings) -> anyhow::Result<()> {
    let fleet = agents::summary(pool, s.offline_after_secs, None).await?;
    for (state, n) in [
        ("online", fleet.online),
        ("offline", fleet.offline),
        ("revoked", fleet.revoked),
    ] {
        gauge!("invoker_agents", "state" => state).set(n as f64);
    }
    gauge!("invoker_hosts_reboot_required").set(fleet.reboot_required as f64);
    gauge!("invoker_hosts_end_of_life").set(fleet.end_of_life as f64);
    gauge!("invoker_hosts_support_ending_soon").set(fleet.support_ending_soon as f64);
    gauge!("invoker_hosts_with_security_updates").set(fleet.with_security_updates as f64);
    gauge!("invoker_security_updates_available").set(fleet.security_updates as f64);
    gauge!("invoker_hosts_stale_update_data").set(fleet.stale_update_data as f64);

    let v = vulns::summary(pool, None).await?;
    for (sev, n) in [
        ("critical", v.critical),
        ("high", v.high),
        ("medium", v.medium),
        ("low", v.low),
        ("unscored", v.unscored),
    ] {
        gauge!("invoker_vulnerable_cves", "severity" => sev).set(n as f64);
    }
    for (risk, n) in [
        ("critical", v.risk_critical),
        ("high", v.risk_high),
        ("medium", v.risk_medium),
        ("low", v.risk_low),
    ] {
        gauge!("invoker_open_findings", "risk" => risk).set(n as f64);
    }
    gauge!("invoker_vulnerable_cves_kev").set(v.kev as f64);
    gauge!("invoker_open_findings_overdue").set(v.overdue as f64);
    gauge!("invoker_hosts_affected").set(v.affected_hosts as f64);
    gauge!("invoker_hosts_unassessed").set(v.hosts_unassessed as f64);
    gauge!("invoker_findings_resolved_30d").set(v.resolved_30d as f64);

    let c = compliance::summary(pool, &compliance::Scope::default()).await?;
    gauge!("invoker_hosts_assessed").set(c.hosts_assessed as f64);
    gauge!("invoker_hosts_compliant").set(c.hosts_compliant as f64);
    // No assessed hosts means no percentage, not 0% or 100%: leave it unset
    // by reporting NaN, which Prometheus and Grafana show as no value.
    gauge!("invoker_compliance_ratio").set(c.compliance_percent.map_or(f64::NAN, |p| p / 100.0));
    gauge!("invoker_unpatched_critical_assets").set(c.unpatched_critical_assets as f64);

    let sources = cves::list_sources(pool, s.stale_after_intervals).await?;
    let now = time::OffsetDateTime::now_utc();
    for src in &sources {
        let labels = [("provider", src.provider.clone())];
        gauge!("invoker_intel_source_enabled", &labels).set(f64::from(u8::from(src.enabled)));
        gauge!("invoker_intel_source_stale", &labels).set(f64::from(u8::from(src.stale)));
        gauge!("invoker_intel_source_consecutive_failures", &labels)
            .set(f64::from(src.consecutive_failures));
        let age = src
            .last_success_at
            .map_or(f64::NAN, |t| (now - t).as_seconds_f64().max(0.0));
        gauge!("invoker_intel_source_age_seconds", &labels).set(age);
    }

    let jobs = patches::job_status_counts(pool).await?;
    for status in JOB_STATUSES {
        let n = jobs
            .iter()
            .find(|(s, _)| s == status)
            .map_or(0, |(_, n)| *n);
        gauge!("invoker_patch_jobs", "status" => *status).set(n as f64);
    }
    let targets = patches::target_status_counts(pool).await?;
    for status in TARGET_STATUSES {
        let n = targets
            .iter()
            .find(|(s, _)| s == status)
            .map_or(0, |(_, n)| *n);
        gauge!("invoker_patch_targets", "status" => *status).set(n as f64);
    }
    Ok(())
}
