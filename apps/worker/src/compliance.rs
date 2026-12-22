//! History snapshots: hourly fleet package totals, and daily compliance.
//!
//! Compliance: snapshot every host's SLA status so the
//! dashboard and reports can show trends. A snapshot replaces the same
//! UTC day's row, so the last run of the day wins.

use std::time::Duration;

use invoker_database::repo::{compliance, fleet};
use sqlx::PgPool;
use tokio::sync::watch;

/// How often today's snapshot is refreshed.
pub const INTERVAL: Duration = Duration::from_secs(3600);

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    loop {
        match compliance::snapshot(&pool).await {
            Ok(n) => {
                metrics::counter!("invoker_compliance_snapshots_total").increment(1);
                tracing::debug!(hosts = n, "compliance snapshot written");
            }
            Err(e) => {
                metrics::counter!("invoker_compliance_snapshot_failures_total").increment(1);
                tracing::error!(error = %e, "compliance snapshot failed");
            }
        }
        if let Err(e) = fleet::snapshot_packages(&pool).await {
            metrics::counter!("invoker_package_snapshot_failures_total").increment(1);
            tracing::error!(error = %e, "fleet package snapshot failed");
        }
        tokio::select! {
            _ = tokio::time::sleep(INTERVAL) => {}
            _ = stop.changed() => break,
        }
    }
}
