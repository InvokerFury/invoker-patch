//! CIS benchmark scans: queues the scheduled ones and closes those that
//! never got an answer.

use std::time::Duration;

use invoker_audit::{Actor, AuditEvent};
use invoker_database::repo::benchmarks;
use sqlx::PgPool;
use tokio::sync::watch;

const TICK: Duration = Duration::from_secs(60);
/// Queued per tick, so that a large fleet does not start all at once.
const PER_TICK: i64 = 50;

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = stop.changed() => return,
        }
        if let Err(e) = tick(&pool).await {
            tracing::error!(error = %format!("{e:#}"), "benchmark scans could not be scheduled; retrying next tick");
        }
    }
}

/// Returns how many scans were queued.
pub async fn tick(pool: &PgPool) -> anyhow::Result<u64> {
    let mut tx = pool.begin().await?;
    let lost = benchmarks::close_lost(&mut tx).await?;
    let queued = benchmarks::request_due(&mut tx, PER_TICK).await?;
    if queued > 0 {
        invoker_audit::record(
            &mut *tx,
            &Actor::system(),
            &AuditEvent::new("benchmark.scan")
                .target("benchmark", "schedule")
                .details(serde_json::json!({ "queued": queued })),
        )
        .await?;
    }
    tx.commit().await?;
    if lost + queued > 0 {
        tracing::info!(queued, lost, "benchmark scans");
    }
    Ok(queued)
}
