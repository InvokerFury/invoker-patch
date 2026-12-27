//! Collects evidence for security frameworks. What is due is decided per
//! customer and collector, so a pass that finds nothing due is cheap.

use std::time::Duration;

use invoker_audit::{Actor, AuditEvent};
use invoker_database::repo::collectors;
use invoker_database::scope;
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

const INTERVAL: Duration = Duration::from_secs(3600);

/// The digests are in the audit log too, where a change of evidence and its
/// digest cannot hide.
async fn collect(pool: &PgPool) -> anyhow::Result<usize> {
    let mut tx = pool.begin().await?;
    let stored = collectors::collect(&mut tx, false).await?;
    for e in &stored {
        let event = AuditEvent::new("evidence.collect")
            .target("evidence", e.id.to_string())
            .details(serde_json::json!({ "title": e.title, "sha256": e.sha256 }));
        invoker_audit::record(&mut *tx, &Actor::system(), &event).await?;
    }
    tx.commit().await?;
    Ok(stored.len())
}

pub async fn run_once(pool: &PgPool) -> anyhow::Result<usize> {
    let tenants: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM tenants WHERE is_active ORDER BY created_at")
            .fetch_all(pool)
            .await?;
    let mut stored = 0;
    for t in tenants {
        // A problem with one customer's data does not hold up the others.
        match scope::tenant(t, collect(pool)).await {
            Ok(n) => stored += n,
            Err(e) => {
                metrics::counter!("invoker_evidence_failures_total").increment(1);
                tracing::error!(tenant = %t, error = %e, "collecting evidence failed");
            }
        }
    }
    metrics::counter!("invoker_evidence_collected_total").increment(stored as u64);
    Ok(stored)
}

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    loop {
        if let Err(e) = run_once(&pool).await {
            tracing::error!(error = %e, "collecting evidence failed");
        }
        tokio::select! {
            _ = tokio::time::sleep(INTERVAL) => {}
            _ = stop.changed() => break,
        }
    }
}
