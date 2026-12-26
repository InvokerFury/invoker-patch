//! Runs of runbooks: closes those that will not finish any more and reports
//! failures of those that change a host.

use std::time::Duration;

use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::runbooks;
use sqlx::PgPool;
use tokio::sync::watch;

use crate::restarts::sentence;

const TICK: Duration = Duration::from_secs(15);

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    loop {
        if let Err(e) = tick(&pool).await {
            tracing::error!(error = %format!("{e:#}"), "runs of runbooks could not be followed up; retrying");
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}

/// Returns how many failures were reported.
pub async fn tick(pool: &PgPool) -> anyhow::Result<usize> {
    let mut tx = pool.begin().await?;
    runbooks::close_stale(&mut tx).await?;
    let failed = runbooks::take_failed(&mut tx).await?;
    for r in &failed {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "runbook.failed".into(),
                severity: "high".into(),
                dedup_key: format!("runbook.failed:{}", r.id),
                title: format!("{}: the runbook \"{}\" failed", r.hostname, r.name),
                summary: format!(
                    "{} See the run for what each step found.",
                    sentence(r.error.as_deref().unwrap_or("No reason was given"))
                ),
                details: serde_json::json!({ "hostname": r.hostname, "runbook": r.name, "run": r.id }),
                agent_id: Some(r.agent_id),
                informational: true,
                ..NewEvent::default()
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(failed.len())
}
