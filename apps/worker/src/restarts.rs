//! Requested service restarts: closes those that will not finish any more
//! and reports failures.

use std::time::Duration;

use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::restarts;
use sqlx::PgPool;
use tokio::sync::watch;

const TICK: Duration = Duration::from_secs(15);

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    loop {
        if let Err(e) = tick(&pool).await {
            tracing::error!(error = %format!("{e:#}"), "service restarts could not be followed up; retrying");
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
    restarts::close_stale(&mut tx).await?;
    let failed = restarts::take_failed(&mut tx).await?;
    for r in &failed {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "service_restart.failed".into(),
                severity: "high".into(),
                dedup_key: format!("service_restart.failed:{}", r.id),
                title: format!("{}: restarting services failed", r.hostname),
                summary: format!(
                    "{} Requested: {}. Check the services on the host.",
                    sentence(r.error.as_deref().unwrap_or("No reason was given")),
                    r.services.join(", ")
                ),
                details: serde_json::json!({ "hostname": r.hostname, "services": r.services, "results": r.results }),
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

/// The agent writes its reasons as "not restarted: nginx".
pub(crate) fn sentence(s: &str) -> String {
    let s = s.trim_end_matches('.');
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| {
        format!("{}{}.", f.to_uppercase(), c.as_str())
    })
}
