//! Keeps the worker on the outbound proxy chosen in the dashboard.

use std::time::Duration;

use invoker_database::repo::proxy::{self, SEAL_CONTEXT};
use invoker_secrets::SecretBox;
use sqlx::PgPool;
use tokio::sync::watch;

const TICK: Duration = Duration::from_secs(15);

/// Whether a stored password must be decrypted.
pub async fn needs_key(pool: &PgPool) -> invoker_database::DbResult<bool> {
    Ok(proxy::get(pool)
        .await?
        .is_some_and(|p| p.password.is_some()))
}

pub async fn refresh(pool: &PgPool, secrets: &SecretBox) -> invoker_database::DbResult<()> {
    proxy::apply(pool, |sealed| {
        secrets
            .open(SEAL_CONTEXT, sealed)
            .map_err(|e| e.to_string())
    })
    .await
}

pub async fn run_loop(
    pool: PgPool,
    secrets: std::sync::Arc<SecretBox>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
        if let Err(e) = refresh(&pool, &secrets).await {
            tracing::warn!(error = %e, "could not read the outbound proxy");
        }
    }
}
