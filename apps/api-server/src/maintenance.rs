//! Periodic housekeeping in the API process: expired session cleanup and
//! pool metrics. Heavier scheduled work moves to the worker in Sprint 4.

use std::time::Duration;

use invoker_database::repo::{
    alerts, container_metrics, device_metrics, metrics as host_metrics, security_events, sessions,
};
use invoker_database::scope;
use invoker_observability::names;

use crate::state::AppState;

/// How often the server notes that hosts can reach it.
const REACHABLE: Duration = Duration::from_secs(30);

pub fn spawn(state: AppState) {
    if state.agents.is_some() {
        let pool = state.pool.clone();
        tokio::spawn(scope::platform(async move {
            let mut tick = tokio::time::interval(REACHABLE);
            loop {
                tick.tick().await;
                if let Err(e) = alerts::note_reachable(&pool).await {
                    tracing::warn!(error = %e, "noting that hosts can reach the server failed");
                }
            }
        }));
    }
    let proxied = state.clone();
    tokio::spawn(scope::platform(async move {
        let mut tick = tokio::time::interval(crate::routes::proxy::REFRESH);
        loop {
            tick.tick().await;
            crate::routes::proxy::apply(&proxied).await;
        }
    }));
    tokio::spawn(scope::platform(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            match sessions::purge_expired(&state.pool, time::Duration::days(7)).await {
                Ok(n) if n > 0 => tracing::info!(removed = n, "purged expired sessions"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "session purge failed"),
            }
            if let Err(e) = state.login_limiter.purge().await {
                tracing::warn!(error = %e, "purging login attempts failed");
            }
            if let Err(e) = host_metrics::create_partitions(&state.pool).await {
                tracing::warn!(error = %e, "creating metric partitions failed");
            }
            if let Err(e) = container_metrics::create_partitions(&state.pool).await {
                tracing::warn!(error = %e, "creating partitions for containers failed");
            }
            if let Err(e) = device_metrics::create_partitions(&state.pool).await {
                tracing::warn!(error = %e, "creating partitions for devices failed");
            }
            if let Err(e) = security_events::create_partitions(&state.pool).await {
                tracing::warn!(error = %e, "creating partitions for security events failed");
            }
            let size = f64::from(state.pool.size());
            let idle = state.pool.num_idle() as f64;
            metrics::gauge!(names::DB_POOL_CONNECTIONS, "state" => "idle").set(idle);
            metrics::gauge!(names::DB_POOL_CONNECTIONS, "state" => "active").set(size - idle);
        }
    }));
}
