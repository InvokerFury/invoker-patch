//! Logging, tracing and metrics initialisation shared by all binaries.

use anyhow::Context;
use invoker_config::{LogConfig, LogFormat};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

/// Install the global tracing subscriber. `RUST_LOG` overrides the configured filter.
pub fn init_tracing(cfg: &LogConfig) -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&cfg.filter))
        .context("invalid log filter")?;
    let registry = tracing_subscriber::registry().with(filter);
    match cfg.format {
        LogFormat::Json => registry
            .with(
                fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(true),
            )
            .try_init(),
        LogFormat::Pretty => registry.with(fmt::layer()).try_init(),
    }
    .context("tracing subscriber already installed")
}

/// Install the Prometheus recorder and return a handle used to render `/metrics`.
pub fn init_metrics() -> anyhow::Result<PrometheusHandle> {
    let handle = PrometheusBuilder::new()
        .set_buckets(&[
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
        ])
        .context("invalid histogram buckets")?
        // From an alert to its message: seconds to hours, not milliseconds.
        .set_buckets_for_metric(
            Matcher::Full(names::NOTIFICATION_LATENCY.into()),
            &[1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0, 3600.0, 21600.0],
        )
        .context("invalid histogram buckets")?
        .install_recorder()
        .context("metrics recorder already installed")?;
    describe_metrics();
    Ok(handle)
}

/// Metric names used across the platform, kept in one place.
pub mod names {
    pub const HTTP_REQUESTS_TOTAL: &str = "invoker_http_requests_total";
    pub const HTTP_REQUEST_DURATION: &str = "invoker_http_request_duration_seconds";
    pub const LOGIN_ATTEMPTS_TOTAL: &str = "invoker_login_attempts_total";
    pub const NOTIFICATION_LATENCY: &str = "invoker_notification_latency_seconds";
    pub const DB_POOL_CONNECTIONS: &str = "invoker_db_pool_connections";
}

fn describe_metrics() {
    metrics::describe_counter!(
        names::HTTP_REQUESTS_TOTAL,
        "HTTP requests by route and status"
    );
    metrics::describe_histogram!(
        names::HTTP_REQUEST_DURATION,
        metrics::Unit::Seconds,
        "HTTP request latency by route"
    );
    metrics::describe_counter!(names::LOGIN_ATTEMPTS_TOTAL, "Login attempts by outcome");
    metrics::describe_gauge!(
        names::DB_POOL_CONNECTIONS,
        "Database pool connections by state"
    );
}

/// Whether a `/metrics` request may be served. With no token configured the
/// endpoint is open; otherwise `Authorization: Bearer <token>` must match
/// (compared in constant time).
pub fn metrics_authorized(authorization: Option<&str>, token: Option<&str>) -> bool {
    use subtle::ConstantTimeEq;
    let Some(token) = token else {
        return true;
    };
    let Some(given) = authorization.and_then(|v| v.strip_prefix("Bearer ")) else {
        return false;
    };
    given.as_bytes().ct_eq(token.as_bytes()).into()
}

#[cfg(test)]
mod metrics_auth_tests {
    use super::metrics_authorized;

    #[test]
    fn token_is_optional_and_exact() {
        let t = "0123456789abcdef0123456789abcdef";
        assert!(metrics_authorized(None, None));
        assert!(metrics_authorized(Some("Bearer x"), None));
        assert!(!metrics_authorized(None, Some(t)));
        assert!(!metrics_authorized(Some("Bearer wrong"), Some(t)));
        assert!(!metrics_authorized(Some(t), Some(t)));
        assert!(metrics_authorized(Some(&format!("Bearer {t}")), Some(t)));
    }
}
