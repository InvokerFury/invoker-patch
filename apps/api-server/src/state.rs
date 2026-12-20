use std::sync::Arc;
use std::time::Duration;

use invoker_config::AppConfig;
use metrics_exporter_prometheus::PrometheusHandle;
use sqlx::PgPool;

use crate::rate_limit::RateLimiter;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub cfg: Arc<AppConfig>,
    pub metrics: Option<PrometheusHandle>,
    /// Failed logins per username+IP.
    pub login_limiter: Arc<RateLimiter>,
    /// Failed logins per IP across usernames (password spraying), 4x looser to tolerate NAT.
    pub ip_limiter: Arc<RateLimiter>,
}

impl AppState {
    pub fn new(pool: PgPool, cfg: AppConfig, metrics: Option<PrometheusHandle>) -> Self {
        let window = Duration::from_secs(cfg.auth.login_window_secs);
        let limiter = RateLimiter::new(cfg.auth.login_max_attempts, window);
        let ip_limiter = RateLimiter::new(cfg.auth.login_max_attempts.saturating_mul(4), window);
        Self {
            pool,
            cfg: Arc::new(cfg),
            metrics,
            login_limiter: Arc::new(limiter),
            ip_limiter: Arc::new(ip_limiter),
        }
    }
}
