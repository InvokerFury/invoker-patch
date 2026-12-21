use std::sync::Arc;
use std::time::Duration;

use invoker_config::AppConfig;
use metrics_exporter_prometheus::PrometheusHandle;
use sqlx::PgPool;

use invoker_agent_protocol::replay::NonceCache;
use invoker_pki::AgentCa;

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
    /// Present when the agent channel is enabled.
    pub agents: Option<Arc<AgentRuntime>>,
    /// Encrypts stored credentials (notification channels). Disabled when
    /// no master key is configured; credentials can then not be saved.
    pub secrets: Arc<invoker_secrets::SecretBox>,
}

/// Agent-channel state: CA, replay cache and enrollment rate limiter.
pub struct AgentRuntime {
    pub ca: AgentCa,
    pub nonces: NonceCache,
    pub enroll_limiter: RateLimiter,
}

impl AgentRuntime {
    pub fn new(ca: AgentCa) -> Self {
        Self {
            ca,
            nonces: NonceCache::new(200_000),
            enroll_limiter: RateLimiter::new(20, Duration::from_secs(600)),
        }
    }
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
            agents: None,
            secrets: Arc::new(invoker_secrets::SecretBox::disabled()),
        }
    }

    pub fn with_secrets(mut self, secrets: invoker_secrets::SecretBox) -> Self {
        self.secrets = Arc::new(secrets);
        self
    }

    pub fn with_agents(mut self, runtime: AgentRuntime) -> Self {
        self.agents = Some(Arc::new(runtime));
        self
    }
}
