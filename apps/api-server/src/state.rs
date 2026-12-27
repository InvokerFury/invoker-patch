use std::sync::Arc;
use std::time::{Duration, Instant};

use invoker_config::AppConfig;
use metrics_exporter_prometheus::PrometheusHandle;
use sqlx::PgPool;

use invoker_agent_protocol::replay::NonceCache;
use invoker_pki::AgentCa;

use crate::live::LiveHub;
use crate::rate_limit::{EventLimiter, GuessLimiter, RateLimiter};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub cfg: Arc<AppConfig>,
    pub metrics: Option<PrometheusHandle>,
    /// Failed logins per username+IP.
    pub login_limiter: Arc<GuessLimiter>,
    /// Failed logins per IP across usernames (password spraying), 4x looser to tolerate NAT.
    pub ip_limiter: Arc<GuessLimiter>,
    /// Present when the agent channel is enabled.
    pub agents: Option<Arc<AgentRuntime>>,
    /// Encrypts stored credentials (notification channels). Disabled when
    /// no master key is configured; credentials can then not be saved.
    pub secrets: Arc<invoker_secrets::SecretBox>,
    /// Pushes changes to open dashboards; idle until [`LiveHub::run`].
    pub live: Arc<LiveHub>,
    /// Single sign-on, when configured.
    pub oidc: Option<Arc<crate::oidc::Provider>>,
    /// Security events that a source may still send in this minute.
    pub event_limiter: Arc<EventLimiter>,
    /// Bounds concurrent writes of webhooks, so that they leave connections
    /// for the dashboard.
    pub event_slots: Arc<tokio::sync::Semaphore>,
    /// Bounds searches in security events, which can take seconds each.
    pub search_slots: Arc<tokio::sync::Semaphore>,
    /// Bounds password hashes at the same time, see [`crate::hashing`].
    pub hash_slots: Arc<tokio::sync::Semaphore>,
    /// Refused changes of a user that still go to the audit log.
    pub refusal_limiter: Arc<RateLimiter>,
    /// The public answer with the organization's name and logo.
    pub branding: Arc<tokio::sync::Mutex<Option<(Instant, axum::body::Bytes)>>>,
}

/// Metric reports written at the same time. One takes a few milliseconds.
const METRICS_SLOTS: usize = 4;

/// Webhook requests that write events at the same time.
const EVENT_SLOTS: usize = 4;

/// Searches in security events at the same time, of all users.
const SEARCH_SLOTS: usize = 4;

/// Refused changes of one user that are audited in [`REFUSALS_WINDOW`].
const REFUSALS: u32 = 20;
const REFUSALS_WINDOW: Duration = Duration::from_secs(600);

/// Agent-channel state: CA, replay cache and enrollment rate limiter.
pub struct AgentRuntime {
    pub ca: AgentCa,
    pub nonces: NonceCache,
    pub enroll_limiter: RateLimiter,
    /// Bounds concurrent inventory writes so a reconnect storm cannot take
    /// every database connection (heartbeats and the dashboard keep theirs).
    pub inventory_slots: Arc<tokio::sync::Semaphore>,
    /// The same for metrics, apart from inventory: a slow inventory write
    /// does not hold up samples.
    pub metrics_slots: Arc<tokio::sync::Semaphore>,
}

impl AgentRuntime {
    pub fn new(ca: AgentCa) -> Self {
        Self {
            ca,
            nonces: NonceCache::new(200_000),
            enroll_limiter: RateLimiter::new(20, Duration::from_secs(600)),
            inventory_slots: Arc::new(tokio::sync::Semaphore::new(8)),
            metrics_slots: Arc::new(tokio::sync::Semaphore::new(METRICS_SLOTS)),
        }
    }
}

impl AppState {
    pub fn new(pool: PgPool, cfg: AppConfig, metrics: Option<PrometheusHandle>) -> Self {
        let window = Duration::from_secs(cfg.auth.login_window_secs);
        let limiter = GuessLimiter::new(pool.clone(), cfg.auth.login_max_attempts, window);
        let ip_limiter = GuessLimiter::new(
            pool.clone(),
            cfg.auth.login_max_attempts.saturating_mul(4),
            window,
        );
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Self {
            hash_slots: Arc::new(tokio::sync::Semaphore::new(cores.max(2))),
            refusal_limiter: Arc::new(RateLimiter::new(REFUSALS, REFUSALS_WINDOW)),
            event_limiter: Arc::new(EventLimiter::new(cfg.security_events.max_events_per_minute)),
            event_slots: Arc::new(tokio::sync::Semaphore::new(EVENT_SLOTS)),
            search_slots: Arc::new(tokio::sync::Semaphore::new(SEARCH_SLOTS)),
            pool,
            cfg: Arc::new(cfg),
            metrics,
            login_limiter: Arc::new(limiter),
            ip_limiter: Arc::new(ip_limiter),
            agents: None,
            secrets: Arc::new(invoker_secrets::SecretBox::disabled()),
            live: Arc::default(),
            oidc: None,
            branding: Arc::default(),
        }
    }

    pub fn with_secrets(mut self, secrets: invoker_secrets::SecretBox) -> Self {
        self.secrets = Arc::new(secrets);
        self
    }

    pub fn with_oidc(mut self, provider: Option<crate::oidc::Provider>) -> Self {
        self.oidc = provider.map(Arc::new);
        self
    }

    pub fn with_agents(mut self, mut runtime: AgentRuntime) -> Self {
        runtime.inventory_slots = Arc::new(tokio::sync::Semaphore::new(
            self.cfg.agent.max_concurrent_inventory.max(1),
        ));
        self.agents = Some(Arc::new(runtime));
        self
    }
}
