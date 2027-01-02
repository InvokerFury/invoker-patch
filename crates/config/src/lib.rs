//! Configuration loading for Invoker Patch services.
//!
//! Values are layered: built-in defaults, then an optional TOML file, then
//! environment variables prefixed with `INVOKER_` (nested keys use `__`, e.g.
//! `INVOKER_DATABASE__URL`). Secrets such as the database URL must come from
//! the environment or a root-only file, never from the repository.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to load configuration: {0}")]
    Load(#[from] Box<figment::Error>),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Socket address the HTTP server binds to.
    pub bind: SocketAddr,
    /// Directory holding the built web frontend (index.html + wasm). Optional.
    pub frontend_dir: Option<PathBuf>,
    /// Maximum request body in bytes.
    pub max_body_bytes: usize,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Number of reverse proxies in front of the server whose
    /// `X-Forwarded-For` entries are trusted for client IPs. 0 = none.
    pub trusted_proxy_hops: usize,
    /// Bearer token required on `/metrics` of the API and worker. Unset means
    /// the endpoint is open (keep it on an internal network). At least 32 chars.
    pub metrics_token: Option<String>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind", &self.bind)
            .field("frontend_dir", &self.frontend_dir)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("trusted_proxy_hops", &self.trusted_proxy_hops)
            .field(
                "metrics_token",
                &self.metrics_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            frontend_dir: None,
            max_body_bytes: 2 * 1024 * 1024,
            request_timeout_secs: 30,
            trusted_proxy_hops: 0,
            metrics_token: None,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// PostgreSQL connection URL. Contains credentials: never log it.
    pub url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout_secs: u64,
    /// Run pending migrations when the server starts.
    pub run_migrations: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            max_connections: 20,
            min_connections: 1,
            acquire_timeout_secs: 5,
            run_migrations: true,
        }
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &"<redacted>")
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout_secs", &self.acquire_timeout_secs)
            .field("run_migrations", &self.run_migrations)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Session expires after this many minutes without activity.
    pub session_idle_minutes: i64,
    /// Session expires this many hours after login regardless of activity.
    pub session_absolute_hours: i64,
    /// Set the `Secure` attribute on cookies. Only disable for local HTTP dev.
    pub cookie_secure: bool,
    /// Failed logins allowed per username+IP inside the window.
    pub login_max_attempts: u32,
    pub login_window_secs: u64,
    pub password_min_length: usize,
    /// Users must set up two-factor login before they can use the dashboard.
    /// API tokens are not affected.
    pub require_two_factor: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_idle_minutes: 30,
            session_absolute_hours: 12,
            cookie_secure: true,
            login_max_attempts: 5,
            login_window_secs: 900,
            password_min_length: 12,
            require_two_factor: false,
        }
    }
}

/// Single sign-on with an OpenID Connect provider, such as Keycloak,
/// Microsoft Entra ID, Google Workspace, Okta or Authentik.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    /// Exactly as the provider names itself. Empty turns single sign-on off.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Registered at the provider. Empty means
    /// `<notifications.public_url>/api/v1/auth/oidc/callback`.
    pub redirect_url: String,
    /// Label of the button on the login page.
    pub display_name: String,
    pub scopes: Vec<String>,
    /// Claim a new account is named after.
    pub username_claim: String,
    pub groups_claim: String,
    /// `group=role` pairs. When set, the roles of accounts created by single
    /// sign-on follow the groups at every login.
    pub role_map: Vec<String>,
    /// Role for people whose groups match no pair. Empty refuses them.
    pub default_role: String,
    /// Create an account at the first login. Otherwise only users who
    /// connected their account under *My account* can sign in this way.
    pub create_users: bool,
    /// Additional CA certificate(s) for a provider with a private CA.
    pub ca_file: Option<PathBuf>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            redirect_url: String::new(),
            display_name: "Single sign-on".into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            username_claim: "preferred_username".into(),
            groups_claim: "groups".into(),
            role_map: vec![],
            default_role: String::new(),
            create_users: true,
            ca_file: None,
        }
    }
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("role_map", &self.role_map)
            .field("default_role", &self.default_role)
            .field("create_users", &self.create_users)
            .finish_non_exhaustive()
    }
}

impl OidcConfig {
    pub fn is_enabled(&self) -> bool {
        !self.issuer.is_empty()
    }

    /// The `group=role` pairs. A group name may itself contain `=`.
    pub fn role_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.role_map
            .iter()
            .filter_map(|p| p.rsplit_once('='))
            .map(|(g, r)| (g.trim(), r.trim()))
    }
}

/// `https`, or `http` to this machine for development.
pub fn is_https_or_loopback(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let host = url
        .strip_prefix("http://")
        .filter(|r| !r.contains('@'))
        .and_then(|r| r.split(['/', ':', '?', '#']).next());
    matches!(host, Some("127.0.0.1" | "localhost"))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub format: LogFormat,
    /// `tracing_subscriber::EnvFilter` directive, e.g. `info,sqlx=warn`.
    pub filter: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            filter: "info,sqlx=warn,tower_http=info".into(),
        }
    }
}

/// Agent channel (mTLS listener) and enrollment settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentChannelConfig {
    /// Enable agent enrollment and the mTLS agent listener.
    pub enabled: bool,
    /// Socket address of the mTLS listener (separate from the dashboard API).
    pub bind: SocketAddr,
    /// URL agents use to reach the listener, e.g. `https://patch.example.com:8443`.
    pub public_endpoint: String,
    /// DNS names / IPs placed in the listener's server certificate.
    pub server_names: Vec<String>,
    /// Directory holding the agent CA and job-signing keys (mode 0700).
    pub pki_dir: PathBuf,
    /// Lifetime of agent client certificates; agents renew at two thirds.
    pub cert_validity_days: i64,
    pub heartbeat_interval_secs: u32,
    pub inventory_interval_secs: u32,
    /// Seconds between two samples of CPU, memory, disk and network use;
    /// 0 turns them off, otherwise 15 to 3600.
    pub metrics_interval_secs: u32,
    /// An agent is shown offline after this long without a heartbeat, but
    /// never before three heartbeats are missing.
    pub offline_after_secs: i64,
    /// Maximum decompressed request body on the agent channel.
    pub max_body_bytes: usize,
    /// Open agent connections at most; further connections are dropped.
    pub max_connections: usize,
    /// Close an agent connection after this long without a request, so idle
    /// keep-alive connections do not hold connection slots between
    /// heartbeats. Keep it below `heartbeat_interval_secs`.
    pub idle_timeout_secs: u64,
    /// Inventory reports written at the same time. Further reports wait up to
    /// 5 s, then get 429 and the agent retries later. Keep it well below
    /// `database.max_connections`.
    pub max_concurrent_inventory: usize,
    /// Base64 Ed25519 public keys whose signatures the server accepts on
    /// uploaded agent releases. Empty disables release uploads. Agents check
    /// signatures again against their own configured keys.
    pub release_keys: Vec<String>,
}

impl AgentChannelConfig {
    /// From here on a host counts as offline, in the dashboard, the API and
    /// the alerts alike. One heartbeat may be late or lost, whatever the
    /// interval is.
    pub fn silent_secs(&self) -> i64 {
        self.offline_after_secs
            .max(3 * i64::from(self.heartbeat_interval_secs))
    }

    /// A newest sample older than this says nothing about a host now.
    /// Samples travel with heartbeats.
    pub fn metrics_stale_secs(&self) -> i64 {
        let interval = self.metrics_interval_secs.max(self.heartbeat_interval_secs);
        self.offline_after_secs.max(3 * i64::from(interval))
    }
}

impl Default for AgentChannelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: SocketAddr::from(([0, 0, 0, 0], 8443)),
            public_endpoint: String::new(),
            server_names: vec!["localhost".into()],
            pki_dir: PathBuf::from("/var/lib/invoker/pki"),
            cert_validity_days: 30,
            heartbeat_interval_secs: 60,
            inventory_interval_secs: 3600,
            metrics_interval_secs: 60,
            offline_after_secs: 180,
            max_body_bytes: 32 * 1024 * 1024,
            max_connections: 4096,
            idle_timeout_secs: 30,
            max_concurrent_inventory: 8,
            release_keys: Vec::new(),
        }
    }
}

/// One external intelligence feed.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FeedConfig {
    pub enabled: bool,
    /// HTTPS URL of the feed. Point it at an internal mirror for air-gapped sites.
    pub url: String,
    /// Tried when `url` fails. Unset uses the official copy, if there is one
    /// and `url` is the standard address. Empty turns it off.
    pub fallback_url: Option<String>,
    /// Seconds between successful synchronisations.
    pub interval_secs: u32,
}

/// CISA's KEV catalog, and the copy CISA publishes on GitHub. `cisa.gov`
/// refuses the addresses of some cloud providers.
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const KEV_FALLBACK_URL: &str =
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";

impl FeedConfig {
    /// The address to try when `url` fails.
    pub fn fallback(&self) -> Option<&str> {
        match self.fallback_url.as_deref() {
            Some("") => None,
            Some(url) => Some(url),
            None => (self.url == KEV_URL).then_some(KEV_FALLBACK_URL),
        }
    }
}

impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: String::new(),
            fallback_url: None,
            interval_secs: 86_400,
        }
    }
}

/// NVD CVE API 2.0 settings.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NvdConfig {
    pub enabled: bool,
    /// Base URL of the CVE API, e.g. an internal mirror.
    pub url: String,
    pub interval_secs: u32,
    /// Optional NVD API key (raises the rate limit from 5 to 50 requests per
    /// 30 s). Secret: set it through `INVOKER_INTEL__NVD__API_KEY`.
    pub api_key: Option<String>,
    /// Results per page (NVD maximum 2000).
    pub page_size: u32,
    /// Pause between requests. 0 picks the NVD recommendation (6 s without a
    /// key, 0.6 s with one).
    pub request_interval_ms: u64,
    /// Pages fetched per run; a long initial sync continues in the next run.
    pub max_pages_per_run: u32,
}

impl Default for NvdConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: "https://services.nvd.nist.gov/rest/json/cves/2.0".into(),
            interval_secs: 2 * 3600,
            api_key: None,
            page_size: 2000,
            request_interval_ms: 0,
            max_pages_per_run: 100,
        }
    }
}

impl fmt::Debug for NvdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvdConfig")
            .field("enabled", &self.enabled)
            .field("url", &self.url)
            .field("interval_secs", &self.interval_secs)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("page_size", &self.page_size)
            .field("request_interval_ms", &self.request_interval_ms)
            .field("max_pages_per_run", &self.max_pages_per_run)
            .finish()
    }
}

impl NvdConfig {
    pub fn request_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis(match (self.request_interval_ms, &self.api_key) {
            (0, Some(_)) => 600,
            (0, None) => 6000,
            (ms, _) => ms,
        })
    }
}

/// Distribution advisories from the OSV bulk export.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OsvConfig {
    pub enabled: bool,
    /// Bucket base URL, e.g. an internal mirror with the same layout.
    pub url: String,
    pub interval_secs: u32,
    /// `debian`, `ubuntu`, `redhat`, `rocky`, `almalinux`.
    pub ecosystems: Vec<String>,
    /// Cap for an `all.zip` archive streamed to a temporary file
    /// (Ubuntu's is about 1 GB).
    pub max_archive_bytes: u64,
    /// Above this many changed records an incremental run reloads the archive.
    pub max_incremental_records: u32,
}

impl Default for OsvConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: "https://osv-vulnerabilities.storage.googleapis.com".into(),
            interval_secs: 4 * 3600,
            ecosystems: ["debian", "ubuntu", "redhat", "rocky", "almalinux"]
                .map(String::from)
                .to_vec(),
            max_archive_bytes: 4 * 1024 * 1024 * 1024,
            max_incremental_records: 3000,
        }
    }
}

/// CVE intelligence worker settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntelConfig {
    /// Run feed synchronisation in the worker.
    pub enabled: bool,
    /// Health and Prometheus metrics listener of the worker.
    pub worker_bind: SocketAddr,
    /// Timeout for one complete feed download.
    pub http_timeout_secs: u64,
    /// Upper bound on any downloaded (decompressed) feed.
    pub max_download_bytes: u64,
    /// Attempts per run before the run is recorded as failed.
    pub max_attempts: u32,
    /// Sources older than this many multiples of their interval are flagged stale.
    pub stale_after_intervals: u32,
    /// CISA Known Exploited Vulnerabilities catalog (JSON).
    pub kev: FeedConfig,
    /// FIRST EPSS daily scores (gzip CSV).
    pub epss: FeedConfig,
    /// NVD CVE API 2.0 (descriptions, CVSS, dates, references).
    pub nvd: NvdConfig,
    /// Distribution security advisories (OSV).
    pub osv: OsvConfig,
    /// Oracle Linux advisories (ELSA) from Oracle's OVAL feed. `url` is the
    /// directory holding `com.oracle.elsa-ol<N>.xml.bz2`.
    pub oracle: FeedConfig,
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            worker_bind: SocketAddr::from(([127, 0, 0, 1], 9091)),
            http_timeout_secs: 300,
            max_download_bytes: 512 * 1024 * 1024,
            max_attempts: 4,
            stale_after_intervals: 3,
            kev: FeedConfig {
                url: KEV_URL.into(),
                interval_secs: 6 * 3600,
                ..FeedConfig::default()
            },
            epss: FeedConfig {
                url: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz".into(),
                interval_secs: 24 * 3600,
                ..FeedConfig::default()
            },
            nvd: NvdConfig::default(),
            osv: OsvConfig::default(),
            oracle: FeedConfig {
                url: "https://linux.oracle.com/security/oval".into(),
                interval_secs: 6 * 3600,
                ..FeedConfig::default()
            },
        }
    }
}

/// How long historical records are kept. Applied by the worker.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Audit log entries. 0 keeps them forever.
    pub audit_days: u32,
    /// Package inventory change history. 0 keeps it forever.
    pub inventory_history_days: u32,
    /// Material CVE changes (KEV, EPSS, severity). 0 keeps them forever.
    pub cve_history_days: u32,
    /// Resolved alerts and their delivery history. 0 keeps them forever.
    pub alerts_days: u32,
    /// Daily per-host compliance history. 0 keeps it forever.
    pub compliance_days: u32,
    /// Resolved integration problems and Wazuh alerts. 0 keeps them forever.
    pub integration_events_days: u32,
    /// Resource metrics of hosts, every sample. 0 keeps them forever,
    /// otherwise at least 2: charts of a day are drawn from them.
    pub metrics_days: u32,
    /// Hourly figures of the same metrics. 0 keeps them forever.
    pub metrics_hourly_days: u32,
    /// Uptime of hosts by day, and by hour of websites and ports (at least as
    /// long as `metrics_hourly_days`). 0 keeps it forever.
    pub availability_days: u32,
    /// Questions to the AI and their answers. 0 keeps them forever.
    pub ai_questions_days: u32,
    /// What the steps of runbooks printed, such as log lines. 0 keeps it
    /// forever. The runs themselves are kept.
    pub runbook_output_days: u32,
    /// Security events. 0 keeps them forever, otherwise at least 7: events
    /// that arrive late are stored up to 7 days back.
    pub security_events_days: u32,
    /// Evidence for security frameworks, counted from the day it expired. 0
    /// keeps it forever.
    pub evidence_days: u32,
    /// Seconds between retention passes.
    pub interval_secs: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            audit_days: 400,
            inventory_history_days: 365,
            cve_history_days: 730,
            alerts_days: 180,
            compliance_days: 730,
            integration_events_days: 90,
            metrics_days: 14,
            metrics_hourly_days: 180,
            availability_days: 800,
            ai_questions_days: 90,
            runbook_output_days: 30,
            security_events_days: 30,
            evidence_days: 1095,
            interval_secs: 6 * 3600,
        }
    }
}

/// Remediation targets per platform risk level, in days from first
/// detection. Defaults are a common starting point, not a compliance rule;
/// set them to the organisation's own policy.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SlaConfig {
    pub critical_days: u32,
    pub high_days: u32,
    pub medium_days: u32,
    pub low_days: u32,
}

impl Default for SlaConfig {
    fn default() -> Self {
        Self {
            critical_days: 1,
            high_days: 7,
            medium_days: 30,
            low_days: 90,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskConfig {
    pub sla: SlaConfig,
}

/// Patch job rules.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct PatchingConfig {
    /// Let the creator of a patch job approve it. Off by default: an
    /// approval must come from a second person.
    pub allow_self_approval: bool,
    /// How long hosts have to collect and run a dry-run.
    pub dry_run_deadline_minutes: u32,
}

impl Default for PatchingConfig {
    fn default() -> Self {
        Self {
            allow_self_approval: false,
            dry_run_deadline_minutes: 60,
        }
    }
}

/// Master key for secrets stored in the database (notification
/// credentials). It is taken from the first source that is set:
///
/// 1. `master_key` (`INVOKER_SECRETS__MASTER_KEY`), from the environment;
/// 2. OpenBao, when `openbao.enabled` (optional);
/// 3. `key_file`, created with a random key on first start (the default:
///    nothing to set up). API and worker must see the same file.
///
/// `previous_keys` (environment) only open values sealed before a rotation.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    pub master_key: Option<String>,
    pub previous_keys: Vec<String>,
    /// Key file used when neither the environment nor OpenBao provides a
    /// key. Empty: no file (credentials then cannot be stored).
    pub key_file: PathBuf,
    pub openbao: OpenBaoConfig,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            master_key: None,
            previous_keys: vec![],
            key_file: PathBuf::from("/var/lib/invoker/secrets/master.key"),
            openbao: OpenBaoConfig::default(),
        }
    }
}

impl fmt::Debug for SecretsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretsConfig")
            .field(
                "master_key",
                &self.master_key.as_ref().map(|_| "<redacted>"),
            )
            .field("previous_keys", &self.previous_keys.len())
            .field("key_file", &self.key_file)
            .field("openbao", &self.openbao)
            .finish()
    }
}

/// Optional: read the master key from an OpenBao (or Vault) KV v2 secret.
/// Authenticate with a token (`token`, or `token_file` written by an agent)
/// or with AppRole (`role_id` plus `secret_id` / `secret_id_file`).
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenBaoConfig {
    pub enabled: bool,
    /// e.g. `https://openbao.example.com:8200`
    pub address: String,
    pub namespace: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    pub role_id: Option<String>,
    pub secret_id: Option<String>,
    pub secret_id_file: Option<PathBuf>,
    /// AppRole auth mount.
    pub approle_mount: String,
    /// KV v2 mount and secret path, and the field holding the key.
    pub mount: String,
    pub path: String,
    pub field: String,
    /// Extra CA certificate (PEM) for a private OpenBao TLS certificate.
    pub ca_file: Option<PathBuf>,
    pub timeout_secs: u64,
}

impl Default for OpenBaoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: String::new(),
            namespace: None,
            token: None,
            token_file: None,
            role_id: None,
            secret_id: None,
            secret_id_file: None,
            approle_mount: "approle".into(),
            mount: "secret".into(),
            path: "invoker-patch".into(),
            field: "master_key".into(),
            ca_file: None,
            timeout_secs: 10,
        }
    }
}

impl fmt::Debug for OpenBaoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoConfig")
            .field("enabled", &self.enabled)
            .field("address", &self.address)
            .field("namespace", &self.namespace)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("token_file", &self.token_file)
            .field("role_id", &self.role_id)
            .field("secret_id", &self.secret_id.as_ref().map(|_| "<redacted>"))
            .field("secret_id_file", &self.secret_id_file)
            .field("approle_mount", &self.approle_mount)
            .field("mount", &self.mount)
            .field("path", &self.path)
            .field("field", &self.field)
            .field("ca_file", &self.ca_file)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// An address, or nothing for an empty text.
fn address<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<SocketAddr>, D::Error> {
    match Option::<String>::deserialize(d)?.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => s
            .parse()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("`{s}` is not an address with a port"))),
    }
}

/// Receiving security events. The webhook needs no setting.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityEventsConfig {
    /// Where the API listens for syslog over UDP, such as `0.0.0.0:5514`. Off
    /// when not set. Syslog is neither encrypted nor signed: only open it to
    /// networks that you trust.
    #[serde(deserialize_with = "address")]
    pub syslog_udp_bind: Option<SocketAddr>,
    /// The same over TCP.
    #[serde(deserialize_with = "address")]
    pub syslog_tcp_bind: Option<SocketAddr>,
    /// Events that one source may send, for each API process.
    pub max_events_per_minute: u32,
}

impl Default for SecurityEventsConfig {
    fn default() -> Self {
        Self {
            syslog_udp_bind: None,
            syslog_tcp_bind: None,
            max_events_per_minute: 6000,
        }
    }
}

/// Customers other than the operator of the installation.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomerConfig {
    /// Let their channels and integrations connect to private addresses. Only
    /// for customers that may reach the network of this server.
    pub private_destinations: bool,
}

/// Notification delivery.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationConfig {
    /// Deliver notifications from this worker.
    pub enabled: bool,
    /// Attempts per delivery before it is dead-lettered.
    pub max_attempts: u32,
    /// First retry delay; doubles per attempt up to `max_backoff_secs`.
    pub base_backoff_secs: u64,
    pub max_backoff_secs: u64,
    /// Dashboard address used for links in messages, e.g.
    /// `https://patch.example.com`. Links are left out when empty.
    pub public_url: String,
    /// Telegram Bot API base URL (change only for a proxy or tests).
    pub telegram_api_url: String,
    /// Timeout for one send.
    pub send_timeout_secs: u64,
    /// The worker calls this address once a minute while alerts are found and
    /// sent, and stops when they are not. A service outside this server that
    /// expects the call (Healthchecks, Uptime Kuma and others) then raises the
    /// alarm, which Invoker cannot do about itself. Empty turns it off.
    pub watchdog_url: String,
    /// Raise a "likely to be exploited" alert for open findings whose CVE
    /// has an EPSS probability at or above this (0..1).
    pub epss_alert_threshold: f64,
    /// Services that never raise `host.service_failed`, by unit name without
    /// `.service`. A trailing `*` matches any ending.
    pub ignored_services: Vec<String>,
    /// Raise `host.cpu_high` and `host.memory_high` when the mean of 15
    /// minutes reaches this percentage, and `host.disk_full` when a
    /// filesystem does. 0 turns an alert off.
    pub cpu_alert_percent: u32,
    pub memory_alert_percent: u32,
    pub disk_alert_percent: u32,
    /// Raise `host.disk_filling` when a filesystem is expected to be full
    /// within this many days. 0 turns it off.
    pub disk_full_alert_days: u32,
    /// Raise `host.load_high` when the mean load of 15 minutes reaches this
    /// many waiting or running tasks for each processor core. 0 turns it off.
    pub load_alert_per_core: f64,
    /// Raise `host.offline` when a host has not been heard of for this many
    /// minutes, but never before `agent.offline_after_secs` or three heartbeats. 0 turns it off.
    pub offline_alert_minutes: u32,
    /// Raise `host.swap_high` when the mean use of 15 minutes reaches this
    /// percentage. 0 turns it off.
    pub swap_alert_percent: u32,
    /// Raise `host.disk_slow` when a request to a disk takes this many
    /// milliseconds for 15 minutes. 0 turns it off.
    pub disk_latency_alert_ms: u32,
    /// Raise `host.interface_busy` when a network card uses this percentage
    /// of its speed for 15 minutes. 0 turns it off.
    pub interface_alert_percent: u32,
    /// Raise `host.interface_errors` when a network card has this many
    /// errors a second for 15 minutes. 0 turns it off.
    pub interface_errors_alert: f64,
    /// Network cards that never raise an alert. A trailing `*` matches any
    /// ending.
    pub ignored_interfaces: Vec<String>,
    /// Raise `host.limit_near` when this percentage of the processes or open
    /// files that the kernel allows is in use. 0 turns it off.
    pub kernel_limit_alert_percent: u32,
    /// Raise `host.clock_off` when the clock of a host is this many seconds
    /// away from that of the server. 0 turns it off.
    pub clock_alert_secs: u32,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 8,
            base_backoff_secs: 30,
            max_backoff_secs: 3600,
            public_url: String::new(),
            telegram_api_url: "https://api.telegram.org".into(),
            send_timeout_secs: 30,
            watchdog_url: String::new(),
            epss_alert_threshold: 0.5,
            ignored_services: vec!["getty@*".into(), "run-*".into()],
            cpu_alert_percent: 90,
            memory_alert_percent: 90,
            disk_alert_percent: 90,
            disk_full_alert_days: 7,
            load_alert_per_core: 2.0,
            offline_alert_minutes: 3,
            swap_alert_percent: 80,
            disk_latency_alert_ms: 50,
            interface_alert_percent: 90,
            interface_errors_alert: 2.0,
            ignored_interfaces: Vec::new(),
            kernel_limit_alert_percent: 80,
            clock_alert_secs: 30,
        }
    }
}

/// A limit of the alerts on hosts. The dashboard can set another one than the
/// configuration, for all hosts or for a group.
#[derive(Clone, Copy, Debug)]
pub struct AlertLimit {
    /// The name of the setting in `[notifications]`.
    pub name: &'static str,
    /// Lowest and highest value. 0 is allowed too, and turns the alert off.
    pub min: f64,
    pub max: f64,
    /// Without decimals.
    pub whole: bool,
}

impl AlertLimit {
    pub fn allows(&self, v: f64) -> bool {
        v == 0.0 || ((self.min..=self.max).contains(&v) && (!self.whole || v.fract() == 0.0))
    }

    /// Whichever of two values alerts first.
    pub fn stricter(&self, a: f64, b: f64) -> f64 {
        // For days until a disk is full, the one that looks further ahead.
        if a == 0.0 || b == 0.0 || self.name == "disk_full_alert_days" {
            a.max(b)
        } else {
            a.min(b)
        }
    }

    pub fn rule(&self) -> String {
        format!(
            "{} must be 0 or {} {} and {}",
            self.name,
            if self.whole {
                "a whole number between"
            } else {
                "between"
            },
            self.min,
            self.max
        )
    }
}

const fn alert_limit(name: &'static str, min: f64, max: f64, whole: bool) -> AlertLimit {
    AlertLimit {
        name,
        min,
        max,
        whole,
    }
}

/// In the order in which they are shown. A clock that is further away than
/// 240 seconds is refused anyway.
pub const ALERT_LIMITS: [AlertLimit; 12] = [
    alert_limit("cpu_alert_percent", 50.0, 100.0, true),
    alert_limit("memory_alert_percent", 50.0, 100.0, true),
    alert_limit("load_alert_per_core", 0.5, 100.0, false),
    alert_limit("swap_alert_percent", 50.0, 100.0, true),
    alert_limit("disk_alert_percent", 50.0, 100.0, true),
    alert_limit("disk_full_alert_days", 1.0, 60.0, true),
    alert_limit("disk_latency_alert_ms", 1.0, 1_000_000.0, true),
    alert_limit("interface_alert_percent", 50.0, 100.0, true),
    alert_limit("interface_errors_alert", 0.001, 1_000_000.0, false),
    alert_limit("kernel_limit_alert_percent", 50.0, 100.0, true),
    alert_limit("clock_alert_secs", 5.0, 240.0, true),
    alert_limit("offline_alert_minutes", 1.0, 1440.0, true),
];

impl AppConfig {
    /// The limits that can be set on this server. A host that is not
    /// offline yet is not reported as silent.
    pub fn alert_limits(&self) -> [AlertLimit; 12] {
        ALERT_LIMITS.map(|l| match l.name {
            "offline_alert_minutes" => AlertLimit {
                min: (self.agent.silent_secs() as f64 / 60.0)
                    .ceil()
                    .clamp(l.min, l.max),
                ..l
            },
            _ => l,
        })
    }
}

impl NotificationConfig {
    pub fn limit(&self, l: &AlertLimit) -> f64 {
        match l.name {
            "cpu_alert_percent" => self.cpu_alert_percent.into(),
            "memory_alert_percent" => self.memory_alert_percent.into(),
            "load_alert_per_core" => self.load_alert_per_core,
            "swap_alert_percent" => self.swap_alert_percent.into(),
            "disk_alert_percent" => self.disk_alert_percent.into(),
            "disk_full_alert_days" => self.disk_full_alert_days.into(),
            "disk_latency_alert_ms" => self.disk_latency_alert_ms.into(),
            "interface_alert_percent" => self.interface_alert_percent.into(),
            "interface_errors_alert" => self.interface_errors_alert,
            "kernel_limit_alert_percent" => self.kernel_limit_alert_percent.into(),
            "clock_alert_secs" => self.clock_alert_secs.into(),
            "offline_alert_minutes" => self.offline_alert_minutes.into(),
            other => unreachable!("no limit {other}"),
        }
    }

    /// `v` is one that [`AlertLimit::allows`].
    pub fn set_limit(&mut self, l: &AlertLimit, v: f64) {
        match l.name {
            "cpu_alert_percent" => self.cpu_alert_percent = v as u32,
            "memory_alert_percent" => self.memory_alert_percent = v as u32,
            "load_alert_per_core" => self.load_alert_per_core = v,
            "swap_alert_percent" => self.swap_alert_percent = v as u32,
            "disk_alert_percent" => self.disk_alert_percent = v as u32,
            "disk_full_alert_days" => self.disk_full_alert_days = v as u32,
            "disk_latency_alert_ms" => self.disk_latency_alert_ms = v as u32,
            "interface_alert_percent" => self.interface_alert_percent = v as u32,
            "interface_errors_alert" => self.interface_errors_alert = v,
            "kernel_limit_alert_percent" => self.kernel_limit_alert_percent = v as u32,
            "clock_alert_secs" => self.clock_alert_secs = v as u32,
            "offline_alert_minutes" => self.offline_alert_minutes = v as u32,
            other => unreachable!("no limit {other}"),
        }
    }
}

/// Looking for a newer release of this platform.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesConfig {
    /// Let the worker ask twice a day. Nothing is installed.
    pub enabled: bool,
    /// Describes the newest release like the API of GitHub. Point it at an
    /// internal mirror for air-gapped sites.
    pub url: String,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: "https://api.github.com/repos/InvokerFury/invoker-patch/releases/latest".into(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub auth: AuthConfig,
    pub oidc: OidcConfig,
    pub log: LogConfig,
    pub agent: AgentChannelConfig,
    pub intel: IntelConfig,
    pub retention: RetentionConfig,
    pub risk: RiskConfig,
    pub patching: PatchingConfig,
    pub secrets: SecretsConfig,
    pub notifications: NotificationConfig,
    pub customers: CustomerConfig,
    pub security_events: SecurityEventsConfig,
    pub updates: UpdatesConfig,
}

impl AppConfig {
    /// Where the identity provider sends the browser back to.
    pub fn oidc_redirect_url(&self) -> String {
        if self.oidc.redirect_url.is_empty() {
            let base = self.notifications.public_url.trim_end_matches('/');
            format!("{base}/api/v1/auth/oidc/callback")
        } else {
            self.oidc.redirect_url.clone()
        }
    }

    /// Load configuration from defaults, an optional TOML file and the environment.
    pub fn load(file: Option<&Path>) -> Result<Self, ConfigError> {
        Self::from_figment(Self::figment(file))
    }

    pub fn figment(file: Option<&Path>) -> Figment {
        let mut fig = Figment::from(Serialized::defaults(AppConfig::default()));
        if let Some(path) = file {
            fig = fig.merge(Toml::file_exact(path));
        }
        fig.merge(Env::prefixed("INVOKER_").split("__"))
    }

    pub fn from_figment(fig: Figment) -> Result<Self, ConfigError> {
        let cfg: AppConfig = fig.extract().map_err(|e| ConfigError::Load(Box::new(e)))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if self.agent.idle_timeout_secs == 0 || self.agent.max_concurrent_inventory == 0 {
            return invalid(
                "agent.idle_timeout_secs and agent.max_concurrent_inventory must be positive",
            );
        }
        if !matches!(self.agent.metrics_interval_secs, 0 | 15..=3600) {
            return invalid("agent.metrics_interval_secs must be 0 or between 15 and 3600");
        }
        if (1..7).contains(&self.retention.security_events_days) {
            return invalid("retention.security_events_days must be 0 or at least 7");
        }
        if self.security_events.max_events_per_minute == 0 {
            return invalid("security_events.max_events_per_minute must be at least 1");
        }
        if self.retention.metrics_days == 1 {
            return invalid("retention.metrics_days must be 0 or at least 2");
        }
        if self.agent.enabled
            && self.agent.max_concurrent_inventory as u64
                >= u64::from(self.database.max_connections)
        {
            return invalid(
                "agent.max_concurrent_inventory must be below database.max_connections",
            );
        }
        if self.agent.release_keys.iter().any(|k| {
            k.len() != 44
                || !k.ends_with('=')
                || !k[..43]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        }) {
            return invalid(
                "agent.release_keys must be base64 Ed25519 public keys (44 characters)",
            );
        }
        if let Some(t) = &self.server.metrics_token
            && (t.len() < 32 || t.len() > 256 || !t.bytes().all(|b| b.is_ascii_graphic()))
        {
            return invalid("server.metrics_token must be 32-256 printable ASCII characters");
        }
        let sla = self.risk.sla;
        if sla.critical_days == 0
            || !(sla.critical_days <= sla.high_days
                && sla.high_days <= sla.medium_days
                && sla.medium_days <= sla.low_days
                && sla.low_days <= 3650)
        {
            return invalid(
                "risk.sla: days must be at least 1, at most 3650 and not decrease from critical to low",
            );
        }
        let n = &self.notifications;
        if !(1..=50).contains(&n.max_attempts) {
            return invalid("notifications.max_attempts must be between 1 and 50");
        }
        if n.base_backoff_secs == 0 || n.max_backoff_secs < n.base_backoff_secs {
            return invalid(
                "notifications.max_backoff_secs must be at least base_backoff_secs (> 0)",
            );
        }
        if !(1..=300).contains(&n.send_timeout_secs) {
            return invalid("notifications.send_timeout_secs must be between 1 and 300");
        }
        if !n.telegram_api_url.starts_with("https://")
            && !n.telegram_api_url.starts_with("http://127.0.0.1")
        {
            return invalid("notifications.telegram_api_url must use https");
        }
        if !n.watchdog_url.is_empty() && !is_https_or_loopback(&n.watchdog_url) {
            return invalid("notifications.watchdog_url must be an https URL");
        }
        if !n.public_url.is_empty()
            && !n.public_url.starts_with("https://")
            && !n.public_url.starts_with("http://")
        {
            return invalid("notifications.public_url must be an http(s) URL");
        }
        let o = &self.oidc;
        if o.is_enabled() {
            if !is_https_or_loopback(&o.issuer) {
                return invalid("oidc.issuer must be an https URL");
            }
            if o.client_id.is_empty() || o.client_secret.is_empty() {
                return invalid("oidc.client_id and oidc.client_secret must be set");
            }
            if !self.oidc_redirect_url().starts_with("http") {
                return invalid(
                    "oidc needs notifications.public_url (the address of the dashboard) or oidc.redirect_url",
                );
            }
            if !o.scopes.iter().any(|s| s == "openid") {
                return invalid("oidc.scopes must contain openid");
            }
            if o.role_pairs()
                .filter(|(g, r)| !g.is_empty() && !r.is_empty())
                .count()
                != o.role_map.len()
            {
                return invalid("oidc.role_map entries must look like group=role");
            }
            if o.create_users && o.role_map.is_empty() && o.default_role.is_empty() {
                return invalid(
                    "oidc.create_users needs oidc.role_map or oidc.default_role, or nobody gets access",
                );
            }
        }
        let bao = &self.secrets.openbao;
        if bao.enabled {
            if !(bao.address.starts_with("https://")
                || bao.address.starts_with("http://127.0.0.1")
                || bao.address.starts_with("http://localhost"))
            {
                return invalid("secrets.openbao.address must be an https URL");
            }
            let token =
                bao.token.as_deref().is_some_and(|t| !t.is_empty()) || bao.token_file.is_some();
            let approle =
                bao.role_id.is_some() && (bao.secret_id.is_some() || bao.secret_id_file.is_some());
            if token == approle {
                return invalid(
                    "secrets.openbao needs either a token (token or token_file) or AppRole (role_id and secret_id or secret_id_file)",
                );
            }
            if bao.mount.is_empty() || bao.path.is_empty() || bao.field.is_empty() {
                return invalid("secrets.openbao.mount, path and field must be set");
            }
            if !(1..=120).contains(&bao.timeout_secs) {
                return invalid("secrets.openbao.timeout_secs must be between 1 and 120");
            }
        }
        if !(n.epss_alert_threshold > 0.0 && n.epss_alert_threshold <= 1.0) {
            return invalid("notifications.epss_alert_threshold must be in (0, 1]");
        }
        for l in &ALERT_LIMITS {
            if !l.allows(n.limit(l)) {
                return invalid(&format!("notifications.{}", l.rule()));
            }
        }
        if n.ignored_interfaces
            .iter()
            .any(|s| s.is_empty() || s.strip_suffix('*').unwrap_or(s).contains('*'))
        {
            return invalid("notifications.ignored_interfaces takes names, with * only at the end");
        }
        if n.ignored_services.iter().any(|s| {
            let name = s.strip_suffix('*').unwrap_or(s);
            s.is_empty() || name.contains('*') || name.ends_with(".service")
        }) {
            return invalid(
                "notifications.ignored_services takes unit names without .service, with * only at the end",
            );
        }
        if !(5..=1440).contains(&self.patching.dry_run_deadline_minutes) {
            return invalid("patching.dry_run_deadline_minutes must be between 5 and 1440");
        }
        if self.database.url.is_empty() {
            return invalid("database.url is required (set INVOKER_DATABASE__URL)");
        }
        if !(self.database.url.starts_with("postgres://")
            || self.database.url.starts_with("postgresql://"))
        {
            return invalid("database.url must be a postgres:// URL");
        }
        if self.database.max_connections == 0
            || self.database.min_connections > self.database.max_connections
        {
            return invalid("database pool sizes are inconsistent");
        }
        if self.auth.session_idle_minutes <= 0 || self.auth.session_absolute_hours <= 0 {
            return invalid("session lifetimes must be positive");
        }
        if self.auth.password_min_length < 12 {
            return invalid("auth.password_min_length must be at least 12");
        }
        if self.auth.login_max_attempts == 0 || self.auth.login_window_secs == 0 {
            return invalid("login rate limit must be positive");
        }
        if self.server.max_body_bytes < 1024 {
            return invalid("server.max_body_bytes is too small");
        }
        if self.agent.enabled {
            if !self.agent.public_endpoint.starts_with("https://") {
                return invalid(
                    "agent.public_endpoint must be an https:// URL when agents are enabled",
                );
            }
            if self.agent.server_names.is_empty() {
                return invalid("agent.server_names must not be empty");
            }
            if !(1..=397).contains(&self.agent.cert_validity_days) {
                return invalid("agent.cert_validity_days must be between 1 and 397");
            }
            if self.agent.max_connections == 0 {
                return invalid("agent.max_connections must be positive");
            }
        }
        for (name, feed) in [
            ("kev", &self.intel.kev),
            ("epss", &self.intel.epss),
            ("oracle", &self.intel.oracle),
        ] {
            if feed.enabled && !feed.url.starts_with("https://") {
                return Err(ConfigError::Invalid(format!(
                    "intel.{name}.url must be an https:// URL"
                )));
            }
            if feed.enabled && feed.fallback().is_some_and(|u| !u.starts_with("https://")) {
                return Err(ConfigError::Invalid(format!(
                    "intel.{name}.fallback_url must be an https:// URL"
                )));
            }
            if feed.interval_secs < 300 {
                return Err(ConfigError::Invalid(format!(
                    "intel.{name}.interval_secs must be at least 300"
                )));
            }
        }
        if self.intel.oracle.fallback().is_some() {
            return invalid("intel.oracle.fallback_url is not supported");
        }
        let nvd = &self.intel.nvd;
        if nvd.enabled && !nvd.url.starts_with("https://") {
            return invalid("intel.nvd.url must be an https:// URL");
        }
        if !(1..=2000).contains(&nvd.page_size) || nvd.max_pages_per_run == 0 {
            return invalid("intel.nvd.page_size must be 1-2000 and max_pages_per_run positive");
        }
        if nvd.interval_secs < 900 {
            return invalid("intel.nvd.interval_secs must be at least 900");
        }
        if nvd
            .api_key
            .as_deref()
            .is_some_and(|k| k.len() > 128 || k.chars().any(|c| !c.is_ascii_graphic()))
        {
            return invalid("intel.nvd.api_key is malformed");
        }
        let osv = &self.intel.osv;
        if osv.enabled && !osv.url.starts_with("https://") {
            return invalid("intel.osv.url must be an https:// URL");
        }
        if let Some(bad) = osv
            .ecosystems
            .iter()
            .find(|e| !["debian", "ubuntu", "redhat", "rocky", "almalinux"].contains(&e.as_str()))
        {
            return Err(ConfigError::Invalid(format!(
                "intel.osv.ecosystems: unknown `{bad}`"
            )));
        }
        if osv.interval_secs < 900 || osv.max_incremental_records == 0 {
            return invalid(
                "intel.osv.interval_secs must be at least 900 and max_incremental_records positive",
            );
        }
        if self.intel.max_attempts == 0 || self.intel.stale_after_intervals == 0 {
            return invalid("intel.max_attempts and intel.stale_after_intervals must be positive");
        }
        if self.retention.interval_secs < 300 {
            return invalid("retention.interval_secs must be at least 300");
        }
        if (1..90).contains(&self.retention.audit_days) {
            return invalid("retention.audit_days must be 0 (keep) or at least 90");
        }
        if self.intel.max_download_bytes < 1024 * 1024 {
            return invalid("intel.max_download_bytes must be at least 1 MiB");
        }
        if self.updates.enabled && !self.updates.url.starts_with("https://") {
            return invalid("updates.url must be an https:// URL");
        }
        Ok(())
    }
}

#[cfg(test)]
// figment's test Jail API returns its large error type; this is test-only.
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;
    use figment::Jail;

    #[test]
    fn an_empty_syslog_address_is_off() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("INVOKER_DATABASE__URL", "postgres://env/db");
            jail.create_file(
                "c.toml",
                "[security_events]\nsyslog_udp_bind = \"\"\nsyslog_tcp_bind = \"10.0.0.2:5514\"",
            )?;
            let cfg = AppConfig::load(Some(Path::new("c.toml"))).expect("load");
            assert_eq!(cfg.security_events.syslog_udp_bind, None);
            assert_eq!(
                cfg.security_events.syslog_tcp_bind,
                "10.0.0.2:5514".parse().ok()
            );
            jail.set_env("INVOKER_SECURITY_EVENTS__SYSLOG_TCP_BIND", "5514");
            assert!(AppConfig::load(Some(Path::new("c.toml"))).is_err());
            Ok(())
        });
    }

    #[test]
    fn env_overrides_file_and_defaults() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.create_file(
                "c.toml",
                r#"
                [server]
                bind = "0.0.0.0:9000"
                [database]
                url = "postgres://file/db"
                "#,
            )?;
            jail.set_env("INVOKER_DATABASE__URL", "postgres://env/db");
            jail.set_env("INVOKER_AUTH__SESSION_IDLE_MINUTES", "10");
            let cfg = AppConfig::load(Some(Path::new("c.toml"))).expect("load");
            assert_eq!(cfg.server.bind.port(), 9000);
            assert_eq!(cfg.database.url, "postgres://env/db");
            assert_eq!(cfg.auth.session_idle_minutes, 10);
            assert!(cfg.auth.cookie_secure);
            Ok(())
        });
    }

    /// As docker-compose.login.yml passes them: empty or filled in from `.env`.
    #[test]
    fn single_sign_on_from_the_environment() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.set_env("INVOKER_DATABASE__URL", "postgres://env/db");
            jail.set_env(
                "INVOKER_NOTIFICATIONS__PUBLIC_URL",
                "https://patch.example.com",
            );
            jail.set_env("INVOKER_AUTH__REQUIRE_TWO_FACTOR", "false");
            for name in ["ISSUER", "CLIENT_ID", "CLIENT_SECRET", "DEFAULT_ROLE"] {
                jail.set_env(format!("INVOKER_OIDC__{name}"), "");
            }
            jail.set_env("INVOKER_OIDC__ROLE_MAP", "[]");
            assert!(!AppConfig::load(None).expect("load").oidc.is_enabled());

            jail.set_env(
                "INVOKER_OIDC__ISSUER",
                "https://sso.example.com/realms/main",
            );
            jail.set_env("INVOKER_OIDC__CLIENT_ID", "invoker-patch");
            jail.set_env("INVOKER_OIDC__CLIENT_SECRET", "abc");
            assert!(AppConfig::load(None).is_err(), "nobody would get a role");
            for map in [
                "[linux-admins=administrator, audit=auditor]",
                r#"["linux-admins=administrator","audit=auditor"]"#,
            ] {
                jail.set_env("INVOKER_OIDC__ROLE_MAP", map);
                let cfg = AppConfig::load(None).expect("load");
                assert_eq!(
                    cfg.oidc.role_pairs().collect::<Vec<_>>(),
                    [("linux-admins", "administrator"), ("audit", "auditor")]
                );
                assert_eq!(
                    cfg.oidc_redirect_url(),
                    "https://patch.example.com/api/v1/auth/oidc/callback"
                );
            }
            Ok(())
        });
    }

    #[test]
    fn missing_database_url_is_rejected() {
        Jail::expect_with(|jail| {
            // CI exports INVOKER_DATABASE__URL; isolate from the outer environment.
            jail.clear_env();
            let err = AppConfig::load(None).expect_err("must fail");
            assert!(err.to_string().contains("database.url"));
            Ok(())
        });
    }

    #[test]
    fn weak_password_policy_is_rejected() {
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://x/y".into();
        cfg.auth.password_min_length = 8;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn agent_channel_requires_https_endpoint() {
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://x/y".into();
        cfg.agent.enabled = true;
        assert!(cfg.validate().is_err());
        cfg.agent.public_endpoint = "https://patch.example.com:8443".into();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn the_release_check_requires_https() {
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://x/y".into();
        cfg.updates.url = "http://mirror.local/latest".into();
        assert!(cfg.validate().is_err());
        cfg.updates.enabled = false;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn intel_feeds_require_https() {
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://x/y".into();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.intel.kev.fallback(), Some(KEV_FALLBACK_URL));
        assert_eq!(cfg.intel.epss.fallback(), None);
        cfg.intel.kev.fallback_url = Some("http://mirror.local/kev.json".into());
        assert!(cfg.validate().is_err());
        cfg.intel.kev.fallback_url = Some(String::new());
        assert_eq!(cfg.intel.kev.fallback(), None);
        assert!(cfg.validate().is_ok());
        cfg.intel.kev.fallback_url = None;
        cfg.intel.kev.url = "https://mirror.local/kev.json".into();
        assert_eq!(
            cfg.intel.kev.fallback(),
            None,
            "an own mirror stays the only source"
        );
        cfg.intel.kev.url = "http://mirror.local/kev.json".into();
        assert!(cfg.validate().is_err());
        cfg.intel.kev.enabled = false;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn debug_output_redacts_database_url() {
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://user:secret@host/db".into();
        cfg.intel.nvd.api_key = Some("nvd-key-secret".into());
        cfg.secrets.master_key = Some("master-secret".into());
        cfg.secrets.previous_keys = vec!["old-secret".into()];
        let out = format!("{cfg:?}");
        for value in [
            "user:secret",
            "nvd-key-secret",
            "master-secret",
            "old-secret",
        ] {
            assert!(!out.contains(value), "{value} leaked");
        }
        assert_eq!(cfg.intel.nvd.request_interval().as_millis(), 600);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        Jail::expect_with(|jail| {
            jail.clear_env();
            jail.create_file("c.toml", "[database]\nurl='postgres://a/b'\nbogus=1\n")?;
            assert!(AppConfig::load(Some(Path::new("c.toml"))).is_err());
            Ok(())
        });
    }
}
