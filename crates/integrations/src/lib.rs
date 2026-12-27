//! Optional, read-only integrations with external monitoring and security
//! tools. Invoker Patch never depends on them: an integration only adds
//! context (availability, active problems, security alerts) to hosts it
//! already manages, and it never changes anything in the external system.
//!
//! * [`zabbix`]: hosts, interface availability and active problem triggers
//!   through the JSON-RPC API with an API token.
//! * [`wazuh`]: agents from the server API and security alerts from the
//!   indexer.
//! * Host correlation ([`correlate`]) links external hosts to enrolled
//!   agents by host name, then by a unique IP address. Manual links and
//!   exclusions made by an operator always win.
//!
//! Everything received is untrusted: lengths are capped, text is stored as
//! data and never interpreted, and responses are size-limited.

pub mod correlate;
pub mod http;
pub mod wazuh;
pub mod zabbix;

use invoker_security_events::SecurityEvent;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Settings stored per integration (non-secret). The credential (API
/// token or password) is kept separately, sealed with the master key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntegrationSettings {
    Zabbix(zabbix::ZabbixSettings),
    Wazuh(wazuh::WazuhSettings),
}

impl IntegrationSettings {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Zabbix(_) => "zabbix",
            Self::Wazuh(_) => "wazuh",
        }
    }

    /// Check the settings. `secret` is a newly supplied credential, if any;
    /// `has_secret` says whether a credential is (or will be) stored.
    pub fn validate(&self, secret: Option<&str>, has_secret: bool) -> Result<(), String> {
        match self {
            Self::Zabbix(z) => {
                if let Some(t) = secret
                    && !zabbix::valid_token(t)
                {
                    return Err("the Zabbix API token should be 16-128 letters and digits".into());
                }
                z.validate(has_secret)
            }
            Self::Wazuh(w) => w.validate(secret, has_secret),
        }
    }

    pub fn poll_interval_secs(&self) -> u32 {
        match self {
            Self::Zabbix(z) => z.poll_interval_secs,
            Self::Wazuh(w) => w.poll_interval_secs,
        }
    }

    /// Extra trusted CA certificate(s), PEM.
    pub fn ca_pem(&self) -> Option<&str> {
        match self {
            Self::Zabbix(z) => z.ca_pem.as_deref(),
            Self::Wazuh(w) => w.ca_pem.as_deref(),
        }
    }

    pub fn to_stored(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// External host as reported by the integration.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ExternalHost {
    /// The external system's id (Zabbix hostid).
    pub external_id: String,
    /// Technical host name.
    pub name: String,
    /// Display name, when different.
    pub display_name: Option<String>,
    pub ips: Vec<String>,
    /// Normalised availability: `available`, `unavailable` or `unknown`.
    pub availability: &'static str,
    /// Provider status text (a Wazuh agent's `active`, `disconnected`, ...).
    pub status: Option<String>,
    /// Monitoring disabled in the external system.
    pub disabled: bool,
}

/// A problem or alert in the external system.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ExternalEvent {
    /// Stable id in the external system (Zabbix trigger id).
    pub external_id: String,
    pub external_host_id: String,
    /// Normalised: `critical`, `high`, `medium`, `low` or `info`.
    pub severity: &'static str,
    pub title: String,
    pub rule_id: Option<String>,
    pub occurred_at: OffsetDateTime,
    pub acknowledged: bool,
    /// An alert that happened, rather than a problem that stays open until
    /// it clears (stored as resolved at the time it was raised).
    pub point_in_time: bool,
    /// Small, bounded set of extra fields for display.
    pub data: serde_json::Value,
}

/// One poll of an integration.
#[derive(Debug, Default)]
pub struct Snapshot {
    pub hosts: Vec<ExternalHost>,
    pub events: Vec<ExternalEvent>,
    /// The same alerts with addresses, users and the log line, for the
    /// search of security events.
    pub security_events: Vec<SecurityEvent>,
    /// The events are the complete set of currently open problems, so any
    /// stored open event missing from it has been resolved.
    pub events_complete: bool,
    /// New incremental state to store, when the provider keeps one.
    pub cursor: Option<serde_json::Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum IntegrationError {
    #[error("connection failed: {0}")]
    Connect(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("unexpected response: {0}")]
    Protocol(String),
    #[error("the credential is not set")]
    MissingSecret,
}

/// Poll an integration. `secret` is the decrypted credential.
pub async fn poll(
    client: &http::Client,
    settings: &IntegrationSettings,
    secret: Option<&str>,
    cursor: &serde_json::Value,
) -> Result<Snapshot, IntegrationError> {
    let secret = secret.ok_or(IntegrationError::MissingSecret)?;
    match settings {
        IntegrationSettings::Zabbix(z) => zabbix::poll(client, z, secret).await,
        IntegrationSettings::Wazuh(w) => wazuh::poll(client, w, secret, cursor).await,
    }
}

/// Cut external text to `max` characters, dropping control characters.
pub fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Check an integration URL: absolute http(s), no credentials in it, and
/// plain http only to a loopback address.
pub fn validate_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("invalid URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("put credentials in the credential field, not in the URL".into());
    }
    match url.scheme() {
        "https" => {}
        "http" => {
            let host = url.host_str().unwrap_or_default();
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !loopback {
                return Err("use https (plain http is only allowed to localhost)".into());
            }
        }
        _ => return Err("the URL must start with https://".into()),
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("the URL has no host".into());
    }
    Ok(url)
}
