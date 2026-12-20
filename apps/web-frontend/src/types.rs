//! Mirrors of API response types (kept minimal; the API is the contract).

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub is_active: bool,
    pub must_change_password: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Me {
    pub user: User,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub csrf_token: Option<String>,
}

impl Me {
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| p == permission)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Role {
    pub id: String,
    pub name: String,
    pub description: String,
    pub is_builtin: bool,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AuditRecord {
    pub id: i64,
    pub occurred_at: String,
    pub actor_type: String,
    pub actor_name: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: String,
    pub client_ip: Option<String>,
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub permissions: Vec<String>,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreatedToken {
    pub secret: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Health {
    pub status: String,
    pub version: String,
}

#[derive(Serialize)]
pub struct LoginRequest<'a> {
    pub username: &'a str,
    pub password: &'a str,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Host {
    pub id: String,
    pub hostname: String,
    pub fqdn: Option<String>,
    pub status: String,
    pub online: bool,
    pub agent_version: String,
    pub os_distro: Option<String>,
    pub os_version: Option<String>,
    pub os_name: Option<String>,
    pub kernel_version: Option<String>,
    pub architecture: Option<String>,
    pub package_manager: Option<String>,
    pub reboot_required: bool,
    pub package_count: i32,
    #[serde(default)]
    pub update_count: i32,
    #[serde(default)]
    pub security_update_count: i32,
    #[serde(default)]
    pub updates_state: Option<String>,
    #[serde(default)]
    pub updates_refreshed_at: Option<String>,
    #[serde(default)]
    pub updates_error: Option<String>,
    pub enrolled_at: String,
    pub last_seen_at: Option<String>,
    pub last_inventory_at: Option<String>,
}

impl Host {
    /// `online`, `offline` or `revoked`, as the API filters use them.
    pub fn state(&self) -> &'static str {
        match (self.status.as_str(), self.online) {
            ("revoked", _) => "revoked",
            (_, true) => "online",
            _ => "offline",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostDetail {
    #[serde(flatten)]
    pub host: Host,
    pub machine_id: String,
    pub facts: serde_json::Value,
    pub health: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FleetSummary {
    pub total: i64,
    pub online: i64,
    pub offline: i64,
    pub revoked: i64,
    pub reboot_required: i64,
    #[serde(default)]
    pub with_security_updates: i64,
    #[serde(default)]
    pub security_updates: i64,
    #[serde(default)]
    pub stale_update_data: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AvailableUpdate {
    pub name: String,
    pub arch: String,
    pub version: String,
    pub installed_version: Option<String>,
    pub repository: Option<String>,
    pub is_security: bool,
    pub advisory_ids: Vec<String>,
    pub severity: Option<String>,
    pub first_seen_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct InstalledPackage {
    pub name: String,
    pub arch: String,
    pub epoch: i32,
    pub version: String,
    pub release: String,
    pub repository: Option<String>,
    pub source_name: Option<String>,
    pub installed_at: Option<String>,
    pub first_seen_at: String,
}

impl InstalledPackage {
    pub fn evr(&self) -> String {
        let mut s = String::new();
        if self.epoch > 0 {
            s.push_str(&format!("{}:", self.epoch));
        }
        s.push_str(&self.version);
        if !self.release.is_empty() {
            s.push('-');
            s.push_str(&self.release);
        }
        s
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PackageChange {
    pub id: i64,
    pub observed_at: String,
    pub change: String,
    pub name: String,
    pub arch: String,
    pub from_evr: Option<String>,
    pub to_evr: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostRepository {
    pub repo_id: String,
    pub name: String,
    pub enabled: bool,
    pub url: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct EnrollmentToken {
    pub id: String,
    pub name: String,
    pub max_uses: i32,
    pub uses: i32,
    pub expires_at: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CreatedEnrollmentToken {
    pub token: EnrollmentToken,
    pub secret: String,
    pub ca_fingerprint: String,
    pub agent_endpoint: String,
}
