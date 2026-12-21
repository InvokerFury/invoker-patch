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
    #[serde(default)]
    pub vulnerability_count: i32,
    #[serde(default)]
    pub cve_count: i32,
    #[serde(default)]
    pub assessment_state: Option<String>,
    #[serde(default)]
    pub assessment_detail: Option<String>,
    #[serde(default)]
    pub assessed_at: Option<String>,
    #[serde(default)]
    pub criticality: String,
    #[serde(default)]
    pub internet_exposed: Option<bool>,
    #[serde(default)]
    pub max_risk_score: i16,
    #[serde(default)]
    pub risk_critical_count: i32,
    #[serde(default)]
    pub risk_high_count: i32,
    #[serde(default)]
    pub sla_overdue_count: i32,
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

// ---------------------------------------------------------------- CVE intelligence

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SourceStatus {
    pub provider: String,
    pub display_name: String,
    pub enabled: bool,
    pub interval_secs: i64,
    pub status: String,
    pub last_attempt_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_duration_ms: Option<i64>,
    pub last_records: Option<i64>,
    pub consecutive_failures: i64,
    pub last_error: Option<String>,
    pub data_version: Option<String>,
    pub next_run_at: String,
    pub stale: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SourcesResponse {
    pub sources: Vec<SourceStatus>,
    pub current: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct IntelSummary {
    pub total: i64,
    pub kev: i64,
    pub kev_recent: i64,
    pub kev_ransomware: i64,
    pub with_epss: i64,
    pub epss_high: i64,
    pub with_nvd: i64,
    pub published_recent: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CveRow {
    pub id: String,
    pub description: Option<String>,
    pub published_at: Option<String>,
    pub cvss_score: Option<f64>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub kev: bool,
    pub kev_date_added: Option<String>,
    pub kev_ransomware: Option<bool>,
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CveReference {
    pub url: String,
    pub source: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AdvisoryPackage {
    pub distro: String,
    pub distro_version: String,
    pub package: String,
    pub fixed_version: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CveAdvisory {
    pub id: String,
    pub source: String,
    pub summary: Option<String>,
    pub severity: Option<String>,
    pub url: Option<String>,
    pub published_at: Option<String>,
    pub withdrawn_at: Option<String>,
    pub packages: Vec<AdvisoryPackage>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CveChange {
    pub changed_at: String,
    pub source: String,
    pub field: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CveDetail {
    pub id: String,
    pub description: Option<String>,
    pub published_at: Option<String>,
    pub modified_at: Option<String>,
    pub cvss_version: Option<String>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub cvss_source: Option<String>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub epss_date: Option<String>,
    pub kev: bool,
    pub kev_date_added: Option<String>,
    pub kev_due_date: Option<String>,
    pub kev_ransomware: Option<bool>,
    pub kev_vendor: Option<String>,
    pub kev_product: Option<String>,
    pub kev_name: Option<String>,
    pub kev_required_action: Option<String>,
    pub nvd_status: Option<String>,
    pub sources: Vec<String>,
    pub cwes: Vec<String>,
    pub cpes: Vec<String>,
    pub references: Vec<CveReference>,
    pub advisories: Vec<CveAdvisory>,
    pub history: Vec<CveChange>,
}

/// One finding: a package on a host affected by a CVE.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostVulnerability {
    pub id: i64,
    pub cve_id: String,
    pub package: String,
    pub arch: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub fix_available: bool,
    pub fix_requires_subscription: bool,
    pub state: String,
    pub confidence: String,
    pub distro: String,
    pub distro_version: String,
    pub notes: Vec<String>,
    pub risk_score: Option<i16>,
    pub risk_level: Option<String>,
    pub risk_factors: Vec<RiskFactor>,
    pub sla_due_at: Option<String>,
    pub first_detected_at: String,
    pub last_detected_at: String,
    pub resolved_at: Option<String>,
    pub resolution: Option<String>,
    pub description: Option<String>,
    pub cvss_score: Option<f64>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub kev: bool,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RiskFactor {
    pub factor: String,
    pub points: i32,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Evidence {
    pub advisory_id: String,
    pub source: String,
    pub advisory_package: String,
    pub fixed_version: Option<String>,
    pub verdict: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AffectedHost {
    pub agent_id: String,
    pub hostname: String,
    pub os_name: Option<String>,
    pub package: String,
    pub arch: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub fix_available: bool,
    pub fix_requires_subscription: bool,
    pub state: String,
    pub confidence: String,
    pub risk_score: Option<i16>,
    pub risk_level: Option<String>,
    pub criticality: String,
    pub first_detected_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct VulnSummary {
    pub cves: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub unscored: i64,
    pub kev: i64,
    pub fixable: i64,
    pub fixable_with_subscription: i64,
    pub findings: i64,
    pub affected_hosts: i64,
    pub resolved_30d: i64,
    pub hosts_assessed: i64,
    pub risk_critical: i64,
    pub risk_high: i64,
    pub risk_medium: i64,
    pub risk_low: i64,
    pub overdue: i64,
    pub hosts_unassessed: i64,
}

#[derive(Serialize)]
pub struct HostContextUpdate {
    pub criticality: String,
    pub internet_exposed: Option<bool>,
}
