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
    pub two_factor_enabled: bool,
    pub restricted_to_groups: bool,
    pub host_group_ids: Vec<String>,
    pub has_password: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Me {
    pub user: User,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub csrf_token: Option<String>,
    /// Belongs to the operator of the installation.
    pub operator: bool,
    pub two_factor_setup_required: bool,
    pub time: TimeDisplay,
}

/// How times are written for people.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct TimeDisplay {
    pub timezone: String,
    /// `iso`, `dmy` or `text`.
    pub date_format: String,
    pub hour12: bool,
}

impl Default for TimeDisplay {
    fn default() -> Self {
        Self {
            timezone: "UTC".into(),
            date_format: "iso".into(),
            hour12: false,
        }
    }
}

/// The time settings and the last comparisons with time servers.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TimeSettings {
    #[serde(flatten)]
    pub display: TimeDisplay,
    /// `system`, `custom` or `off`.
    pub ntp_source: String,
    pub ntp_servers: Vec<String>,
    pub poll_minutes: i32,
    pub checks: Vec<ClockCheck>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ClockCheck {
    pub machine: String,
    pub checked_at: String,
    /// Milliseconds that the clock is ahead.
    pub offset_ms: Option<f64>,
    pub answers: Vec<NtpAnswer>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct NtpAnswer {
    pub server: String,
    pub offset_ms: Option<f64>,
    pub delay_ms: Option<f64>,
    pub error: Option<String>,
}

impl Me {
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| p == permission)
    }
}

/// The version of the server.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ServerVersion {
    pub version: String,
    /// A newer release, for those who can install it.
    pub newer: Option<String>,
}

/// A customer of the installation.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Tenant {
    pub id: String,
    pub name: String,
    pub is_active: bool,
    pub is_operator: bool,
    pub users: i64,
    pub hosts: i64,
    pub created_at: String,
}

/// How people can sign in here.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct LoginMethods {
    pub sso_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SsoStatus {
    pub name: Option<String>,
    pub linked: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SsoLink {
    pub url: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TwoFactorStatus {
    pub enabled: bool,
    pub required: bool,
    pub available: bool,
    pub recovery_codes_left: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TwoFactorSetup {
    pub secret: String,
    pub qr_size: i32,
    pub qr_path: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<String>,
}

/// A browser session of the signed-in user.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ActiveSession {
    pub id: String,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: String,
    pub last_seen_at: String,
    pub expires_at: String,
    pub current: bool,
}

/// A user as listed, with role names.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct UserRow {
    #[serde(flatten)]
    pub user: User,
    pub roles: Vec<String>,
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
    pub user_count: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PermissionInfo {
    pub code: String,
    pub description: String,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RetiredModule {
    pub module: String,
    pub retired_on: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Host {
    pub id: String,
    pub hostname: String,
    pub fqdn: Option<String>,
    pub ip_addresses: Vec<String>,
    pub status: String,
    pub online: bool,
    pub agent_version: String,
    pub os_distro: Option<String>,
    pub os_version: Option<String>,
    pub os_name: Option<String>,
    pub kernel_version: Option<String>,
    pub architecture: Option<String>,
    pub package_manager: Option<String>,
    #[serde(default)]
    pub maintenance_until: Option<String>,
    pub reboot_required: bool,
    #[serde(default)]
    pub services_to_restart: Option<i64>,
    #[serde(default)]
    pub os_support: Option<String>,
    #[serde(default)]
    pub os_support_ends: Option<String>,
    #[serde(default)]
    pub os_extended_program: Option<String>,
    #[serde(default)]
    pub os_extended_ends: Option<String>,
    #[serde(default)]
    pub retired_modules: Vec<RetiredModule>,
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
    pub accepted_count: i32,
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
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub identity_health: Option<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub group_names: Vec<String>,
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
pub struct IdentityCertificate {
    pub serial: String,
    pub fingerprint_sha256: String,
    pub not_after: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct IdentityCopy {
    pub id: String,
    pub machine_id: String,
    pub vm_uuid: Option<String>,
    pub hostname: Option<String>,
    pub client_ip: Option<String>,
    pub state: String,
    pub confirmed: bool,
    pub open: bool,
    pub adoptable: bool,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SharingHost {
    pub id: String,
    pub hostname: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SharedIdentity {
    pub kind: String,
    pub value: String,
    pub accepted: bool,
    pub hosts: Vec<SharingHost>,
    pub total: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct IdentityChange {
    pub observed_at: String,
    pub field: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostIdentity {
    pub agent_id: String,
    pub hostname: String,
    pub machine_id: String,
    pub vm_uuid: Option<String>,
    pub health: Option<String>,
    pub reviewed_at: Option<String>,
    pub certificate: Option<IdentityCertificate>,
    pub boot_id: Option<String>,
    pub copies: Vec<IdentityCopy>,
    pub shared: Vec<SharedIdentity>,
    pub history: Vec<IdentityChange>,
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
    #[serde(default)]
    pub end_of_life: i64,
    #[serde(default)]
    pub support_ending_soon: i64,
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
    pub module: Option<String>,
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
pub struct HostService {
    pub name: String,
    pub description: String,
    pub state: String,
    pub since: String,
    #[serde(default)]
    pub outdated_files: Option<Vec<String>>,
    /// Why it cannot be restarted from the dashboard.
    #[serde(default)]
    pub protected: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostServices {
    pub reported_at: Option<String>,
    #[serde(default)]
    pub can_restart: bool,
    pub services: Vec<HostService>,
}

/// A request to restart services that still use replaced files.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ServiceRestart {
    pub id: String,
    pub agent_id: String,
    pub hostname: String,
    pub services: Vec<String>,
    pub note: Option<String>,
    pub status: String,
    pub requester_name: String,
    pub requested_at: String,
    pub decider_name: Option<String>,
    pub decided_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub results: Vec<serde_json::Value>,
    pub risk: String,
    pub policy_note: Option<String>,
}

/// Typed steps that a host carries out.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Runbook {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: i32,
    pub builtin: bool,
    pub steps: Vec<serde_json::Value>,
    pub needs_service: bool,
    pub changes_host: bool,
    pub updater_name: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RunbookVersion {
    pub version: i32,
    pub name: String,
    pub steps: Vec<serde_json::Value>,
    pub author_name: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RunbookRun {
    pub id: String,
    pub agent_id: String,
    pub hostname: String,
    pub name: String,
    pub version: i32,
    pub steps: Vec<serde_json::Value>,
    pub changes_host: bool,
    pub note: Option<String>,
    pub status: String,
    pub risk: String,
    pub policy_note: Option<String>,
    pub requester_name: String,
    pub requested_at: String,
    pub decider_name: Option<String>,
    pub decided_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    /// Empty in a list.
    pub results: Vec<serde_json::Value>,
    pub output_deleted: bool,
    /// Missing in a list.
    #[serde(default)]
    pub can_decide: bool,
}

/// A request that waits for a person.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Waiting {
    pub action: String,
    pub subject_id: String,
    pub title: String,
    pub risk: String,
    pub requester_name: String,
    pub requested_at: String,
    pub note: Option<String>,
    pub can_decide: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Decision {
    pub action: String,
    pub subject_id: String,
    pub title: String,
    pub risk: String,
    pub outcome: String,
    pub basis: String,
    pub hosts: i64,
    pub reboot: bool,
    pub requester_name: String,
    pub decider_name: String,
    pub comment: Option<String>,
    pub decided_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ActionPolicy {
    pub id: String,
    pub name: String,
    pub action: String,
    pub mode: String,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub environment: Option<String>,
    pub maintenance_window_id: Option<String>,
    pub window_name: Option<String>,
    pub max_per_day: i32,
    pub used_today: i64,
    pub status: String,
    pub updater_name: String,
    pub updated_at: String,
    pub decider_name: Option<String>,
    pub decided_at: Option<String>,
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
    #[serde(default)]
    pub accepted_until: Option<String>,
    pub description: Option<String>,
    pub cvss_score: Option<f64>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub kev: bool,
    pub evidence: Vec<Evidence>,
    pub fix_in_repositories: Option<bool>,
    pub repositories_refreshed_at: Option<String>,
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
    #[serde(default)]
    pub accepted: bool,
    pub first_detected_at: String,
}

/// A CVE that is accepted, or that somebody asks to accept.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Exception {
    pub id: String,
    pub cve_id: String,
    pub package: Option<String>,
    pub scope_name: String,
    pub kind: String,
    pub reason: String,
    pub status: String,
    pub expires_at: String,
    pub requested_by: Option<String>,
    pub requester_name: String,
    pub requested_at: String,
    pub decider_name: Option<String>,
    pub decided_at: Option<String>,
    pub decision_comment: Option<String>,
    pub ended_at: Option<String>,
    pub end_reason: Option<String>,
    pub severity: Option<String>,
    pub kev: bool,
    pub findings: i64,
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
    #[serde(default)]
    pub accepted: i64,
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
    /// null clears it.
    pub environment: Option<String>,
    pub group_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub host_count: i64,
    #[serde(default)]
    pub health_checks: Vec<HealthCheck>,
}

/// Something that must still work on a host after patching.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HealthCheck {
    Service { name: String },
    Port { port: u16 },
}

impl HealthCheck {
    pub fn label(&self) -> String {
        match self {
            HealthCheck::Service { name } => name.clone(),
            HealthCheck::Port { port } => format!("port {port}"),
        }
    }
}

// ---------------------------------------------------------------- patching

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PatchJob {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub selection: serde_json::Value,
    pub allow_removals: bool,
    pub reboot: String,
    pub status: String,
    pub status_detail: Option<String>,
    pub maintenance_window: Option<String>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub auto_start: bool,
    pub created_by: String,
    pub created_by_name: Option<String>,
    pub created_at: String,
    pub approved_by_name: Option<String>,
    pub approved_at: Option<String>,
    pub reboot_authorized_by_name: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub target_count: i64,
    pub planning: i64,
    pub planned: i64,
    pub nothing_to_do: i64,
    pub plan_failed: i64,
    pub in_progress: i64,
    pub verified: i64,
    pub failed: i64,
    pub cancelled: i64,
    pub planned_changes: i64,
    pub planned_removals: i64,
}

impl PatchJob {
    /// Short human description of what the job updates.
    pub fn selection_label(&self) -> String {
        let s = &self.selection;
        let list = |k: &str| {
            s[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        match s["kind"].as_str().unwrap_or("") {
            "all" => "All available updates".into(),
            "security" => "Security updates".into(),
            "packages" => format!("Packages: {}", list("names")),
            "advisories" => format!("Advisories: {}", list("ids")),
            "cves" => format!("CVEs: {}", list("ids")),
            "kernel" => "Kernel".into(),
            "install" => format!("Install: {}", list("names")),
            "remove" => format!("Remove: {}", list("names")),
            other => other.to_owned(),
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(
            self.status.as_str(),
            "planning" | "awaiting_approval" | "approved" | "running"
        ) || (self.status == "cancelled" && self.finished_at.is_none())
    }
}

/// Badge class for job and host states.
pub fn patch_badge(status: &str) -> &'static str {
    match status {
        "completed" | "verified" | "approved" | "nothing_to_do" => "badge ok",
        "failed"
        | "plan_failed"
        | "rejected"
        | "timed_out"
        | "plan_changed"
        | "verification_failed"
        | "health_failed" => "badge bad",
        "completed_with_failures" | "awaiting_approval" | "skipped" => "badge warn",
        _ => "badge",
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PatchTarget {
    pub id: i64,
    pub agent_id: String,
    pub hostname: String,
    pub os_name: Option<String>,
    pub criticality: String,
    pub status: String,
    pub batch: Option<i32>,
    pub plan_changes: Option<i32>,
    pub plan_removals: Option<i32>,
    pub planned_at: Option<String>,
    pub dispatched_at: Option<String>,
    pub finished_at: Option<String>,
    pub exit_code: Option<i32>,
    pub reboot_required: Option<bool>,
    pub error: Option<String>,
    pub verified_at: Option<String>,
    #[serde(default)]
    pub services_to_restart: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Approval {
    pub username: Option<String>,
    pub decision: String,
    pub comment: Option<String>,
    pub reboot_authorized: bool,
    pub decided_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Rollback {
    pub feasibility: String,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PatchJobDetail {
    #[serde(flatten)]
    pub job: PatchJob,
    pub targets: Vec<PatchTarget>,
    pub approvals: Vec<Approval>,
    pub rollback: Rollback,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PlannedChange {
    pub action: String,
    pub name: String,
    pub arch: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct StoredPlan {
    pub changes: Vec<PlannedChange>,
    pub digest: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Transaction {
    pub action: String,
    pub package: String,
    pub arch: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Mismatch {
    pub name: String,
    pub arch: String,
    pub expected: Option<String>,
    pub found: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
pub struct VerificationResult {
    #[serde(default)]
    pub checked: Option<usize>,
    #[serde(default)]
    pub confirmed: Option<usize>,
    #[serde(default)]
    pub mismatches: Vec<Mismatch>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TargetDetail {
    #[serde(flatten)]
    pub target: PatchTarget,
    pub plan: Option<StoredPlan>,
    pub output: Option<String>,
    pub verification: Option<VerificationResult>,
    pub transaction: Vec<Transaction>,
    #[serde(default)]
    pub health_checks: Vec<HealthCheck>,
    #[serde(default)]
    pub health: Option<HealthState>,
}

/// Results from before and after patching.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct HealthState {
    /// The agent is too old to check.
    pub skipped: bool,
    pub before: Vec<HealthResult>,
    pub after: Vec<HealthResult>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HealthResult {
    pub check: HealthCheck,
    pub ok: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct MaintenanceWindow {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub days_of_week: Vec<i16>,
    pub start_time: String,
    pub duration_minutes: i32,
    pub utc_offset_minutes: i32,
    pub enabled: bool,
    pub jobs_using: i64,
}

impl MaintenanceWindow {
    pub fn summary(&self) -> String {
        weekly_summary(
            &self.days_of_week,
            &self.start_time,
            self.duration_minutes,
            self.utc_offset_minutes,
        )
    }
}

pub fn weekly_summary(days: &[i16], start: &str, minutes: i32, off: i32) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days: Vec<&str> = days
        .iter()
        .filter_map(|d| DAYS.get((*d as usize).wrapping_sub(1)).copied())
        .collect();
    let sign = if off < 0 { '-' } else { '+' };
    format!(
        "{} {start} for {} h {:02} min (UTC{sign}{:02}:{:02})",
        days.join(", "),
        minutes / 60,
        minutes % 60,
        off.abs() / 60,
        off.abs() % 60
    )
}

/// Something that a maintenance period or dependency names.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Named {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Front {
    /// `host`, `check` or `device`.
    pub kind: String,
    pub id: String,
    pub name: String,
    pub down: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Dependency {
    pub id: String,
    pub front: Front,
    pub hosts: Vec<Named>,
    pub groups: Vec<Named>,
    pub checks: Vec<Named>,
    pub devices: Vec<Named>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct MaintenancePeriod {
    pub id: String,
    pub name: String,
    pub reason: String,
    pub starts_at: Option<String>,
    pub ends_at: Option<String>,
    pub days_of_week: Option<Vec<i16>>,
    pub start_time: Option<String>,
    pub duration_minutes: Option<i32>,
    pub utc_offset_minutes: Option<i32>,
    pub everything: bool,
    pub hosts: Vec<Named>,
    pub groups: Vec<Named>,
    pub environments: Vec<String>,
    pub checks: Vec<Named>,
    pub devices: Vec<Named>,
    pub created_by_name: String,
    pub open_until: Option<String>,
    pub next_at: Option<String>,
    pub over: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CreatedJob {
    pub id: String,
}

// ------------------------------------------------------------ notifications

/// How to fix the problem of an alert.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Fix {
    pub meaning: String,
    pub steps: Vec<FixStep>,
    pub actions: Vec<FixAction>,
    pub open_run: Option<String>,
    pub approves_alone: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FixStep {
    pub text: String,
    pub command: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FixAction {
    pub label: String,
    pub effect: String,
    pub runbook_id: String,
    pub version: i32,
    pub steps: Vec<serde_json::Value>,
    pub service: Option<String>,
    pub changes_host: bool,
    pub unavailable: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertEvent {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub details: serde_json::Value,
    pub agent_id: Option<String>,
    pub hostname: Option<String>,
    pub cve_id: Option<String>,
    pub patch_job_id: Option<String>,
    pub kev: bool,
    pub state: String,
    pub recovery_of: Option<i64>,
    pub occurrences: i32,
    pub created_at: String,
    pub acknowledged_by_name: Option<String>,
    pub acknowledged_at: Option<String>,
    pub escalated_at: Option<String>,
    pub deliveries_sent: i64,
    pub deliveries_failed: i64,
    /// How far its messages got, see [`stage_badge`](crate::pages::notifications).
    #[serde(default)]
    pub delivery_stage: String,
    #[serde(default)]
    pub tickets: Vec<TicketLink>,
    pub held: bool,
    /// What is in front, while its messages wait for that.
    pub behind: Option<String>,
    pub read: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Channel {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub settings: serde_json::Value,
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    pub last_success_at: Option<String>,
    pub last_failure_at: Option<String>,
    pub last_error: Option<String>,
    pub last_test_at: Option<String>,
    pub last_test_error: Option<String>,
    /// Enabled rules that send to it.
    pub rules: i64,
    /// It gets every alert without a rule made by hand.
    pub all_alerts: bool,
    pub pending: i64,
    pub dead: i64,
}

/// A rule compared with an alert.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RuleCheck {
    pub name: String,
    pub enabled: bool,
    pub muted: bool,
    pub unmet: Vec<String>,
    pub min_severity: String,
    pub channels: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Trace {
    pub stage: String,
    pub generated_at: String,
    pub routed_at: Option<String>,
    pub recovery: bool,
    pub rules: Vec<RuleCheck>,
    pub deliveries: Vec<Delivery>,
}

/// Whether alerts can reach people.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertHealth {
    pub problems: Vec<String>,
    pub overdue: i64,
    pub failing_channels: Vec<String>,
    pub unmatched: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ReportSchedule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub kind: String,
    pub format: String,
    pub group_id: Option<String>,
    pub environment: Option<String>,
    pub severity: Option<String>,
    pub period_days: Option<i32>,
    pub target: Option<f64>,
    pub frequency: String,
    pub weekday: Option<i32>,
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    pub timezone: String,
    pub channel_id: String,
    pub channel_name: String,
    pub recipients: Vec<String>,
    pub next_run_at: String,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PatchSchedule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub group_id: String,
    pub group_name: String,
    pub selection: String,
    pub allow_removals: bool,
    pub reboot: String,
    pub maintenance_window_id: Option<String>,
    pub maintenance_window: Option<String>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    pub auto_start: bool,
    pub frequency: String,
    pub weekday: Option<i32>,
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    pub timezone: String,
    pub next_run_at: String,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub owner_name: String,
    pub last_job_id: Option<String>,
    pub last_job_status: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TicketLink {
    pub label: String,
    pub url: Option<String>,
}

/// Channel kinds: name in the API, label, icon.
pub const CHANNEL_KINDS: &[(&str, &str, &str)] = &[
    ("telegram", "Telegram", "send"),
    ("email", "Email (SMTP)", "mail"),
    ("slack", "Slack", "send"),
    ("teams", "Microsoft Teams", "users"),
    ("discord", "Discord", "send"),
    ("ntfy", "ntfy", "bell"),
    ("webhook", "Webhook", "plug"),
    ("jira", "Jira", "check"),
    ("servicenow", "ServiceNow", "check"),
];

impl Channel {
    /// Label and icon of the kind.
    pub fn kind_display(&self) -> (&'static str, &'static str) {
        CHANNEL_KINDS
            .iter()
            .find(|(k, ..)| *k == self.kind)
            .map_or(("Unknown", "plug"), |(_, label, icon)| (*label, *icon))
    }

    /// Where messages go, for display.
    pub fn target(&self) -> String {
        let s = &self.settings;
        match self.kind.as_str() {
            "telegram" => format!("chat {}", s["chat_id"].as_str().unwrap_or("?")),
            "slack" | "teams" | "discord" => "The channel of the webhook URL".to_owned(),
            "ntfy" => format!(
                "topic {} on {}",
                s["topic"].as_str().unwrap_or("?"),
                s["server"].as_str().unwrap_or("?")
            ),
            "jira" => format!(
                "project {} on {}",
                s["project"].as_str().unwrap_or("?"),
                s["url"].as_str().unwrap_or("?")
            ),
            "servicenow" => format!(
                "{} on {}",
                if s["table"] == "change_request" {
                    "change requests"
                } else {
                    "incidents"
                },
                s["url"].as_str().unwrap_or("?")
            ),
            "webhook" => s["url"].as_str().unwrap_or("?").to_owned(),
            _ => {
                let to: Vec<&str> = s["to"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                format!(
                    "{} via {}:{}",
                    to.join(", "),
                    s["host"].as_str().unwrap_or("?"),
                    s["port"].as_u64().unwrap_or(0)
                )
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TestResult {
    pub sent: bool,
    pub error: Option<String>,
    pub response: Option<String>,
    /// Enabled rules that send alerts to the channel.
    pub rules: i64,
}

/// A limit of the alerts on hosts. 0 turns the alert off.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct LimitSetting {
    pub name: String,
    pub min: f64,
    pub max: f64,
    pub whole: bool,
    pub default: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct LimitSet {
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub limits: std::collections::BTreeMap<String, f64>,
    pub updater_name: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertLimits {
    pub settings: Vec<LimitSetting>,
    pub measured: bool,
    pub general: Option<LimitSet>,
    pub groups: Vec<LimitSet>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertKind {
    pub kind: String,
    pub description: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub automatic: bool,
    pub enabled: bool,
    pub event_kinds: Vec<String>,
    pub min_severity: String,
    pub criticalities: Vec<String>,
    pub agent_ids: Vec<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub environments: Vec<String>,
    pub kev_only: bool,
    pub channel_ids: Vec<String>,
    pub notify_recovery: bool,
    pub escalate_after_minutes: Option<i32>,
    pub escalation_channel_ids: Vec<String>,
    pub muted_until: Option<String>,
}

impl AlertRule {
    /// The rule as an update body, with `muted_until` replaced.
    pub fn body_with_mute(&self, muted_until: Option<String>) -> serde_json::Value {
        serde_json::json!({
            "name": self.name, "enabled": self.enabled, "event_kinds": self.event_kinds,
            "min_severity": self.min_severity, "criticalities": self.criticalities,
            "agent_ids": self.agent_ids, "group_ids": self.group_ids,
            "environments": self.environments, "kev_only": self.kev_only, "channel_ids": self.channel_ids,
            "notify_recovery": self.notify_recovery,
            "escalate_after_minutes": self.escalate_after_minutes,
            "escalation_channel_ids": self.escalation_channel_ids, "muted_until": muted_until,
        })
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Delivery {
    pub id: i64,
    pub event_id: i64,
    pub event_title: String,
    pub severity: String,
    pub channel_name: String,
    pub channel_kind: String,
    pub rule_name: Option<String>,
    pub purpose: String,
    pub recovery: bool,
    pub status: String,
    pub stage: String,
    pub attempts: i32,
    pub next_attempt_at: String,
    pub claimed_at: Option<String>,
    pub response: Option<String>,
    pub ticket_label: Option<String>,
    pub ticket_url: Option<String>,
    pub last_error: Option<String>,
    pub sent_at: Option<String>,
    pub created_at: String,
}

/// Badge class for an alert severity.
pub fn severity_class(sev: &str) -> &'static str {
    match sev {
        "critical" => "badge risk-critical",
        "high" => "badge risk-high",
        "medium" => "badge risk-medium",
        "low" => "badge risk-low",
        _ => "badge",
    }
}

// -------------------------------------------------------------- compliance

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ComplianceSummary {
    pub hosts: i64,
    pub hosts_assessed: i64,
    pub hosts_compliant: i64,
    pub compliance_percent: Option<f64>,
    #[serde(default)]
    pub accepted_findings: i64,
    pub open_findings: i64,
    pub kev_open: i64,
    pub open_critical: i64,
    pub open_high: i64,
    pub open_medium: i64,
    pub open_low: i64,
    pub overdue: i64,
    pub overdue_critical: i64,
    pub overdue_high: i64,
    pub overdue_medium: i64,
    pub overdue_low: i64,
    pub age_0_7: i64,
    pub age_8_30: i64,
    pub age_31_90: i64,
    pub age_over_90: i64,
    pub unpatched_critical_assets: i64,
    pub reboot_pending: i64,
    pub remediated_30d: i64,
    pub remediated_within_sla_30d: i64,
    pub mean_days_to_remediate_90d: Option<f64>,
    pub patch_targets_30d: i64,
    pub patch_targets_succeeded_30d: i64,
    pub patch_targets_failed_30d: i64,
    pub patch_success_percent_30d: Option<f64>,
    pub patch_jobs_failed_30d: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostCompliance {
    pub id: String,
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub criticality: String,
    pub assessed: bool,
    pub compliant: Option<bool>,
    pub open_findings: i64,
    pub overdue: i64,
    pub risk_critical: i64,
    pub risk_high: i64,
    pub oldest_overdue_since: Option<String>,
    pub reboot_required: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HistoryPoint {
    pub day: String,
    pub hosts: i64,
    pub hosts_assessed: i64,
    pub hosts_compliant: i64,
    pub compliance_percent: Option<f64>,
    pub open_findings: i64,
    pub overdue_findings: i64,
    pub risk_critical: i64,
    pub risk_high: i64,
    pub kev_findings: i64,
}

// ------------------------------------------------------------ integrations

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Integration {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub enabled: bool,
    pub settings: serde_json::Value,
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    pub status: String,
    pub last_attempt_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_duration_ms: Option<i64>,
    pub last_error: Option<String>,
    pub consecutive_failures: i32,
    pub next_run_at: String,
    pub hosts: i64,
    pub linked_hosts: i64,
    pub open_events: i64,
}

impl Integration {
    pub fn kind_label(&self) -> &'static str {
        match self.kind.as_str() {
            "zabbix" => "Zabbix",
            "wazuh" => "Wazuh",
            _ => "Other",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct IntegrationHost {
    pub external_id: String,
    pub name: String,
    pub display_name: Option<String>,
    pub ips: Vec<String>,
    pub availability: String,
    pub external_status: Option<String>,
    pub disabled: bool,
    pub agent_id: Option<String>,
    pub agent_hostname: Option<String>,
    pub link_method: Option<String>,
    pub open_events: i64,
    pub last_seen_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct IntegrationTest {
    pub ok: bool,
    pub version: Option<String>,
    pub hosts: usize,
    pub events: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostLink {
    pub integration_id: String,
    pub integration_name: String,
    pub kind: String,
    pub integration_status: String,
    pub integration_last_success_at: Option<String>,
    pub external_id: String,
    pub name: String,
    pub availability: String,
    pub external_status: Option<String>,
    pub disabled: bool,
    pub link_method: String,
    pub last_seen_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ExternalEvent {
    pub id: i64,
    pub integration_id: String,
    pub integration_name: String,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub rule_id: Option<String>,
    pub acknowledged: bool,
    pub data: serde_json::Value,
    pub occurred_at: String,
    pub resolved_at: Option<String>,
}

impl ExternalEvent {
    /// Wazuh alerts are point-in-time; Zabbix problems stay open until they clear.
    pub fn is_alert(&self) -> bool {
        self.data["kind"] == "alert"
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ExternalContext {
    pub links: Vec<HostLink>,
    pub events: Vec<ExternalEvent>,
}

pub fn availability_class(a: &str) -> &'static str {
    match a {
        "available" => "badge ok",
        "unavailable" => "badge bad",
        _ => "badge",
    }
}

// ------------------------------------------------------------ agent releases

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AgentRelease {
    pub id: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub key_id: String,
    pub uploaded_by: Option<String>,
    pub uploaded_at: String,
    pub withdrawn_at: Option<String>,
    pub hosts_running: i64,
    pub hosts_older: i64,
    pub jobs_in_progress: i64,
    pub jobs_succeeded: i64,
    pub jobs_failed: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ReleaseKeys {
    pub key_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Rollout {
    pub queued: Vec<String>,
    pub up_to_date: u64,
    pub other_target: u64,
    pub busy: u64,
    pub unknown_version: u64,
    pub not_active: u64,
}

// ------------------------------------------------------- fleet and dashboard

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct OsCount {
    pub distro: Option<String>,
    pub name: Option<String>,
    pub hosts: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FleetOverview {
    pub hosts: i64,
    pub up_to_date: i64,
    pub needs_updates: i64,
    pub update_error: i64,
    pub update_unknown: i64,
    pub outdated_packages: i64,
    pub security_updates: i64,
    pub vulnerable_hosts: i64,
    pub compliant: i64,
    pub warning: i64,
    pub critical: i64,
    pub never_assessed: i64,
    pub last_inventory_at: Option<String>,
    pub os: Vec<OsCount>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PackageTrendPoint {
    pub captured_hour: String,
    pub hosts: i64,
    pub hosts_reporting: i64,
    pub total_packages: i64,
    pub outdated_packages: i64,
    pub security_updates: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FleetPackage {
    pub name: String,
    pub hosts: i64,
    pub versions: i64,
    pub outdated_hosts: i64,
    pub security_hosts: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PackageHost {
    pub agent_id: String,
    pub hostname: String,
    pub os_name: Option<String>,
    pub arch: String,
    pub installed_version: String,
    pub available_version: Option<String>,
    pub is_security: bool,
    pub repository: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FleetRepository {
    pub repo_id: String,
    pub name: String,
    pub url: Option<String>,
    pub hosts: i64,
    pub enabled_hosts: i64,
    pub last_seen_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FleetVulnerability {
    pub cve_id: String,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f32>,
    pub kev: bool,
    pub hosts: i64,
    pub findings: i64,
    pub max_risk_score: Option<i16>,
    pub remediation: String,
    pub overdue: i64,
    pub first_detected_at: String,
    pub packages: Vec<String>,
    pub package_count: i64,
    pub fixed_versions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AlertOverview {
    pub unread: i64,
    pub open: i64,
    pub critical: i64,
    pub high: i64,
    pub vulnerability: i64,
    pub patch: i64,
    pub host: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct JobSummary {
    pub total: i64,
    pub planning: i64,
    pub awaiting_approval: i64,
    pub approved: i64,
    pub running: i64,
    pub completed: i64,
    pub completed_with_failures: i64,
    pub failed: i64,
    pub cancelled: i64,
    pub scheduled: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SlaViolation {
    pub agent_id: String,
    pub hostname: String,
    pub cve_id: String,
    pub package: String,
    pub risk_level: Option<String>,
    pub risk_score: Option<i16>,
    pub kev: bool,
    pub fix_available: bool,
    pub first_detected_at: String,
    pub sla_due_at: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SlaPolicy {
    pub critical_days: u32,
    pub high_days: u32,
    pub medium_days: u32,
    pub low_days: u32,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RecentChange {
    pub cve_id: String,
    #[serde(flatten)]
    pub change: CveChange,
}

/// Where the audit log is sent.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ForwardTo {
    pub enabled: bool,
    pub host: String,
    pub port: i32,
    pub transport: String,
    pub format: String,
    pub framing: String,
    pub ca_pem: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ForwardStatus {
    pub last_sent_at: Option<String>,
    pub failing_since: Option<String>,
    pub last_error: Option<String>,
    pub waiting: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Forwarding {
    pub destination: Option<ForwardTo>,
    pub status: Option<ForwardStatus>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ForwardTest {
    pub sent: bool,
    pub error: Option<String>,
}

/// The proxy of the server and the worker.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
pub struct ProxySetting {
    pub url: Option<String>,
    pub username: Option<String>,
    pub has_password: bool,
    pub direct: Vec<String>,
    /// From the environment of the server, used without a setting.
    pub environment: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ProxyTest {
    pub ok: bool,
    pub target: String,
    pub via: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct Branding {
    pub organization: Option<String>,
    /// PNG as base64.
    pub logo: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Container {
    pub agent_id: String,
    pub hostname: String,
    pub name: String,
    pub image: String,
    pub image_created_at: Option<String>,
    pub state: String,
    pub health: Option<String>,
    pub problem: bool,
    pub project: Option<String>,
    pub ports: Vec<String>,
    pub since: String,
    /// Percent of all processor time of the host.
    pub cpu: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ContainerPoint {
    pub at: String,
    pub cpu: f64,
    pub cpu_max: f64,
    pub memory: f64,
    pub memory_max: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct DevicePoint {
    pub at: String,
    pub used: Option<f64>,
    pub used_max: Option<f64>,
    pub inbound: f64,
    pub outbound: f64,
    pub detail: Option<f64>,
    pub detail_max: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct DeviceHistory {
    pub bucket_secs: i64,
    pub points: Vec<DevicePoint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ContainerHistory {
    pub bucket_secs: i64,
    pub points: Vec<ContainerPoint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ContainerImage {
    pub image_id: String,
    pub tags: Vec<String>,
    pub size_bytes: i64,
    pub created_at: Option<String>,
    pub containers: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostDocker {
    pub reported_at: Option<String>,
    pub version: Option<String>,
    pub error: Option<String>,
    pub containers: Vec<Container>,
    pub images: Vec<ContainerImage>,
}

// -------------------------------------------------------- CIS benchmarks

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct BenchmarkSchedule {
    pub profile: String,
    pub interval_days: i32,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct BenchmarkSummary {
    pub hosts: i64,
    pub hosts_ready: i64,
    pub hosts_scanned: i64,
    pub average_score: Option<f64>,
    pub active: i64,
    pub schedule: Option<BenchmarkSchedule>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct BenchmarkHost {
    pub agent_id: String,
    pub hostname: String,
    pub os_name: Option<String>,
    pub ready: bool,
    pub openscap: Option<bool>,
    pub active: Option<String>,
    pub scanned_at: Option<String>,
    pub score: Option<f64>,
    pub passed: Option<i32>,
    pub failed: Option<i32>,
    pub failed_high: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FailedRule {
    pub rule_id: String,
    pub title: String,
    pub section: Option<String>,
    pub severity: String,
    pub hosts: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct BenchmarkRule {
    pub rule_id: String,
    pub title: String,
    pub section: Option<String>,
    pub severity: String,
    pub result: String,
    pub since: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct BenchmarkScan {
    pub status: String,
    pub requested_at: String,
    pub requested_by: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub benchmark: Option<String>,
    pub content_version: Option<String>,
    pub score: Option<f64>,
    pub passed: Option<i32>,
    pub failed: Option<i32>,
    pub unclear: Option<i32>,
    pub not_applicable: Option<i32>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostBenchmark {
    pub ready: bool,
    pub openscap: Option<bool>,
    pub scans: Vec<BenchmarkScan>,
    pub rules: Vec<BenchmarkRule>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ScansRequested {
    pub queued: u64,
    pub busy: u64,
    pub not_ready: u64,
    pub not_found: u64,
}

// ------------------------------------------------------ resource metrics

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct MetricsOverview {
    pub hosts: i64,
    pub ok: i64,
    pub warning: i64,
    pub critical: i64,
    pub stale: i64,
    pub none: i64,
    pub critical_cpu: i64,
    pub critical_memory: i64,
    pub critical_disk: i64,
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub failed_services: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostLoad {
    pub id: String,
    pub hostname: String,
    pub environment: Option<String>,
    pub ip_addresses: Vec<String>,
    pub online: bool,
    pub booted_at: Option<i64>,
    pub level: String,
    pub cpu: Option<f64>,
    pub load5: Option<f64>,
    pub memory: Option<f64>,
    pub memory_total_bytes: Option<i64>,
    pub disk: Option<f64>,
    pub disk_mount: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FleetPoint {
    pub at: String,
    pub hosts: i64,
    pub cpu: f64,
    pub memory: f64,
    pub load1: f64,
    pub disk_read: f64,
    pub disk_write: f64,
    pub net_rx: f64,
    pub net_tx: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FilesystemDay {
    pub mount_point: String,
    pub day: String,
    pub used_bytes: i64,
    pub available_bytes: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ProblemDay {
    pub day: String,
    pub severe: i64,
    pub other: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PastProblem {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub agent_id: Option<String>,
    pub details: serde_json::Value,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ProblemHistory {
    pub days: Vec<ProblemDay>,
    pub total: i64,
    pub problems: Vec<PastProblem>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostPoint {
    pub at: String,
    pub cpu: f64,
    pub cpu_max: f64,
    pub iowait: f64,
    pub load1: f64,
    pub memory: f64,
    pub memory_max: f64,
    pub swap: Option<f64>,
    pub disk_read: f64,
    pub disk_write: f64,
    pub net_rx: f64,
    pub net_tx: f64,
    pub tasks: Option<f64>,
    pub open_files: Option<f64>,
    pub context_switches: Option<f64>,
    pub interrupts: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostMetrics {
    pub sampled_at: Option<String>,
    pub level: String,
    pub sample: Option<MetricSample>,
    pub clock_offset: Option<i64>,
    pub bucket_secs: i64,
    pub points: Vec<HostPoint>,
}

/// When a filesystem is expected to be full.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FilesystemForecast {
    pub mount_point: String,
    pub status: String,
    pub history_days: f64,
    pub growth_per_day: Option<f64>,
    pub full_earliest: Option<String>,
    pub full_at: Option<String>,
    pub full_latest: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FillingFilesystem {
    pub agent_id: String,
    pub hostname: String,
    pub used_bytes: u64,
    pub available_bytes: u64,
    #[serde(flatten)]
    pub forecast: FilesystemForecast,
}

/// The newest sample as the agent sent it.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct MetricSample {
    pub period_secs: u32,
    pub cpu: CpuUsage,
    pub load_average: [f64; 3],
    pub memory: MemoryUsage,
    pub pressure: Option<Pressure>,
    pub disks: Vec<DiskRate>,
    pub filesystems: Vec<FilesystemUsage>,
    pub interfaces: Vec<InterfaceRate>,
    pub tcp: Option<TcpUsage>,
    /// Missing from agents that do not report them.
    #[serde(default)]
    pub processes: Vec<ProcessUse>,
    pub system: Option<SystemUsage>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SystemUsage {
    pub tasks: u32,
    pub tasks_max: u32,
    pub tasks_running: u32,
    pub tasks_blocked: u32,
    pub processes: u32,
    pub open_files: u64,
    pub open_files_max: u64,
    pub booted_at: i64,
    pub users: Option<u32>,
    #[serde(default)]
    pub read_only: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ProcessUse {
    pub pid: u32,
    pub name: String,
    pub cpu: f64,
    pub memory_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CpuUsage {
    pub used: f64,
    pub user: f64,
    pub system: f64,
    pub iowait: f64,
    pub steal: f64,
    pub cores: Vec<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct MemoryUsage {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Pressure {
    pub cpu_some: f64,
    pub memory_some: f64,
    pub io_some: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct DiskRate {
    pub name: String,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub reads: f64,
    pub writes: f64,
    pub busy: f64,
    pub latency_ms: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FilesystemUsage {
    pub mount_point: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub inodes_total: u64,
    pub inodes_used: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct InterfaceRate {
    pub name: String,
    pub up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub errors: f64,
    pub drops: f64,
    pub speed_mbps: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct TcpUsage {
    pub established: u32,
    pub retransmitted: Option<f64>,
}

/// What a service check looks at, as the API and the agent write it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Probe {
    Service {
        name: String,
    },
    Port {
        port: u16,
    },
    Process {
        name: String,
    },
    Http {
        port: u16,
        #[serde(default)]
        tls: bool,
        host: Option<String>,
        path: String,
        status: Option<u16>,
    },
    Certificate {
        port: u16,
        host: Option<String>,
        days: u16,
    },
    Log {
        path: String,
        text: String,
        #[serde(default)]
        ignore_case: bool,
        minutes: u16,
    },
}

impl Probe {
    pub fn label(&self) -> String {
        match self {
            Probe::Service { name } => format!("Service {name} runs"),
            Probe::Port { port } => format!("Port {port} answers"),
            Probe::Process { name } => format!("Process {name} runs"),
            Probe::Http {
                port,
                tls,
                host,
                path,
                status,
            } => {
                let scheme = if *tls { "https" } else { "http" };
                let host = host.as_deref().unwrap_or("localhost");
                let want = status.map_or("200 to 399".to_owned(), |s| s.to_string());
                format!("{scheme}://{host}:{port}{path} answers {want}")
            }
            Probe::Certificate { port, host, days } => {
                let host = host
                    .as_deref()
                    .map(|h| format!(" for {h}"))
                    .unwrap_or_default();
                format!("Certificate on port {port}{host} lasts more than {days} days")
            }
            Probe::Log {
                path,
                text,
                minutes,
                ..
            } => format!("“{text}” not in {path} for {minutes} minutes"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ServiceCheck {
    pub id: String,
    pub name: String,
    pub probe: Probe,
    pub severity: String,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub environment: Option<String>,
    pub enabled: bool,
    pub hosts: i64,
    pub ok: i64,
    pub failing: i64,
}

/// What the server checks itself.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExternalTarget {
    Website {
        url: String,
        status: Option<u16>,
        #[serde(default)]
        any_certificate: bool,
    },
    Port {
        host: String,
        port: u16,
    },
    Certificate {
        host: String,
        port: u16,
        days: u16,
        #[serde(default)]
        any_certificate: bool,
    },
    Domain {
        domain: String,
        days: u16,
    },
}

impl ExternalTarget {
    pub fn label(&self) -> String {
        let at = |h: &str, p: &u16| {
            if h.contains(':') {
                format!("[{h}]:{p}")
            } else {
                format!("{h}:{p}")
            }
        };
        match self {
            Self::Website { url, .. } => url.clone(),
            Self::Port { host, port } => format!("Port {}", at(host, port)),
            Self::Certificate { host, port, .. } => format!("Certificate of {}", at(host, port)),
            Self::Domain { domain, .. } => format!("Domain {domain}"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ExternalCheck {
    pub id: String,
    pub name: String,
    pub target: ExternalTarget,
    pub severity: String,
    pub interval_secs: i64,
    pub enabled: bool,
    pub state: Option<String>,
    pub detail: Option<String>,
    pub expires_at: Option<String>,
    pub response_ms: Option<i64>,
    pub since: Option<String>,
    pub checked_at: Option<String>,
    pub uptime_day: Option<f64>,
    pub uptime_month: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct CheckHour {
    pub start: String,
    pub uptime: Option<f64>,
    pub response_ms: Option<f64>,
    pub response_max_ms: Option<f64>,
}

/// One check on one host.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct HostCheck {
    pub agent_id: String,
    pub hostname: String,
    pub environment: Option<String>,
    pub name: String,
    pub probe: Probe,
    pub severity: String,
    pub state: String,
    pub detail: Option<String>,
    pub since: Option<String>,
    pub expires_at: Option<String>,
    pub checked_at: Option<String>,
}

/// Whether and with what limits a customer uses AI.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiSettings {
    pub enabled: bool,
    pub monthly_tokens: i64,
    /// Millionths of a US dollar.
    pub monthly_cost: Option<i64>,
    pub requests_per_minute: i64,
    pub share_output: bool,
    pub updater_name: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiProviderSettings {
    pub kind: String,
    pub model: String,
    pub url: Option<String>,
    pub ca_pem: Option<String>,
    pub max_output_tokens: i64,
    pub timeout_secs: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiProvider {
    pub id: String,
    pub name: String,
    pub settings: AiProviderSettings,
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    pub enabled: bool,
    pub position: i64,
    /// Millionths of a US dollar for a million tokens.
    pub input_price: Option<i64>,
    pub output_price: Option<i64>,
    pub state: String,
    pub paused_until: Option<String>,
    pub last_error: Option<String>,
    pub last_success_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiTest {
    pub ok: bool,
    pub duration_ms: i64,
    pub error: Option<String>,
    pub models: Vec<String>,
}

/// Use of one model in this month.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiUse {
    pub provider_name: String,
    pub model: String,
    pub requests: i64,
    pub failed: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost: i64,
    pub without_price: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiTool {
    pub name: String,
    pub description: String,
    pub permission: String,
    pub risk: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiStatus {
    pub enabled: bool,
    pub ready: bool,
    pub destinations: Vec<String>,
}

/// A record that an answer names.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiEvidence {
    #[serde(rename = "ref")]
    pub reference: String,
    pub label: String,
    pub path: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiStep {
    pub tool: String,
    pub input: serde_json::Value,
    pub outcome: String,
    pub records: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiStatement {
    pub text: String,
    pub refs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiCause {
    pub text: String,
    pub confidence: String,
    pub refs: Vec<String>,
    pub against: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiAdvice {
    pub text: String,
    pub side_effects: Option<String>,
    pub refs: Vec<String>,
    #[serde(default)]
    pub runbook: Option<AiRunbook>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiRunbook {
    pub id: String,
    pub name: String,
    pub service: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiDiagnosis {
    pub facts: Vec<AiStatement>,
    pub causes: Vec<AiCause>,
    pub unknown: Vec<String>,
    pub advice: Vec<AiAdvice>,
    pub unproven: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AiQuestion {
    pub requester_name: String,
    /// The host of a diagnosis.
    pub agent_id: Option<String>,
    pub id: String,
    pub kind: String,
    pub hostname: Option<String>,
    pub diagnosis: Option<AiDiagnosis>,
    pub question: String,
    pub status: String,
    pub answer: Option<String>,
    pub evidence: Vec<AiEvidence>,
    pub steps: Vec<AiStep>,
    pub hidden: bool,
    pub error: Option<String>,
    pub provider_name: Option<String>,
    pub model: Option<String>,
    pub created_at: String,
}

/// How to log in to a network device, without the community or passwords.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SnmpLogin {
    /// `v2c` or `v3`. The rest is for `v3`.
    pub version: String,
    pub user: Option<String>,
    pub digest: Option<String>,
    pub cipher: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct SnmpAccess {
    pub host: String,
    pub port: u16,
    pub login: SnmpLogin,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct NetworkDevice {
    pub id: String,
    pub name: String,
    pub access: SnmpAccess,
    pub severity: String,
    pub interval_secs: i64,
    pub enabled: bool,
    pub state: Option<String>,
    pub detail: Option<String>,
    pub since: Option<String>,
    pub checked_at: Option<String>,
    pub answered_at: Option<String>,
    pub sys_name: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub uptime_secs: Option<i64>,
    pub more_ports: bool,
    pub ports: i64,
    pub ports_up: i64,
    pub ports_watched: i64,
    pub ports_bad: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct NetworkPort {
    pub id: i64,
    pub name: String,
    pub alias: Option<String>,
    pub speed_mbps: Option<i64>,
    pub enabled: bool,
    pub state: String,
    pub since: String,
    pub watched: bool,
    pub problem: Option<String>,
    pub in_bps: Option<i64>,
    pub out_bps: Option<i64>,
    pub error_percent: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct NetworkDeviceDetail {
    pub device: NetworkDevice,
    pub ports: Vec<NetworkPort>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PortHistory {
    pub step_minutes: i64,
    pub points: Vec<PortTraffic>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PortTraffic {
    pub start: String,
    pub in_bps: f64,
    pub out_bps: f64,
    pub in_max_bps: f64,
    pub out_max_bps: f64,
    pub errors: f64,
    pub discards: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct FrameworkOverview {
    pub id: String,
    pub controls: i64,
    pub implemented: i64,
    pub partial: i64,
    pub not_implemented: i64,
    pub not_applicable: i64,
    pub needs_review: i64,
    pub not_assessed: i64,
    pub ready_percent: Option<f64>,
    pub overdue_reviews: i64,
    pub open_findings: i64,
    pub without_valid_evidence: i64,
    pub evidence_ending: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Judgement {
    pub status: String,
    pub statement: String,
    pub plan: String,
    pub owner_id: Option<String>,
    pub owner_name: Option<String>,
    pub tested_on: Option<String>,
    pub review_on: Option<String>,
    pub judge_name: String,
    pub judged_at: String,
    pub approver_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
pub struct EvidenceCount {
    pub valid: i64,
    pub unreviewed: i64,
    pub expired: i64,
    pub ending: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlState {
    pub number: String,
    pub title: String,
    pub collectors: Vec<String>,
    pub judgement: Option<Judgement>,
    pub evidence: EvidenceCount,
    pub open_findings: i64,
    pub counts_as: String,
    pub because: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlDetail {
    #[serde(flatten)]
    pub state: ControlState,
    pub history: Vec<ControlStep>,
    pub may_approve: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlStep {
    pub at: String,
    pub status: String,
    pub statement: String,
    pub actor_name: String,
    pub approved: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlChange {
    pub control: String,
    pub before: String,
    pub now: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlOwner {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlFinding {
    pub id: String,
    pub framework: String,
    pub control: String,
    pub title: String,
    pub severity: String,
    pub plan: String,
    pub owner_id: Option<String>,
    pub owner_name: Option<String>,
    pub due_on: Option<String>,
    pub overdue: bool,
    pub creator_name: String,
    pub created_at: String,
    pub resolution: Option<String>,
    pub resolver_name: Option<String>,
    pub resolved_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct EvidenceFact {
    pub label: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ControlLink {
    pub framework: String,
    pub control: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ControlEvidence {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub collector: Option<String>,
    pub note: String,
    pub link: Option<String>,
    pub facts: Option<Vec<EvidenceFact>>,
    pub file_name: Option<String>,
    pub file_bytes: Option<i64>,
    pub digest: String,
    pub collected_at: String,
    pub expires_on: String,
    pub expired: bool,
    pub restricted: bool,
    pub creator_name: String,
    pub review: Option<String>,
    pub reviewer_name: Option<String>,
    pub controls: Vec<ControlLink>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Risk {
    pub id: String,
    pub number: i64,
    pub title: String,
    pub asset: String,
    pub threat: String,
    pub vulnerability: String,
    pub likelihood: i64,
    pub impact: i64,
    pub measures: String,
    pub residual_likelihood: Option<i64>,
    pub residual_impact: Option<i64>,
    pub score: i64,
    pub level: String,
    pub inherent_level: String,
    pub treatment: Option<String>,
    pub reason: String,
    pub plan: String,
    pub owner_id: Option<String>,
    pub owner_name: Option<String>,
    pub review_on: Option<String>,
    pub creator_name: String,
    pub created_at: String,
    pub judge_name: String,
    pub judged_at: String,
    pub approver_name: Option<String>,
    pub closed_reason: Option<String>,
    pub controls: Vec<ControlLink>,
    pub overdue: bool,
    pub state: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RiskStep {
    pub at: String,
    pub actor_name: String,
    pub approved: bool,
    pub entry: RiskEntry,
}

/// A risk as it was at an earlier decision.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RiskEntry {
    pub likelihood: i64,
    pub impact: i64,
    pub residual_likelihood: Option<i64>,
    pub residual_impact: Option<i64>,
    pub treatment: Option<String>,
    pub reason: String,
    pub review_on: Option<String>,
    pub closed_reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct RiskDetail {
    #[serde(flatten)]
    pub risk: Risk,
    pub history: Vec<RiskStep>,
    pub may_approve: bool,
}

/// Things that are watched, and how many have a problem.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Watched {
    pub total: i64,
    pub failing: i64,
    pub unknown: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Monitoring {
    pub hosts: MetricsOverview,
    pub filling: i64,
    pub in_maintenance: i64,
    pub service_checks: Watched,
    pub external_checks: Option<Watched>,
    pub network_devices: Option<Watched>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct OpenRisks {
    pub open: i64,
    pub critical: i64,
    pub high: i64,
    pub overdue: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct NextWindow {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub open: bool,
    pub at: Option<String>,
    pub jobs: i64,
}

/// How every part of the platform is. A part is empty when the user may not
/// read it.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct PlatformOverview {
    pub monitoring: Option<Monitoring>,
    pub vulnerabilities: Option<VulnSummary>,
    pub frameworks: Option<Vec<FrameworkOverview>>,
    pub risks: Option<OpenRisks>,
    pub approvals: Option<i64>,
    pub windows: Option<Vec<NextWindow>>,
}

/// How a host, website or port did in a period.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AvailabilityItem {
    pub kind: String,
    pub id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub applications: Vec<String>,
    pub environment: Option<String>,
    pub down_secs: f64,
    pub planned_secs: f64,
    pub outages: Option<i64>,
    pub measured_percent: f64,
    pub uptime: Option<f64>,
    pub status: String,
    pub allowed_secs: f64,
    pub days: Vec<Option<f64>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AvailabilityTotals {
    pub met: i64,
    pub missed: i64,
    pub not_measured: i64,
    pub uptime: Option<f64>,
    pub down_secs: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AvailabilityReport {
    pub from: String,
    pub target: f64,
    pub since: Option<String>,
    pub total: i64,
    pub totals: AvailabilityTotals,
    pub items: Vec<AvailabilityItem>,
}

/// Hosts, websites and domains that belong together.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Application {
    pub id: String,
    pub name: String,
    pub description: String,
    pub hosts: Vec<AppHost>,
    pub checks: Vec<AppCheck>,
    pub problems: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AppHost {
    pub id: String,
    pub name: String,
    pub ip_addresses: Vec<String>,
    pub online: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct AppCheck {
    pub id: String,
    pub name: String,
    pub target: ExternalTarget,
    pub enabled: bool,
    pub state: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ApplicationAvailability {
    pub id: String,
    pub name: String,
    pub description: String,
    pub status: String,
    pub worst: Option<f64>,
    pub totals: AvailabilityTotals,
    pub hosts: usize,
    pub checks: usize,
}
