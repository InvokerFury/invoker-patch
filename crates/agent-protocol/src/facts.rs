//! Host facts, heartbeats and inventory reports sent by agents.

use invoker_package_inventory::{Package, PackageFormat};
use serde::{Deserialize, Serialize};

use crate::{AgentConfig, ValidationError, check_text, invalid};

pub const MAX_PACKAGES: usize = 30_000;
pub const MAX_REPOSITORIES: usize = 500;
pub const MAX_SERVICES: usize = 1_000;
pub const MAX_OUTDATED_FILES: usize = 20;
pub const MAX_DISKS: usize = 128;
pub const MAX_ADDRESSES: usize = 64;
pub const MAX_UPDATES: usize = 10_000;
pub const MAX_ADVISORIES_PER_UPDATE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageManager {
    Dnf,
    Yum,
    Apt,
}

impl PackageManager {
    pub fn format(self) -> PackageFormat {
        match self {
            PackageManager::Dnf | PackageManager::Yum => PackageFormat::Rpm,
            PackageManager::Apt => PackageFormat::Deb,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PackageManager::Dnf => "dnf",
            PackageManager::Yum => "yum",
            PackageManager::Apt => "apt",
        }
    }
}

/// Parsed `/etc/os-release`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// `ID`, e.g. `rhel`, `rocky`, `almalinux`, `ol`, `centos`, `debian`, `ubuntu`.
    pub id: String,
    /// `ID_LIKE` entries.
    pub id_like: Vec<String>,
    pub name: String,
    /// `VERSION_ID`, e.g. `9.4`, `22.04`, `12`.
    pub version_id: String,
    pub pretty_name: String,
    /// `VERSION_CODENAME` when present (Debian/Ubuntu).
    pub codename: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuInfo {
    pub model: String,
    pub logical_cores: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount_point: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repository {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Base URL or mirror list, with any credentials stripped by the agent.
    pub url: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState {
    Running,
    Failed,
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceState::Running => "running",
            ServiceState::Failed => "failed",
        }
    }
}

/// A systemd service that is running or has failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Unit name without `.service`.
    pub name: String,
    pub description: String,
    pub state: ServiceState,
    /// Program files the service still runs although an update replaced them.
    /// `None` when not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outdated_files: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostFacts {
    pub hostname: String,
    pub fqdn: Option<String>,
    pub machine_id: String,
    pub os: OsInfo,
    pub kernel_version: String,
    pub architecture: String,
    pub cpu: CpuInfo,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    pub disks: Vec<DiskInfo>,
    pub ip_addresses: Vec<String>,
    pub package_manager: Option<PackageManager>,
    pub reboot_required: bool,
    pub uptime_secs: u64,
    /// Agents before 0.11 leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::HostIdentity>,
}

impl HostFacts {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_text("hostname", &self.hostname, 253)?;
        if let Some(f) = &self.fqdn {
            check_text("fqdn", f, 253)?;
        }
        for (field, v, max) in [
            ("os.id", &self.os.id, 64),
            ("os.name", &self.os.name, 128),
            ("os.version_id", &self.os.version_id, 64),
            ("os.pretty_name", &self.os.pretty_name, 256),
            ("kernel_version", &self.kernel_version, 256),
            ("architecture", &self.architecture, 32),
            ("cpu.model", &self.cpu.model, 256),
        ] {
            check_text(field, v, max)?;
        }
        if self.disks.len() > MAX_DISKS {
            return Err(invalid("disks", "too many entries"));
        }
        for d in &self.disks {
            check_text("disks.mount_point", &d.mount_point, 4096)?;
            check_text("disks.filesystem", &d.filesystem, 64)?;
        }
        if self.ip_addresses.len() > MAX_ADDRESSES {
            return Err(invalid("ip_addresses", "too many entries"));
        }
        for a in &self.ip_addresses {
            a.parse::<std::net::IpAddr>()
                .map_err(|_| invalid("ip_addresses", "not an IP address"))?;
        }
        if let Some(i) = &self.identity {
            i.validate()?;
        }
        Ok(())
    }
}

/// Self-reported agent health, sent with every heartbeat.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHealth {
    /// Unix time of the last successful inventory upload.
    pub last_inventory_at: Option<i64>,
    /// Reports waiting in the offline spool.
    pub spooled_reports: u32,
    /// Most recent collection or delivery error, if any.
    pub last_error: Option<String>,
    /// Resident memory of the agent process in bytes.
    pub rss_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub agent_version: String,
    pub uptime_secs: u64,
    pub reboot_required: bool,
    pub load_average: [f32; 3],
    pub health: AgentHealth,
    /// Job the agent is executing right now, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_job: Option<uuid::Uuid>,
    /// Agents before 0.7 leave it out: they run no checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<crate::monitor::CheckReport>,
}

impl Heartbeat {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_text("agent_version", &self.agent_version, 64)?;
        if let Some(e) = &self.health.last_error {
            check_text("health.last_error", e, 2048)?;
        }
        if self.load_average.iter().any(|l| !l.is_finite() || *l < 0.0) {
            return Err(invalid("load_average", "must be finite and non-negative"));
        }
        self.checks.as_ref().map_or(Ok(()), |c| c.validate())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Server Unix time, lets agents detect clock skew.
    pub server_time: i64,
    pub config: AgentConfig,
    /// Server asks for a fresh inventory (e.g. after a patch job).
    pub inventory_requested: bool,
    /// Signed jobs are waiting at [`crate::paths::JOBS_NEXT`].
    #[serde(default)]
    pub jobs_pending: bool,
    /// Checks to run from now on, when the agent has other ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<crate::monitor::CheckPlan>,
}

/// Vendor advisory referenced by an available update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryRef {
    /// e.g. `RHSA-2024:1234`, `ALSA-2024:1234`, `USN-6700-1`, `DSA-5678-1`.
    pub id: String,
    /// `security`, `bugfix`, `enhancement` or `unknown`.
    pub kind: String,
    /// Vendor severity when known: `critical`, `important`, `moderate`, `low`.
    pub severity: Option<String>,
}

/// A newer package version that the host's configured repositories offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableUpdate {
    pub name: String,
    pub arch: String,
    /// Candidate version in native notation (`[epoch:]version-release`).
    pub version: String,
    /// Installed version in native notation, `None` when the update pulls in a new package.
    pub installed: Option<String>,
    pub repository: Option<String>,
    /// True when the package manager classifies it as a security update.
    pub security: bool,
    #[serde(default)]
    pub advisories: Vec<AdvisoryRef>,
}

/// Update detection state. Detection only reads cached repository metadata;
/// it never refreshes it (the OS's own timers do).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// `ok`, `unavailable` (no metadata cache) or `error`.
    pub state: String,
    /// When repository metadata was last refreshed on the host (Unix time).
    pub metadata_refreshed_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InventoryReport {
    pub collected_at: i64,
    pub facts: HostFacts,
    pub format: PackageFormat,
    pub packages: Vec<Package>,
    pub repositories: Vec<Repository>,
    /// SHA-256 over the sorted package list, lets the server skip unchanged inventories.
    pub inventory_hash: String,
    /// Available updates (protocol 1 agents before 0.2 omit these).
    #[serde(default)]
    pub updates: Vec<AvailableUpdate>,
    #[serde(default)]
    pub update_status: Option<UpdateStatus>,
    /// `None` from older agents and on hosts without systemd. Not part of
    /// `inventory_hash`: services change without any package changing.
    #[serde(default)]
    pub services: Option<Vec<Service>>,
    /// `None` from older agents and on hosts without Docker. Not part of
    /// `inventory_hash` either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker: Option<crate::docker::DockerReport>,
    /// `None` from older agents, which cannot run a scan. Not part of
    /// `inventory_hash` either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<crate::benchmark::ScannerStatus>,
    /// The agent can restart services that use replaced files (systemd hosts,
    /// agents since 0.6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restarts_services: bool,
    /// The agent can run health checks (systemd hosts, agents since 0.6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checks_health: bool,
    /// The agent can carry out runbooks (systemd hosts, agents since 0.7).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub runs_steps: bool,
    /// The agent knows the steps of a runbook that repair more than a restart
    /// does, such as turning a service off (systemd hosts, agents since 0.10).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repairs_host: bool,
}

impl InventoryReport {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.facts.validate()?;
        if let Some(pm) = self.facts.package_manager
            && pm.format() != self.format
        {
            return Err(invalid("format", "does not match package manager"));
        }
        if self.packages.len() > MAX_PACKAGES {
            return Err(invalid("packages", format!("more than {MAX_PACKAGES}")));
        }
        if self.repositories.len() > MAX_REPOSITORIES {
            return Err(invalid("repositories", "too many entries"));
        }
        if !(self.inventory_hash.len() == 64
            && self.inventory_hash.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(invalid("inventory_hash", "must be hex SHA-256"));
        }
        for p in &self.packages {
            check_text("packages.name", &p.name, 256)?;
            if p.name.is_empty() || p.version.is_empty() {
                return Err(invalid("packages", "empty name or version"));
            }
            check_text("packages.version", &p.version, 256)?;
            check_text("packages.release", &p.release, 256)?;
            check_text("packages.arch", &p.arch, 32)?;
            if let Some(r) = &p.repository {
                check_text("packages.repository", r, 256)?;
            }
            if let Some(s) = &p.source_version {
                check_text("packages.source_version", s, 256)?;
            }
            if let Some(m) = &p.module {
                check_text("packages.module", m, 129)?;
            }
            if let Some(s) = &p.source_name {
                check_text("packages.source_name", s, 256)?;
            }
        }
        if self.updates.len() > MAX_UPDATES {
            return Err(invalid("updates", "too many entries"));
        }
        for u in &self.updates {
            check_text("updates.name", &u.name, 256)?;
            check_text("updates.arch", &u.arch, 32)?;
            check_text("updates.version", &u.version, 256)?;
            if u.name.is_empty() || u.version.is_empty() {
                return Err(invalid("updates", "empty name or version"));
            }
            if let Some(i) = &u.installed {
                check_text("updates.installed", i, 256)?;
            }
            if let Some(r) = &u.repository {
                check_text("updates.repository", r, 256)?;
            }
            if u.advisories.len() > MAX_ADVISORIES_PER_UPDATE {
                return Err(invalid("updates.advisories", "too many entries"));
            }
            for a in &u.advisories {
                check_text("advisories.id", &a.id, 128)?;
                if a.id.is_empty() {
                    return Err(invalid("advisories.id", "empty"));
                }
                if !matches!(
                    a.kind.as_str(),
                    "security" | "bugfix" | "enhancement" | "unknown"
                ) {
                    return Err(invalid("advisories.kind", "unknown advisory kind"));
                }
                if let Some(sev) = &a.severity
                    && !matches!(sev.as_str(), "critical" | "important" | "moderate" | "low")
                {
                    return Err(invalid("advisories.severity", "unknown severity"));
                }
            }
        }
        if let Some(st) = &self.update_status {
            if !matches!(st.state.as_str(), "ok" | "unavailable" | "error") {
                return Err(invalid("update_status.state", "unknown state"));
            }
            if let Some(e) = &st.error {
                check_text("update_status.error", e, 2048)?;
            }
        }
        if let Some(services) = &self.services {
            if services.len() > MAX_SERVICES {
                return Err(invalid("services", "too many entries"));
            }
            for s in services {
                check_text("services.name", &s.name, 256)?;
                check_text("services.description", &s.description, 1024)?;
                if let Some(files) = &s.outdated_files {
                    if files.len() > MAX_OUTDATED_FILES {
                        return Err(invalid("services.outdated_files", "too many entries"));
                    }
                    for f in files {
                        check_text("services.outdated_files", f, 2048)?;
                    }
                }
                if s.name.is_empty() {
                    return Err(invalid("services.name", "empty"));
                }
            }
        }
        if let Some(d) = &self.docker {
            d.validate()?;
        }
        if let Some(s) = &self.scanner {
            s.validate()?;
        }
        for r in &self.repositories {
            check_text("repositories.id", &r.id, 256)?;
            check_text("repositories.name", &r.name, 512)?;
            if let Some(u) = &r.url {
                check_text("repositories.url", u, 2048)?;
                if u.contains('@')
                    && u.contains("://")
                    && u.split("://")
                        .nth(1)
                        .is_some_and(|rest| rest.split('/').next().is_some_and(|h| h.contains('@')))
                {
                    return Err(invalid("repositories.url", "must not contain credentials"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn facts() -> HostFacts {
        HostFacts {
            hostname: "web01".into(),
            fqdn: Some("web01.example.com".into()),
            machine_id: "0123456789abcdef0123456789abcdef".into(),
            os: OsInfo {
                id: "rocky".into(),
                version_id: "9.4".into(),
                ..Default::default()
            },
            kernel_version: "5.14.0-427.13.1.el9_4.x86_64".into(),
            architecture: "x86_64".into(),
            cpu: CpuInfo {
                model: "Xeon".into(),
                logical_cores: 4,
            },
            memory_total_bytes: 8 << 30,
            memory_available_bytes: 4 << 30,
            disks: vec![],
            ip_addresses: vec!["10.0.0.5".into()],
            package_manager: Some(PackageManager::Dnf),
            reboot_required: false,
            uptime_secs: 100,
            identity: None,
        }
    }

    fn report() -> InventoryReport {
        InventoryReport {
            collected_at: 0,
            facts: facts(),
            format: PackageFormat::Rpm,
            packages: vec![Package {
                name: "bash".into(),
                epoch: None,
                version: "5.1.8".into(),
                release: "9.el9".into(),
                arch: "x86_64".into(),
                repository: Some("baseos".into()),
                installed_at: None,
                source_name: None,
                source_version: None,
                module: None,
            }],
            repositories: vec![Repository {
                id: "baseos".into(),
                name: "BaseOS".into(),
                enabled: true,
                url: Some("https://mirror/baseos".into()),
            }],
            inventory_hash: "a".repeat(64),
            services: None,
            docker: None,
            scanner: None,
            restarts_services: false,
            checks_health: false,
            runs_steps: false,
            repairs_host: false,
            updates: vec![AvailableUpdate {
                name: "bash".into(),
                arch: "x86_64".into(),
                version: "5.1.8-10.el9".into(),
                installed: Some("5.1.8-9.el9".into()),
                repository: Some("baseos".into()),
                security: true,
                advisories: vec![AdvisoryRef {
                    id: "RLSA-2024:1234".into(),
                    kind: "security".into(),
                    severity: Some("important".into()),
                }],
            }],
            update_status: Some(UpdateStatus {
                state: "ok".into(),
                metadata_refreshed_at: Some(1),
                error: None,
            }),
        }
    }

    #[test]
    fn rejects_bad_update_fields() {
        let mut r = report();
        r.updates[0].advisories[0].severity = Some("apocalyptic".into());
        assert!(r.validate().is_err());
        let mut r = report();
        r.updates[0].advisories[0].kind = "rm -rf".into();
        assert!(r.validate().is_err());
        let mut r = report();
        r.updates[0].name = "bad\nname".into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn old_reports_without_updates_still_parse() {
        let mut v = serde_json::to_value(report()).expect("json");
        let obj = v.as_object_mut().expect("object");
        obj.remove("updates");
        obj.remove("update_status");
        let r: InventoryReport = serde_json::from_value(v).expect("parse");
        assert!(r.updates.is_empty() && r.update_status.is_none());
    }

    #[test]
    fn valid_report() {
        assert!(report().validate().is_ok());
    }

    #[test]
    fn rejects_format_mismatch_and_bad_ip() {
        let mut r = report();
        r.format = PackageFormat::Deb;
        assert!(r.validate().is_err());
        let mut r = report();
        r.facts.ip_addresses = vec!["not-ip".into()];
        assert!(r.validate().is_err());
    }

    #[test]
    fn rejects_repo_credentials() {
        let mut r = report();
        r.repositories[0].url = Some("https://user:pass@mirror/baseos".into());
        assert!(r.validate().is_err());
    }

    #[test]
    fn heartbeat_rejects_nan_load() {
        let hb = Heartbeat {
            agent_version: "0.1".into(),
            uptime_secs: 1,
            reboot_required: false,
            load_average: [f32::NAN, 0.0, 0.0],
            health: AgentHealth::default(),
            running_job: None,
            checks: None,
        };
        assert!(hb.validate().is_err());
    }
}
