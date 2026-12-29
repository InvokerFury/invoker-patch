//! Steps of a runbook. Each is one of the kinds below with checked values:
//! there is no step for a command, a path or an option of somebody's choice.

use serde::{Deserialize, Serialize};

use crate::health::HealthCheck;
use crate::services::ServiceName;
use crate::{ValidationError, check_text, invalid};

/// Most steps in one runbook.
pub const MAX_STEPS: usize = 10;
/// Most output kept from one step (the end is kept).
pub const MAX_STEP_OUTPUT: usize = 16 * 1024;

/// How many of the newest log lines are read, 1 to 500.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct LogLines(u16);

impl TryFrom<u16> for LogLines {
    type Error = ValidationError;
    fn try_from(n: u16) -> Result<Self, Self::Error> {
        if (1..=500).contains(&n) {
            Ok(Self(n))
        } else {
            Err(invalid("lines", "must be 1 to 500"))
        }
    }
}

impl From<LogLines> for u16 {
    fn from(n: LogLines) -> u16 {
        n.0
    }
}

/// Directories whose use can be measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Directory {
    #[serde(rename = "/var")]
    Var,
    #[serde(rename = "/var/log")]
    VarLog,
    #[serde(rename = "/var/lib")]
    VarLib,
    #[serde(rename = "/var/cache")]
    VarCache,
    #[serde(rename = "/home")]
    Home,
    #[serde(rename = "/opt")]
    Opt,
    #[serde(rename = "/srv")]
    Srv,
    #[serde(rename = "/usr")]
    Usr,
}

impl Directory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Directory::Var => "/var",
            Directory::VarLog => "/var/log",
            Directory::VarLib => "/var/lib",
            Directory::VarCache => "/var/cache",
            Directory::Home => "/home",
            Directory::Opt => "/opt",
            Directory::Srv => "/srv",
            Directory::Usr => "/usr",
        }
    }
}

/// Programs that can check their own configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Program {
    Nginx,
    Apache,
    Haproxy,
    PhpFpm,
    Sshd,
}

// Structs without fields, because serde ignores unknown fields after a unit
// variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// What systemd knows about a service.
    ServiceStatus { service: ServiceName },
    /// The newest lines of a service's journal.
    ServiceLog {
        service: ServiceName,
        lines: LogLines,
    },
    /// The processes with the highest use, by name and without arguments.
    TopProcesses {},
    /// The largest directories below one.
    DiskUsage { directory: Directory },
    /// Let a program check its configuration.
    TestConfig { program: Program },
    /// Restart a service, or start one that is enabled but stopped. Never one
    /// that [`crate::services::refused_in_runbook`] names, nor a task that
    /// ends by itself.
    RestartService { service: ServiceName },
    /// Stop a service from starting with the host and forget its failure.
    /// Only one that failed or is stopped, never one that runs, nor one that
    /// [`crate::services::kept_on`] names.
    TurnOffService { service: ServiceName },
    /// The way back: start a service, now and with the host.
    TurnOnService { service: ServiceName },
    /// Delete the packages that the package manager downloaded and keeps. It
    /// downloads them again when it needs them.
    CleanPackageCache {},
    /// Delete the oldest archived lines of the system log (journal) until
    /// 500 MB are left. They are gone for good.
    TrimJournal {},
    /// Let the host take its time from the time servers it is set up for.
    SyncClock {},
    /// Wait up to two minutes until a service or port works.
    Check { check: HealthCheck },
}

impl Step {
    /// Whether it changes the host. The server and the database ask for a
    /// decision of a second person or a policy then.
    pub fn changes_host(&self) -> bool {
        match self {
            Step::RestartService { .. } => true,
            _ => self.repairs(),
        }
    }

    /// Whether it changes more than a restart does. Only a person decides
    /// that, and only agents since 0.10 know these steps.
    pub fn repairs(&self) -> bool {
        match self {
            Step::CleanPackageCache {} | Step::TrimJournal {} | Step::SyncClock {} => true,
            _ => self.switches().is_some(),
        }
    }

    /// The service that it turns on or off for good.
    pub fn switches(&self) -> Option<&ServiceName> {
        match self {
            Step::TurnOffService { service } | Step::TurnOnService { service } => Some(service),
            _ => None,
        }
    }

    /// Whether the steps after it are left out when it fails: a restart does
    /// not follow a configuration that is wrong.
    pub fn stops_on_failure(&self) -> bool {
        match self {
            Step::TestConfig { .. } | Step::Check { .. } => true,
            // Room is made in more than one place, each on its own.
            Step::CleanPackageCache {} | Step::TrimJournal {} => false,
            _ => self.changes_host(),
        }
    }
}

/// What a step found. Results are in the order of the steps; those that did
/// not run any more are missing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
    /// Why it is not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl StepResult {
    pub fn validate(&self) -> Result<(), ValidationError> {
        crate::jobs::check_output("steps.output", &self.output, MAX_STEP_OUTPUT)?;
        self.detail
            .as_deref()
            .map_or(Ok(()), |d| check_text("steps.detail", d, 1024))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_known_steps_with_checked_values() {
        for good in [
            json!({"step": "service_log", "service": "nginx", "lines": 100}),
            json!({"step": "top_processes"}),
            json!({"step": "disk_usage", "directory": "/var/log"}),
            json!({"step": "test_config", "program": "php_fpm"}),
            json!({"step": "check", "check": {"kind": "port", "port": 443}}),
        ] {
            let step: Step = serde_json::from_value(good.clone()).expect("step");
            assert_eq!(serde_json::to_value(&step).expect("json"), good);
            assert!(!step.changes_host());
        }
        for bad in [
            json!({"step": "shell", "command": "id"}),
            json!({"step": "service_log", "service": "nginx", "lines": 501}),
            json!({"step": "service_log", "service": "--all", "lines": 5}),
            json!({"step": "service_log", "service": "nginx", "lines": 5, "since": "x"}),
            json!({"step": "service_log", "service": "{service}", "lines": 5}),
            json!({"step": "top_processes", "command": "id"}),
            json!({"step": "trim_journal", "size": "0"}),
            json!({"step": "disk_usage", "directory": "/etc"}),
            json!({"step": "disk_usage", "directory": "/var/../root"}),
            json!({"step": "test_config", "program": "bash"}),
        ] {
            assert!(
                serde_json::from_value::<Step>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn repairs_change_the_host() {
        for kind in ["clean_package_cache", "trim_journal", "sync_clock"] {
            let step: Step = serde_json::from_value(json!({ "step": kind })).expect(kind);
            assert!(step.repairs() && step.changes_host(), "{kind}");
        }
        let restart = json!({"step": "restart_service", "service": "nginx"});
        let restart: Step = serde_json::from_value(restart).expect("step");
        assert!(!restart.repairs() && restart.changes_host());
    }
}
