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
    /// Turn off a service that has failed: it no longer starts at boot and no
    /// longer counts as failed. The agent refuses one that is not failed, so
    /// nothing that runs is ever stopped, and one that
    /// [`crate::services::refused_to_turn_off`] names. Agents that can do it
    /// say so with `turns_off_services` in their inventory.
    TurnOffService { service: ServiceName },
    /// Wait up to two minutes until a service or port works.
    Check { check: HealthCheck },
}

impl Step {
    /// Whether it changes the host. The server and the database ask for a
    /// decision of a second person or a policy then.
    pub fn changes_host(&self) -> bool {
        matches!(
            self,
            Step::RestartService { .. } | Step::TurnOffService { .. }
        )
    }

    /// Whether the steps after it are left out when it fails: a restart does
    /// not follow a configuration that is wrong.
    pub fn stops_on_failure(&self) -> bool {
        matches!(
            self,
            Step::TestConfig { .. }
                | Step::RestartService { .. }
                | Step::TurnOffService { .. }
                | Step::Check { .. }
        )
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
    fn turning_off_a_service_changes_the_host() {
        let step: Step =
            serde_json::from_value(json!({"step": "turn_off_service", "service": "mcelog"}))
                .expect("step");
        assert!(step.changes_host() && step.stops_on_failure());
    }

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
            json!({"step": "disk_usage", "directory": "/etc"}),
            json!({"step": "disk_usage", "directory": "/var/../root"}),
            json!({"step": "test_config", "program": "bash"}),
            json!({"step": "turn_off_service", "service": "--now"}),
            json!({"step": "turn_off_service", "service": "mcelog", "now": true}),
        ] {
            assert!(
                serde_json::from_value::<Step>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }
}
