//! Checks that a host still does its work after patching. They only look at
//! the host itself: whether a service runs, and whether something answers on
//! one of its own ports.

use serde::{Deserialize, Serialize};

use crate::services::ServiceName;
use crate::{ValidationError, check_text};

/// Most checks for one host.
pub const MAX_CHECKS: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HealthCheck {
    /// The systemd service is active.
    Service { name: ServiceName },
    /// A program listens on this TCP port and accepts a connection.
    Port { port: std::num::NonZeroU16 },
}

impl std::fmt::Display for HealthCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HealthCheck::Service { name } => write!(f, "service {}", name.as_str()),
            HealthCheck::Port { port } => write!(f, "port {port}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResult {
    pub check: HealthCheck,
    pub ok: bool,
    /// What was found when it is not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl HealthResult {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.detail
            .as_deref()
            .map_or(Ok(()), |d| check_text("health.detail", d, 1024))
    }
}

/// What patching broke: checks that fail or are missing now, except those
/// that already failed before. One sentence, or `None`.
pub fn broken(
    asked: &[HealthCheck],
    before: &[HealthResult],
    after: &[HealthResult],
) -> Option<String> {
    let bad: Vec<String> = asked
        .iter()
        .filter(|c| !before.iter().any(|b| b.check == **c && !b.ok))
        .filter_map(|c| match after.iter().find(|a| a.check == *c) {
            Some(a) if a.ok => None,
            Some(a) => Some(match &a.detail {
                Some(d) => format!("{c} ({d})"),
                None => c.to_string(),
            }),
            None => Some(format!("{c} (not checked)")),
        })
        .collect();
    (!bad.is_empty()).then(|| format!("Health check failed after patching: {}.", bad.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(p: u16) -> HealthCheck {
        serde_json::from_value(serde_json::json!({"kind": "port", "port": p})).expect("port")
    }

    fn result(check: &HealthCheck, ok: bool) -> HealthResult {
        HealthResult {
            check: check.clone(),
            ok,
            detail: (!ok).then(|| "nothing listens".into()),
        }
    }

    #[test]
    fn only_what_patching_broke_counts() {
        let (web, old, new) = (port(443), port(8080), port(5432));
        let asked = [web.clone(), old.clone(), new.clone()];
        let before = [result(&web, true), result(&old, false), result(&new, true)];
        let all_ok = [result(&web, true), result(&old, false), result(&new, true)];
        assert_eq!(broken(&asked, &before, &all_ok), None);
        let bad = broken(&asked, &before, &[result(&web, false)]).expect("broken");
        assert_eq!(
            bad,
            "Health check failed after patching: port 443 (nothing listens), port 5432 (not checked)."
        );
        // Without a baseline a failure counts.
        assert!(broken(&asked, &[], &all_ok).is_some());
    }

    #[test]
    fn checks_are_typed() {
        for bad in [
            r#"{"kind":"port","port":0}"#,
            r#"{"kind":"port","port":70000}"#,
            r#"{"kind":"port","port":80,"host":"10.0.0.1"}"#,
            r#"{"kind":"service","name":"nginx; reboot"}"#,
            r#"{"kind":"service","name":"--now"}"#,
            r#"{"kind":"command","command":"true"}"#,
        ] {
            assert!(serde_json::from_str::<HealthCheck>(bad).is_err(), "{bad}");
        }
    }
}
