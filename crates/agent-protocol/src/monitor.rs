//! Checks that a host runs all the time, so that a stopped service raises an
//! alert. Like [`crate::health`] they only look at the host itself: no check
//! names another address, and nothing a program answers or a log file holds is
//! sent on.
//!
//! The server sends the checks with the answer to a heartbeat, and only when
//! the agent has other ones. Results come with the next heartbeat.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::services::ServiceName;
use crate::{ValidationError, check_text, invalid};

/// Most checks for one host.
pub const MAX_CHECKS: usize = 100;

/// Text that is safe in one place of a request, checked on both sides.
macro_rules! checked_text {
    ($(#[$doc:meta])* $name:ident, $field:literal, $why:literal, $ok:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = ValidationError;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                let ok: fn(&str) -> bool = $ok;
                if ok(&s) { Ok(Self(s)) } else { Err(invalid($field, $why)) }
            }
        }

        impl From<$name> for String {
            fn from(s: $name) -> String {
                s.0
            }
        }
    };
}

checked_text!(
    /// The name of a program as `ps -e` shows it. The kernel keeps 15 bytes.
    ProcessName,
    "process",
    "must be the name of a program, without its path",
    |s| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
);
checked_text!(
    /// The host name in a request to this host, never a place to connect to.
    HostName,
    "host",
    "must be a host name",
    |s| (1..=253).contains(&s.len())
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
);
checked_text!(
    /// Path and query of a web address.
    HttpPath,
    "path",
    "must start with / and have at most 500 visible ASCII characters",
    |s| s.starts_with('/') && s.len() <= 500 && s.bytes().all(|b| b.is_ascii_graphic())
);

checked_text!(
    /// A log file. Where it may be is decided on the host, in `agent.toml`.
    LogPath,
    "path",
    "must be the full path of one file, with at most 500 characters",
    |s| s.len() <= 500
        && !s.chars().any(char::is_control)
        && s.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(|part| !matches!(part, "" | "." | ".."))
        })
);
checked_text!(
    /// Text to look for in a line. Not a pattern.
    LogText,
    "text",
    "must have 3 to 200 characters in one line",
    |s| (3..=200).contains(&s.chars().count())
        && !s.trim().is_empty()
        && !s.chars().any(char::is_control)
);

fn quarter() -> u16 {
    15
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Probe {
    /// The systemd service is active.
    Service { name: ServiceName },
    /// A program listens on this TCP port and accepts a connection.
    Port { port: std::num::NonZeroU16 },
    /// At least one process with this name runs.
    Process { name: ProcessName },
    /// A GET request to a port of the host answers with this status, or
    /// without one with 200 to 399.
    Http {
        port: std::num::NonZeroU16,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<HostName>,
        path: HttpPath,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
    },
    /// The certificate on a TLS port is valid for more than `days` days.
    Certificate {
        port: std::num::NonZeroU16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<HostName>,
        days: u16,
    },
    /// Nothing wrote this text into the log file during the last `minutes`
    /// minutes. Agents that can do it say so with [`CheckReport::reads_logs`].
    Log {
        path: LogPath,
        text: LogText,
        /// Upper and lower case of the letters A to Z are the same.
        #[serde(default)]
        ignore_case: bool,
        #[serde(default = "quarter")]
        minutes: u16,
    },
}

impl Probe {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Probe::Http {
                status: Some(s), ..
            } if !(100..=599).contains(s) => Err(invalid("status", "must be 100 to 599")),
            Probe::Certificate { days, .. } if *days > 365 => {
                Err(invalid("days", "must be at most 365"))
            }
            // Two runs in a row have to see it for an alert.
            Probe::Log { minutes, .. } if !(5..=1440).contains(minutes) => {
                Err(invalid("minutes", "must be 5 to 1440"))
            }
            _ => Ok(()),
        }
    }
}

/// A check as it is sent. The probe is parsed one by one, so that a kind that
/// a later version adds does not break the heartbeats of an older agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCheck {
    pub id: Uuid,
    pub probe: serde_json::Value,
}

impl PlannedCheck {
    pub fn probe(&self) -> Option<Probe> {
        let p: Probe = serde_json::from_value(self.probe.clone()).ok()?;
        p.validate().is_ok().then_some(p)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckPlan {
    /// Names exactly these checks; the agent sends it back.
    pub version: String,
    pub checks: Vec<PlannedCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: Uuid,
    pub ok: bool,
    /// What was found when it is not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Unix time at which the certificate ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// Part of a heartbeat. An agent without checks sends it empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    /// [`CheckPlan::version`] of the checks the agent has.
    pub version: String,
    /// Differs for each run. Results that are sent again, because the answer
    /// to a heartbeat was lost, do not count as a second failure.
    #[serde(default)]
    pub run: i64,
    /// `None` until these checks have run, and when nothing is new.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<CheckResult>>,
    /// The agent knows [`Probe::Log`]. Others are not given such checks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_logs: bool,
}

impl CheckReport {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_text("checks.version", &self.version, 64)?;
        let results = self.results.as_deref().unwrap_or_default();
        if results.len() > MAX_CHECKS {
            return Err(invalid("checks.results", "too many"));
        }
        for r in results {
            check_text("checks.detail", r.detail.as_deref().unwrap_or(""), 1024)?;
            // Years 1970 to 9999, which every store can hold.
            if r.expires_at
                .is_some_and(|t| !(0..=253_402_300_799).contains(&t))
            {
                return Err(invalid("checks.expires_at", "out of range"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(json: &str) -> Option<Probe> {
        PlannedCheck {
            id: Uuid::nil(),
            probe: serde_json::from_str(json).expect("json"),
        }
        .probe()
    }

    #[test]
    fn checks_are_typed_and_stay_on_the_host() {
        for good in [
            r#"{"kind":"service","name":"nginx"}"#,
            r#"{"kind":"port","port":5432}"#,
            r#"{"kind":"process","name":"php-fpm"}"#,
            r#"{"kind":"http","port":443,"tls":true,"host":"www.example.com","path":"/health?full=1","status":204}"#,
            r#"{"kind":"certificate","port":443,"host":"localhost","days":30}"#,
            r#"{"kind":"log","path":"/var/log/app/my app.log","text":"Out of memory"}"#,
            r#"{"kind":"log","path":"/var/log/messages","text":"gagal é","ignore_case":true,"minutes":60}"#,
        ] {
            assert!(probe(good).is_some(), "{good}");
        }
        for bad in [
            r#"{"kind":"command","command":"true"}"#,
            r#"{"kind":"port","port":80,"address":"10.0.0.1"}"#,
            r#"{"kind":"process","name":"/bin/sh"}"#,
            r#"{"kind":"process","name":""}"#,
            r#"{"kind":"http","port":80,"path":"http://10.0.0.1/"}"#,
            r#"{"kind":"http","port":80,"path":"/ HTTP/1.1\r\nX: y"}"#,
            r#"{"kind":"http","port":80,"path":"/","host":"a\r\nX: y"}"#,
            r#"{"kind":"http","port":80,"path":"/","host":"a:81"}"#,
            r#"{"kind":"http","port":80,"path":"/","status":99}"#,
            r#"{"kind":"http","port":80,"path":"/","method":"POST"}"#,
            r#"{"kind":"certificate","port":443,"days":9999}"#,
            r#"{"kind":"log","path":"var/log/messages","text":"error"}"#,
            r#"{"kind":"log","path":"/var/log/../../etc/shadow","text":"root"}"#,
            r#"{"kind":"log","path":"/var/log/","text":"error"}"#,
            r#"{"kind":"log","path":"/","text":"error"}"#,
            r#"{"kind":"log","path":"/var/log/a\nb","text":"error"}"#,
            r#"{"kind":"log","path":"/var/log/messages","text":"ab"}"#,
            r#"{"kind":"log","path":"/var/log/messages","text":"    "}"#,
            r#"{"kind":"log","path":"/var/log/messages","text":"a\nbc"}"#,
            r#"{"kind":"log","path":"/var/log/messages","text":"error","minutes":4}"#,
            r#"{"kind":"log","path":"/var/log/messages","text":"error","command":"x"}"#,
        ] {
            assert!(probe(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn reports_are_validated() {
        let r = |detail: &str, expires_at| CheckReport {
            run: 1,
            version: "v".into(),
            results: Some(vec![CheckResult {
                id: Uuid::nil(),
                ok: false,
                detail: Some(detail.into()),
                expires_at,
            }]),
            reads_logs: false,
        };
        assert!(r("inactive", Some(1)).validate().is_ok());
        assert!(r("a\nb", None).validate().is_err());
        assert!(r("x", Some(i64::MAX)).validate().is_err());
        assert!(r("x", Some(-1)).validate().is_err());
        let mut many = r("x", None);
        let one = many.results.as_ref().expect("results")[0].clone();
        many.results = Some(vec![one; MAX_CHECKS + 1]);
        assert!(many.validate().is_err());
    }
}
