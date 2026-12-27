//! One format for security events, whatever they come from.
//!
//! * [`syslog`]: RFC 5424, RFC 3164 and lines of `key=value` pairs, with
//!   details of SSH, sudo, auditd and firewalls.
//! * [`json`]: events of a webhook, in the names of this product or of the
//!   Elastic Common Schema.
//! * [`suricata`] and [`wazuh`]: alerts of these two products.
//!
//! Everything here is untrusted: anyone who can make a host write a log line
//! chooses parts of it. Text is cut, control characters go, secrets are
//! removed, and nothing is ever interpreted later. A reader takes a field
//! only from where its product writes it.

pub mod json;
pub mod suricata;
pub mod syslog;
mod times;
pub mod wazuh;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

pub use times::parse as parse_time;

/// Most characters of the title and of the event as it was received.
pub const MAX_TITLE: usize = 500;
pub const MAX_RAW: usize = 8000;
/// Longest string kept of a JSON event.
const MAX_FIELD: usize = 2000;

macro_rules! names {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $code:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$vdoc])* $variant),+ }

        impl $name {
            pub const NAMES: &'static [&'static str] = &[$($code),+];
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }
            pub fn parse(s: &str) -> Option<Self> {
                match s.trim().to_ascii_lowercase().as_str() { $($code => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

names! {
    Severity { Info => "info", Low => "low", Medium => "medium", High => "high", Critical => "critical" }
}

names! {
    /// What an event is about.
    Category {
        Authentication => "authentication", Privilege => "privilege", Network => "network", Web => "web",
        Malware => "malware", File => "file", Process => "process", Configuration => "configuration",
        System => "system", Other => "other",
    }
}

names! {
    /// How it ended, where the source says so.
    Outcome { Success => "success", Failure => "failure", Allowed => "allowed", Blocked => "blocked" }
}

impl Severity {
    /// The words that products use.
    pub fn from_word(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "critical" | "emergency" | "emerg" | "fatal" => Self::Critical,
            "high" | "alert" | "crit" | "severe" => Self::High,
            "medium" | "moderate" | "error" | "err" => Self::Medium,
            "low" | "warning" | "warn" | "minor" => Self::Low,
            "info" | "information" | "informational" | "notice" | "debug" => Self::Info,
            _ => return None,
        })
    }

    /// Severity of a syslog message, 0 (emergency) to 7 (debug). It says how
    /// bad a program finds its own message, so none becomes critical.
    pub fn from_syslog(level: u8) -> Self {
        match level {
            0..=2 => Self::High,
            3 => Self::Medium,
            4 => Self::Low,
            _ => Self::Info,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SecurityEvent {
    /// The id at the source, to recognise an event that is sent again.
    pub external_id: Option<String>,
    /// `None`: the source did not say when.
    pub occurred_at: Option<OffsetDateTime>,
    /// The host as the source names it.
    pub host: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: Option<u16>,
    pub username: Option<String>,
    pub category: Category,
    pub severity: Severity,
    pub outcome: Option<Outcome>,
    pub title: String,
    pub rule_id: Option<String>,
    /// MITRE ATT&CK techniques that the source names. Nothing is guessed.
    pub techniques: Vec<String>,
    /// How sure the source is, in percent.
    pub confidence: Option<u8>,
    /// Joins events of one flow or session, if the source has such an id.
    pub correlation_id: Option<String>,
    /// As received, without secrets.
    pub raw: String,
}

impl Default for SecurityEvent {
    fn default() -> Self {
        Self {
            external_id: None,
            occurred_at: None,
            host: None,
            source_ip: None,
            source_port: None,
            destination_ip: None,
            destination_port: None,
            username: None,
            category: Category::Other,
            severity: Severity::Info,
            outcome: None,
            title: String::new(),
            rule_id: None,
            techniques: Vec::new(),
            confidence: None,
            correlation_id: None,
            raw: String::new(),
        }
    }
}

impl SecurityEvent {
    /// Cut every text to what is stored, and remove secrets from it. Every
    /// reader ends with this.
    #[must_use]
    pub(crate) fn finish(mut self) -> Self {
        let short = |s: Option<String>, max| {
            s.map(|s| clean(&invoker_redact::secrets(&s).0, max))
                .filter(|s| !s.is_empty())
        };
        // Only its hash is stored. An id can look like a card number, and two
        // of them must not become the same text.
        self.external_id = self
            .external_id
            .map(|s| clean(&invoker_redact::secrets_in_id(&s), 200))
            .filter(|s| !s.is_empty());
        self.host = short(self.host, 255);
        self.username = short(self.username, 255);
        self.rule_id = short(self.rule_id, 100);
        self.correlation_id = short(self.correlation_id, 200);
        self.title = clean(&invoker_redact::secrets(&self.title).0, MAX_TITLE);
        if self.title.is_empty() {
            self.title = "Event without a description".into();
        }
        self.raw = cut(&without_secrets(&self.raw), MAX_RAW);
        self.techniques.retain(|t| is_technique(t));
        self.techniques.sort();
        self.techniques.dedup();
        self.techniques.truncate(20);
        self.confidence = self.confidence.map(|c| c.min(100));
        self
    }

    /// Same value for an event that is sent again. It is made after passwords
    /// and tokens were removed, so it says nothing about them.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        match &self.external_id {
            Some(id) => {
                h.update(b"id\0");
                h.update(id);
            }
            None => {
                for part in [
                    self.host.as_deref().unwrap_or_default(),
                    &self.title,
                    &self.raw,
                ] {
                    h.update(part);
                    h.update(b"\0");
                }
            }
        }
        h.finalize()
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// `T1110` or `T1110.001`.
pub fn is_technique(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |b: &[u8]| b.iter().all(u8::is_ascii_digit);
    b.first() == Some(&b'T')
        && match b.len() {
            5 => digits(&b[1..]),
            9 => digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
            _ => false,
        }
}

/// One line of at most `max` characters without control characters.
fn clean(s: &str, max: usize) -> String {
    let line: String = s
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect();
    cut(line.trim(), max)
}

fn cut(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => format!(
            "{}…",
            &s[..s[..at].char_indices().next_back().map_or(0, |(i, _)| i)]
        ),
        None => s.to_owned(),
    }
}

/// The original without secrets. JSON is cleaned value by value, so that it
/// stays JSON.
fn without_secrets(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(mut v) if v.is_object() || v.is_array() => {
            invoker_redact::json_secrets(&mut v, MAX_FIELD);
            v.to_string()
        }
        _ => invoker_redact::secrets(raw).0,
    }
}

/// The first of some fields that holds text or a number. A name with dots
/// is looked up as it is, and as a path.
fn field(v: &Value, names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| {
        let found = v
            .get(*n)
            .or_else(|| n.split('.').try_fold(v, |v, part| v.get(part)))?;
        match found {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    })
}

fn ip(s: Option<String>) -> Option<IpAddr> {
    let ip: IpAddr = s?.trim().parse().ok()?;
    // `::ffff:10.0.0.1` is the same address as `10.0.0.1`.
    Some(ip.to_canonical())
}

fn port(s: Option<String>) -> Option<u16> {
    s?.trim().parse().ok().filter(|p| *p > 0)
}

/// Strings of a field that is one or a list of them.
fn list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .take(50)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_cuts_and_removes_secrets() {
        let e = SecurityEvent {
            title: format!("a\u{1b}[31m\nb password=hunter2 {}", "x".repeat(900)),
            raw: format!("token=abc {}", "é".repeat(9000)),
            username: Some(" ana@example.com\u{0} ".into()),
            techniques: ["T1110", "T1110.001", "T1110", "x", "T11100", "T1110-001"]
                .map(str::to_owned)
                .to_vec(),
            confidence: Some(250),
            ..SecurityEvent::default()
        }
        .finish();
        assert_eq!(e.title.chars().count(), MAX_TITLE);
        assert!(
            e.title.starts_with("a[31m b password=[secret removed]"),
            "{}",
            e.title
        );
        assert_eq!(e.raw.chars().count(), MAX_RAW);
        assert!(!e.raw.contains("abc"));
        assert_eq!(e.username.as_deref(), Some("ana@example.com"));
        assert_eq!(e.techniques, ["T1110", "T1110.001"]);
        assert_eq!(e.confidence, Some(100));
    }

    #[test]
    fn ids_that_look_like_card_numbers_differ() {
        let e = |id: &str| {
            SecurityEvent {
                external_id: Some(id.into()),
                ..SecurityEvent::default()
            }
            .finish()
            .fingerprint()
        };
        assert_ne!(e("4111111111111111"), e("4012888888881881"));
        assert_eq!(e("4111111111111111"), e("4111111111111111"));
    }

    #[test]
    fn json_stays_json() {
        let e = SecurityEvent {
            raw:
                r#"{"password": "hunter2", "log": "token=abc x", "n": 1, "card": 4111111111111111}"#
                    .into(),
            ..SecurityEvent::default()
        }
        .finish();
        let v: Value = serde_json::from_str(&e.raw).expect("json");
        assert_eq!(v["password"], "[secret removed]");
        assert_eq!(v["log"], "token=[secret removed] x");
        assert_eq!(v["n"], 1);
        assert_eq!(v["card"], "[card number removed]");
    }

    #[test]
    fn the_fingerprint_prefers_the_id() {
        let a = SecurityEvent {
            title: "a".into(),
            ..SecurityEvent::default()
        };
        let mut b = a.clone();
        assert_eq!(a.fingerprint(), b.fingerprint());
        b.title = "b".into();
        assert_ne!(a.fingerprint(), b.fingerprint());
        let id = |e: &SecurityEvent| {
            SecurityEvent {
                external_id: Some("7".into()),
                ..e.clone()
            }
            .fingerprint()
        };
        assert_eq!(id(&a), id(&b));
        assert_eq!(id(&a).len(), 32);
    }

    #[test]
    fn names_go_both_ways() {
        for n in Category::NAMES {
            assert_eq!(Category::parse(n).map(Category::as_str), Some(*n));
        }
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(serde_json::json!(Outcome::Blocked), "blocked");
    }
}
