//! Events of a webhook: the names of this product, or those of the Elastic
//! Common Schema that many log shippers write.

use serde_json::Value;
use time::UtcOffset;

use crate::{Category, Outcome, SecurityEvent, Severity, field, ip, list, parse_time, port};

fn category(v: &Value) -> Category {
    let named = list(v.get("category"))
        .into_iter()
        .chain(list(v.get("event.category")))
        .chain(list(v.get("event").and_then(|e| e.get("category"))));
    named
        .filter_map(|c| {
            Category::parse(&c).or(match c.as_str() {
                "iam" => Some(Category::Privilege),
                "intrusion_detection" | "session" => Some(Category::Network),
                "package" | "host" | "driver" => Some(Category::System),
                _ => None,
            })
        })
        .next()
        .unwrap_or(Category::Other)
}

/// A word, or a number from 0 to 100 as the Elastic Common Schema has it.
fn severity(v: &Value) -> Option<Severity> {
    let s = field(
        v,
        &[
            "severity",
            "event.severity",
            "kibana.alert.severity",
            "log.level",
            "level",
        ],
    )?;
    Severity::from_word(&s).or_else(|| {
        Some(match s.parse::<f64>().ok()? {
            n if n >= 99.0 => Severity::Critical,
            n if n >= 73.0 => Severity::High,
            n if n >= 47.0 => Severity::Medium,
            n if n >= 21.0 => Severity::Low,
            _ => Severity::Info,
        })
    })
}

/// An error says what the sender has to change.
pub fn parse(v: &Value) -> Result<SecurityEvent, &'static str> {
    if !v.is_object() {
        return Err("an event must be a JSON object");
    }
    let Some(title) = field(
        v,
        &[
            "title",
            "message",
            "rule.name",
            "event.action",
            "description",
        ],
    ) else {
        return Err("an event needs a `title` or `message`");
    };
    let time = field(v, &["time", "@timestamp", "timestamp", "event.created"]);
    let occurred_at = match &time {
        Some(t) => Some(
            parse_time(t, UtcOffset::UTC)
                .ok_or("`time` is not a time such as 2026-12-26T03:04:05Z")?,
        ),
        None => None,
    };
    let word = field(v, &["outcome", "event.outcome"]).unwrap_or_default();
    Ok(SecurityEvent {
        external_id: field(v, &["id", "event.id"]),
        occurred_at,
        host: field(v, &["host.name", "host.hostname", "host", "hostname"]),
        source_ip: ip(field(v, &["source_ip", "source.ip", "client.ip", "src_ip"])),
        source_port: port(field(v, &["source_port", "source.port", "src_port"])),
        destination_ip: ip(field(
            v,
            &["destination_ip", "destination.ip", "dest_ip", "dst_ip"],
        )),
        destination_port: port(field(
            v,
            &[
                "destination_port",
                "destination.port",
                "dest_port",
                "dst_port",
            ],
        )),
        username: field(v, &["username", "user.name", "user"]),
        category: category(v),
        severity: severity(v).unwrap_or(Severity::Info),
        outcome: Outcome::parse(&word),
        title,
        rule_id: field(v, &["rule_id", "rule.id"]),
        techniques: [
            list(v.get("techniques")),
            list(v.get("threat.technique.id")),
            list(v.pointer("/threat/technique/id")),
        ]
        .concat(),
        confidence: field(v, &["confidence"])
            .and_then(|c| c.parse::<f64>().ok())
            .filter(|c| (0.0..=100.0).contains(c))
            .map(|c| c as u8),
        correlation_id: field(v, &["correlation_id", "trace.id", "session_id"]),
        raw: v.to_string(),
    }
    .finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn own_names() {
        let e = parse(&json!({
            "id": "a-1", "time": "2026-12-26T03:04:05Z", "host": "web-1", "source_ip": "::ffff:203.0.113.9",
            "username": "root", "category": "authentication", "severity": "high", "outcome": "failure",
            "title": "Login refused", "techniques": ["T1110"], "confidence": 80, "password": "hunter2",
        }))
        .expect("event");
        assert_eq!(
            e.source_ip.map(|i| i.to_string()).as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(
            (e.category, e.severity, e.outcome),
            (
                Category::Authentication,
                Severity::High,
                Some(Outcome::Failure)
            )
        );
        assert_eq!((e.confidence, e.host.as_deref()), (Some(80), Some("web-1")));
        assert!(!e.raw.contains("hunter2"));
    }

    #[test]
    fn names_of_the_common_schema() {
        for v in [
            json!({"@timestamp": "2026-12-26T03:04:05Z", "message": "m", "event": {"category": ["iam"], "severity": 73}, "source": {"ip": "10.0.0.1"}, "host": {"name": "db-1"}, "user": {"name": "ana"}}),
            json!({"@timestamp": "2026-12-26T03:04:05Z", "message": "m", "event.category": "iam", "event.severity": 73, "source.ip": "10.0.0.1", "host.name": "db-1", "user.name": "ana"}),
        ] {
            let e = parse(&v).expect("event");
            assert_eq!(
                (e.category, e.severity),
                (Category::Privilege, Severity::High)
            );
            assert_eq!(
                (e.host.as_deref(), e.username.as_deref()),
                (Some("db-1"), Some("ana"))
            );
            assert!(e.source_ip.is_some());
        }
    }

    #[test]
    fn what_is_refused() {
        assert!(parse(&json!("text")).is_err());
        assert!(parse(&json!({"severity": "high"})).is_err());
        assert!(parse(&json!({"title": "x", "time": "soon"})).is_err());
        // Unknown words and addresses are left out; the event still counts.
        let e = parse(&json!({"title": "x", "severity": "purple", "source_ip": "nowhere", "source_port": 99999})).expect("event");
        assert_eq!(
            (e.severity, e.source_ip, e.source_port, e.occurred_at),
            (Severity::Info, None, None, None)
        );
    }
}
