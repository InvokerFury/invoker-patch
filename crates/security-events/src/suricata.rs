//! Alerts of Suricata, one line of `eve.json` each.

use serde_json::Value;
use time::UtcOffset;

use crate::{Category, Outcome, SecurityEvent, Severity, field, ip, list, parse_time, port};

/// `None` for what is no alert: flows, DNS queries and statistics are
/// records of traffic, and far too many.
pub fn parse(v: &Value) -> Option<SecurityEvent> {
    if v["event_type"] != "alert" {
        return None;
    }
    let alert = &v["alert"];
    let class = field(alert, &["category"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    let event = SecurityEvent {
        occurred_at: field(v, &["timestamp"]).and_then(|t| parse_time(&t, UtcOffset::UTC)),
        host: field(v, &["host"]),
        source_ip: ip(field(v, &["src_ip"])),
        source_port: port(field(v, &["src_port"])),
        destination_ip: ip(field(v, &["dest_ip"])),
        destination_port: port(field(v, &["dest_port"])),
        category: if class.contains("web") {
            Category::Web
        } else if class.contains("trojan") || class.contains("malware") {
            Category::Malware
        } else {
            Category::Network
        },
        severity: match alert["severity"].as_u64() {
            Some(1) => Severity::High,
            Some(2) => Severity::Medium,
            Some(3) => Severity::Low,
            _ => Severity::Info,
        },
        outcome: match alert["action"].as_str() {
            Some("blocked") => Some(Outcome::Blocked),
            Some("allowed") => Some(Outcome::Allowed),
            _ => None,
        },
        title: field(alert, &["signature"]).unwrap_or_default(),
        rule_id: field(alert, &["signature_id"]),
        techniques: list(alert["metadata"].get("mitre_technique_id")),
        raw: v.to_string(),
        ..SecurityEvent::default()
    }
    .finish();
    // A number that Suricata made. It has as many digits as a card number, and
    // would often be taken for one.
    let correlation_id = v["flow_id"].as_u64().map(|n| n.to_string());
    Some(SecurityEvent {
        correlation_id,
        ..event
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_alert() {
        let e = parse(&json!({
            "timestamp": "2026-12-26T03:04:05.123456+0000", "flow_id": 1234567890123456u64, "event_type": "alert",
            "src_ip": "203.0.113.9", "src_port": 51000, "dest_ip": "10.0.0.5", "dest_port": 443, "host": "ids-1",
            "alert": {"action": "blocked", "signature_id": 2024897, "signature": "ET WEB_SERVER test", "severity": 1,
                "category": "Web Application Attack", "metadata": {"mitre_technique_id": ["T1190"]}},
        }))
        .expect("alert");
        assert_eq!(
            e.source_ip.map(|i| i.to_string()).as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(
            (e.category, e.severity, e.outcome),
            (Category::Web, Severity::High, Some(Outcome::Blocked))
        );
        assert_eq!(
            (e.destination_port, e.rule_id.as_deref()),
            (Some(443), Some("2024897"))
        );
        assert_eq!(e.correlation_id.as_deref(), Some("1234567890123456"));
        let e2 =
            parse(&json!({"event_type": "alert", "flow_id": 4111111111111111u64})).expect("alert");
        assert_eq!(e2.correlation_id.as_deref(), Some("4111111111111111"));
        assert_eq!(e.techniques, ["T1190"]);
        assert!(e.occurred_at.is_some());
        assert_eq!(parse(&json!({"event_type": "flow"})), None);
        assert_eq!(parse(&json!([1])), None);
        assert!(parse(&json!({"event_type": "alert", "alert": 3})).is_some());
    }
}
