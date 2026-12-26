//! Alerts of Wazuh, as its integrator sends them and its indexer keeps them.

use serde_json::Value;
use time::UtcOffset;

use crate::{Category, Outcome, SecurityEvent, Severity, field, ip, list, parse_time, port};

/// Level of a Wazuh rule, 0 to 16.
pub fn severity(level: i64) -> Severity {
    match level {
        13.. => Severity::Critical,
        10..=12 => Severity::High,
        7..=9 => Severity::Medium,
        4..=6 => Severity::Low,
        _ => Severity::Info,
    }
}

fn category(groups: &[String]) -> Category {
    let has = |names: &[&str]| groups.iter().any(|g| names.contains(&g.as_str()));
    if has(&["sudo", "su"]) {
        Category::Privilege
    } else if has(&[
        "authentication_success",
        "authentication_failed",
        "authentication_failures",
        "invalid_login",
        "login_denied",
        "pam",
        "sshd",
    ]) {
        Category::Authentication
    } else if has(&["rootcheck", "virus", "malware", "yara", "virustotal"]) {
        Category::Malware
    } else if has(&["syscheck"]) {
        Category::File
    } else if has(&["web", "accesslog", "attack", "web_scan"]) {
        Category::Web
    } else if has(&["firewall", "ids", "suricata"]) {
        Category::Network
    } else if has(&["sca", "policy_changed", "config_changed"]) {
        Category::Configuration
    } else if has(&["syslog", "systemd", "service_control", "dpkg", "yum"]) {
        Category::System
    } else {
        Category::Other
    }
}

/// `id` is that of the document in the indexer; an alert that the integrator
/// sends has its own.
pub fn parse(v: &Value, id: Option<&str>) -> Option<SecurityEvent> {
    let rule = v.get("rule").filter(|r| r.is_object())?;
    let groups = list(rule.get("groups"));
    let is = |g: &str| groups.iter().any(|x| x == g);
    Some(
        SecurityEvent {
            // The same alert has the same id on both ways.
            external_id: field(v, &["id"]).or_else(|| id.map(str::to_owned)),
            occurred_at: field(v, &["timestamp"]).and_then(|t| parse_time(&t, UtcOffset::UTC)),
            host: field(v, &["agent.name"]),
            source_ip: ip(field(v, &["data.srcip", "data.src_ip"])),
            source_port: port(field(v, &["data.srcport", "data.src_port"])),
            destination_ip: ip(field(v, &["data.dstip", "data.dest_ip"])),
            destination_port: port(field(v, &["data.dstport", "data.dest_port"])),
            username: field(
                v,
                &[
                    "data.dstuser",
                    "data.srcuser",
                    "data.win.eventdata.targetUserName",
                ],
            ),
            category: category(&groups),
            severity: severity(rule["level"].as_i64().unwrap_or(0)),
            outcome: if is("authentication_success") {
                Some(Outcome::Success)
            } else if is("authentication_failed") || is("authentication_failures") {
                Some(Outcome::Failure)
            } else {
                None
            },
            title: field(rule, &["description"]).unwrap_or_default(),
            rule_id: field(rule, &["id"]),
            techniques: list(rule["mitre"].get("id")),
            raw: v.to_string(),
            ..SecurityEvent::default()
        }
        .finish(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_alert() {
        let v = json!({
            "timestamp": "2026-12-26T03:04:05.123+0000", "id": "1798254245.77",
            "rule": {"level": 10, "description": "sshd: brute force", "id": "5712", "groups": ["syslog", "sshd", "authentication_failures"],
                "mitre": {"id": ["T1110"]}},
            "agent": {"id": "003", "name": "web-1", "ip": "10.0.0.5"},
            "data": {"srcip": "203.0.113.9", "srcport": "4711", "srcuser": "root"},
            "full_log": "Failed password for root password=hunter2",
        });
        let e = parse(&v, Some("doc")).expect("alert");
        assert_eq!(e.external_id.as_deref(), Some("1798254245.77"));
        assert_eq!(
            (e.host.as_deref(), e.username.as_deref()),
            (Some("web-1"), Some("root"))
        );
        assert_eq!(
            (e.category, e.severity, e.outcome),
            (
                Category::Authentication,
                Severity::High,
                Some(Outcome::Failure)
            )
        );
        assert_eq!(
            (e.source_port, e.techniques.as_slice()),
            (Some(4711), &["T1110".to_owned()][..])
        );
        assert!(!e.raw.contains("hunter2"));
        assert_eq!(parse(&json!({"a": 1}), None), None);
        assert_eq!(
            parse(&json!({"rule": {}}), Some("doc"))
                .and_then(|e| e.external_id)
                .as_deref(),
            Some("doc")
        );
    }
}
