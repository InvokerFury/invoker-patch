//! Zabbix through its JSON-RPC API (`api_jsonrpc.php`), authenticated with
//! an API token in the `Authorization: Bearer` header (Zabbix 5.4 and
//! later). Read-only: `apiinfo.version`, `host.get` and `trigger.get`.
//!
//! * Hosts: technical name, visible name, interface IPs, availability
//!   (any interface available = available; all unavailable = unavailable).
//! * Problems: monitored triggers in the problem state at or above
//!   `min_severity`, one event per (problem event, host). The set is
//!   complete, so a stored problem that is missing from it was resolved.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::http::{Auth, Client};
use crate::{ExternalEvent, ExternalHost, IntegrationError, Snapshot, clean};

fn default_min_severity() -> u8 {
    2
}
fn default_interval() -> u32 {
    300
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZabbixSettings {
    /// Frontend URL (`https://zabbix.example.com`) or the full
    /// `.../api_jsonrpc.php` URL.
    pub url: String,
    /// PEM CA certificate(s) for a server with a private CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Lowest trigger severity imported: 0 not classified, 1 information,
    /// 2 warning, 3 average, 4 high, 5 disaster.
    #[serde(default = "default_min_severity")]
    pub min_severity: u8,
    /// Limit to these host group ids (empty = all hosts the token can read).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_group_ids: Vec<String>,
    #[serde(default = "default_interval")]
    pub poll_interval_secs: u32,
}

impl ZabbixSettings {
    pub fn validate(&self, has_secret: bool) -> Result<(), String> {
        self.api_url()?;
        if self.min_severity > 5 {
            return Err("min_severity must be 0-5".into());
        }
        if !(60..=86_400).contains(&self.poll_interval_secs) {
            return Err("poll_interval_secs must be 60-86400".into());
        }
        if self.host_group_ids.len() > 100
            || self
                .host_group_ids
                .iter()
                .any(|g| g.is_empty() || g.len() > 20 || !g.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("host_group_ids must be up to 100 numeric Zabbix group ids".into());
        }
        if self.ca_pem.as_ref().is_some_and(|p| p.len() > 65_536) {
            return Err("ca_pem is too large".into());
        }
        if !has_secret {
            return Err("a Zabbix API token is required".into());
        }
        Ok(())
    }

    /// The JSON-RPC endpoint.
    pub fn api_url(&self) -> Result<reqwest::Url, String> {
        let raw = self.url.trim();
        let full = if raw.ends_with(".php") {
            raw.to_owned()
        } else {
            format!("{}/api_jsonrpc.php", raw.trim_end_matches('/'))
        };
        crate::validate_url(&full)
    }
}

/// Check that an API token looks plausible before storing it.
pub fn valid_token(t: &str) -> bool {
    (16..=128).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[derive(Deserialize)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: String,
}

async fn call(
    client: &Client,
    url: &reqwest::Url,
    token: Option<&str>,
    method: &str,
    params: Value,
) -> Result<Value, IntegrationError> {
    let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
    let r: RpcResponse = match token {
        Some(t) => client.post_json_auth(url, Auth::Bearer(t), &body).await?,
        None => client.post_json_auth(url, Auth::None, &body).await?,
    };
    if let Some(e) = r.error {
        let text = clean(&format!("{} {}", e.message, e.data), 300);
        let lower = text.to_ascii_lowercase();
        if lower.contains("authori") || lower.contains("session") || lower.contains("token") {
            return Err(IntegrationError::Auth(text));
        }
        return Err(IntegrationError::Protocol(format!("{method}: {text}")));
    }
    r.result
        .ok_or_else(|| IntegrationError::Protocol(format!("{method}: no result")))
}

/// Zabbix server version (`apiinfo.version`, sent without credentials).
pub async fn version(client: &Client, s: &ZabbixSettings) -> Result<String, IntegrationError> {
    let url = s.api_url().map_err(IntegrationError::Protocol)?;
    let v = call(client, &url, None, "apiinfo.version", json!({})).await?;
    v.as_str()
        .map(|s| clean(s, 32))
        .ok_or_else(|| IntegrationError::Protocol("apiinfo.version: not a string".into()))
}

pub async fn poll(
    client: &Client,
    s: &ZabbixSettings,
    token: &str,
) -> Result<Snapshot, IntegrationError> {
    let url = s.api_url().map_err(IntegrationError::Protocol)?;
    let groups = (!s.host_group_ids.is_empty()).then(|| json!(s.host_group_ids));

    let mut hp = json!({
        "output": ["hostid", "host", "name", "status"],
        "selectInterfaces": ["ip", "available"],
    });
    if let Some(g) = &groups {
        hp["groupids"] = g.clone();
    }
    let hosts = parse_hosts(&call(client, &url, Some(token), "host.get", hp).await?)?;

    let mut tp = json!({
        "output": ["triggerid", "description", "priority", "lastchange"],
        "selectHosts": ["hostid"],
        "selectLastEvent": ["eventid", "clock", "acknowledged"],
        "expandDescription": true,
        "monitored": true,
        "skipDependent": true,
        "min_severity": s.min_severity,
        "filter": { "value": 1 },
    });
    if let Some(g) = &groups {
        tp["groupids"] = g.clone();
    }
    let events = parse_problems(&call(client, &url, Some(token), "trigger.get", tp).await?)?;
    Ok(Snapshot {
        hosts,
        events,
        security_events: Vec::new(),
        events_complete: true,
        cursor: None,
    })
}

/// Zabbix returns most numbers as strings.
fn num(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

fn text(v: &Value, max: usize) -> String {
    v.as_str().map(|s| clean(s, max)).unwrap_or_default()
}

fn id(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

pub fn parse_hosts(v: &Value) -> Result<Vec<ExternalHost>, IntegrationError> {
    let arr = v
        .as_array()
        .ok_or_else(|| IntegrationError::Protocol("host.get: not a list".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for h in arr {
        let Some(external_id) = id(&h["hostid"]) else {
            continue;
        };
        let name = text(&h["host"], 255);
        if name.is_empty() {
            continue;
        }
        let display = text(&h["name"], 255);
        let mut ips = Vec::new();
        let mut any_up = false;
        let mut all_down = true;
        let ifaces = h["interfaces"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        for i in ifaces {
            let ip = text(&i["ip"], 64);
            if ip.parse::<std::net::IpAddr>().is_ok() && !ips.contains(&ip) && ips.len() < 16 {
                ips.push(ip);
            }
            match num(&i["available"]) {
                Some(1) => {
                    any_up = true;
                    all_down = false;
                }
                Some(2) => {}
                _ => all_down = false,
            }
        }
        let availability = if any_up {
            "available"
        } else if all_down && !ifaces.is_empty() {
            "unavailable"
        } else {
            "unknown"
        };
        out.push(ExternalHost {
            external_id,
            display_name: (display != name && !display.is_empty()).then_some(display),
            name,
            ips,
            availability,
            status: None,
            disabled: num(&h["status"]) == Some(1),
        });
    }
    Ok(out)
}

pub fn severity(priority: i64) -> &'static str {
    match priority {
        5 => "critical",
        4 => "high",
        3 => "medium",
        2 => "low",
        _ => "info",
    }
}

pub fn parse_problems(v: &Value) -> Result<Vec<ExternalEvent>, IntegrationError> {
    let arr = v
        .as_array()
        .ok_or_else(|| IntegrationError::Protocol("trigger.get: not a list".into()))?;
    let mut out = Vec::new();
    for t in arr {
        let Some(trigger) = id(&t["triggerid"]) else {
            continue;
        };
        let ev = &t["lastEvent"];
        let event_id = id(&ev["eventid"]);
        let clock = num(&ev["clock"])
            .or_else(|| num(&t["lastchange"]))
            .unwrap_or(0);
        let occurred_at =
            OffsetDateTime::from_unix_timestamp(clock).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let priority = num(&t["priority"]).unwrap_or(0);
        let title = text(&t["description"], 500);
        for h in t["hosts"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let Some(host) = id(&h["hostid"]) else {
                continue;
            };
            let occurrence = event_id.as_deref().unwrap_or(&trigger);
            out.push(ExternalEvent {
                external_id: format!("{occurrence}:{host}"),
                external_host_id: host,
                severity: severity(priority),
                title: if title.is_empty() {
                    format!("Trigger {trigger}")
                } else {
                    title.clone()
                },
                rule_id: Some(trigger.clone()),
                occurred_at,
                acknowledged: num(&ev["acknowledged"]) == Some(1),
                point_in_time: false,
                data: json!({ "priority": priority, "event_id": event_id }),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(url: &str) -> ZabbixSettings {
        ZabbixSettings {
            url: url.into(),
            ca_pem: None,
            min_severity: 2,
            host_group_ids: vec![],
            poll_interval_secs: 300,
        }
    }

    #[test]
    fn api_url_from_frontend_or_full_url() {
        assert_eq!(
            settings("https://zbx.example.com/zabbix/")
                .api_url()
                .expect("url")
                .as_str(),
            "https://zbx.example.com/zabbix/api_jsonrpc.php"
        );
        assert_eq!(
            settings("https://zbx.example.com/api_jsonrpc.php")
                .api_url()
                .expect("url")
                .as_str(),
            "https://zbx.example.com/api_jsonrpc.php"
        );
        assert!(settings("http://zbx.example.com").api_url().is_err());
        assert!(settings("http://127.0.0.1:8080").api_url().is_ok());
        assert!(
            settings("https://user:pw@zbx.example.com")
                .api_url()
                .is_err()
        );
        assert!(settings("ftp://zbx.example.com").api_url().is_err());
    }

    #[test]
    fn validation() {
        let mut s = settings("https://zbx.example.com");
        assert!(s.validate(true).is_ok());
        assert!(s.validate(false).is_err(), "token required");
        s.min_severity = 6;
        assert!(s.validate(true).is_err());
        s.min_severity = 2;
        s.host_group_ids = vec!["12; drop".into()];
        assert!(s.validate(true).is_err());
        s.host_group_ids = vec!["12".into()];
        s.poll_interval_secs = 10;
        assert!(s.validate(true).is_err());
    }

    #[test]
    fn hosts_and_availability() {
        let v = json!([
            {"hostid": "10084", "host": "web-1", "name": "Web 1", "status": "0",
             "interfaces": [{"ip": "10.0.0.5", "available": "1"}, {"ip": "10.0.0.5", "available": "2"}]},
            {"hostid": "10085", "host": "db-1", "name": "db-1", "status": "0",
             "interfaces": [{"ip": "10.0.0.6", "available": "2"}]},
            {"hostid": "10086", "host": "new\u{0007}-host", "name": "", "status": "1",
             "interfaces": [{"ip": "", "available": "0"}]},
            {"hostid": "x", "host": "bad-id"},
            {"hostid": "10087", "host": ""}
        ]);
        let h = parse_hosts(&v).expect("hosts");
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].availability, "available");
        assert_eq!(h[0].ips, vec!["10.0.0.5"]);
        assert_eq!(h[0].display_name.as_deref(), Some("Web 1"));
        assert_eq!(h[1].availability, "unavailable");
        assert_eq!(h[1].display_name, None);
        assert_eq!(h[2].name, "new-host", "control characters dropped");
        assert_eq!(h[2].availability, "unknown");
        assert!(h[2].disabled);
        assert!(h[2].ips.is_empty());
    }

    #[test]
    fn problems_one_event_per_host() {
        let v = json!([
            {"triggerid": "23296", "description": "High CPU on web-1", "priority": "4",
             "lastchange": "1700000000", "hosts": [{"hostid": "10084"}, {"hostid": "10085"}],
             "lastEvent": {"eventid": "991", "clock": "1700000100", "acknowledged": "1"}},
            {"triggerid": "23297", "description": "", "priority": "5", "lastchange": "1700000200",
             "hosts": [{"hostid": "10084"}], "lastEvent": []}
        ]);
        let e = parse_problems(&v).expect("problems");
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].external_id, "991:10084");
        assert_eq!(e[1].external_id, "991:10085");
        assert_eq!(e[0].severity, "high");
        assert!(e[0].acknowledged);
        assert_eq!(e[0].occurred_at.unix_timestamp(), 1_700_000_100);
        assert_eq!(
            e[2].external_id, "23297:10084",
            "no event id: keyed by trigger"
        );
        assert_eq!(e[2].severity, "critical");
        assert_eq!(e[2].title, "Trigger 23297");
        assert_eq!(e[2].occurred_at.unix_timestamp(), 1_700_000_200);
    }

    #[test]
    fn tokens() {
        assert!(valid_token("0424bd59b807674191e7d77572075f33"));
        assert!(!valid_token("short"));
        assert!(!valid_token("0424bd59b807674191e7d775720\n5f33"));
    }
}
