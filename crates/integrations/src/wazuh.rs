//! Wazuh 4.x, read-only.
//!
//! * Agents come from the Wazuh server API (port 55000): a JWT from
//!   `POST /security/user/authenticate?raw=true` (HTTP basic), then
//!   `GET /agents` page by page. The manager itself (agent `000`) is skipped.
//! * Security alerts come from the Wazuh indexer (OpenSearch, port 9200),
//!   optional: `POST /<alerts index>/_search` for alerts at or above
//!   `min_rule_level` since the stored cursor, oldest first.
//!
//! Alerts are point-in-time events: they are stored as already resolved at
//! the time they were raised and never counted as open problems.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::http::{Auth, Client};
use crate::{ExternalEvent, ExternalHost, IntegrationError, Snapshot, clean};

/// Agents requested per page.
const AGENT_PAGE: usize = 500;
/// Upper bound on agents read per poll.
const MAX_AGENTS: usize = 50_000;
/// Alerts requested per search page and pages per poll.
const ALERT_PAGE: usize = 1000;
const MAX_ALERT_PAGES: usize = 10;

fn default_level() -> u8 {
    7
}
fn default_interval() -> u32 {
    300
}
fn default_index() -> String {
    "wazuh-alerts-4.x-*".into()
}
fn default_lookback() -> u32 {
    24
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WazuhSettings {
    /// Wazuh server API, e.g. `https://wazuh.example.com:55000`.
    pub api_url: String,
    pub api_username: String,
    /// Wazuh indexer, e.g. `https://wazuh.example.com:9200`. Leave empty to
    /// import agents only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indexer_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indexer_username: Option<String>,
    #[serde(default = "default_index")]
    pub alerts_index: String,
    /// Lowest Wazuh rule level imported (0-16).
    #[serde(default = "default_level")]
    pub min_rule_level: u8,
    /// How far back the first poll reads alerts.
    #[serde(default = "default_lookback")]
    pub initial_lookback_hours: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default = "default_interval")]
    pub poll_interval_secs: u32,
}

/// The credential: passwords for the server API and the indexer, stored
/// sealed as one JSON document.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WazuhSecret {
    pub api_password: String,
    #[serde(default)]
    pub indexer_password: Option<String>,
}

impl WazuhSecret {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s: Self = serde_json::from_str(raw).map_err(|_| {
            "the Wazuh credential must be JSON: {\"api_password\": \"...\", \"indexer_password\": \"...\"}"
                .to_owned()
        })?;
        let ok = |p: &str| !p.is_empty() && p.len() <= 512 && !p.chars().any(char::is_control);
        if !ok(&s.api_password) || s.indexer_password.as_deref().is_some_and(|p| !ok(p)) {
            return Err("the Wazuh passwords must be 1-512 printable characters".into());
        }
        Ok(s)
    }
}

fn valid_user(u: &str) -> bool {
    !u.is_empty() && u.len() <= 128 && !u.contains(':') && !u.chars().any(char::is_control)
}

/// Index names: lowercase letters, digits, `-`, `_`, `.`, `*` and `,`, not
/// starting with `_`, `-` or `+`.
fn valid_index(i: &str) -> bool {
    !i.is_empty()
        && i.len() <= 255
        && !i.starts_with(['_', '-', '+'])
        && i.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'-' | b'_' | b'.' | b'*' | b',')
        })
}

impl WazuhSettings {
    pub fn validate(&self, secret: Option<&str>, has_secret: bool) -> Result<(), String> {
        crate::validate_url(&self.api_url)?;
        if !valid_user(&self.api_username) {
            return Err("api_username is not valid".into());
        }
        let indexer = self
            .indexer_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        if let Some(u) = indexer {
            crate::validate_url(u)?;
            if !self.indexer_username.as_deref().is_some_and(valid_user) {
                return Err("indexer_username is required with indexer_url".into());
            }
        }
        if !valid_index(&self.alerts_index) {
            return Err("alerts_index is not a valid index pattern".into());
        }
        if self.min_rule_level > 16 {
            return Err("min_rule_level must be 0-16".into());
        }
        if !(1..=720).contains(&self.initial_lookback_hours) {
            return Err("initial_lookback_hours must be 1-720".into());
        }
        if !(60..=86_400).contains(&self.poll_interval_secs) {
            return Err("poll_interval_secs must be 60-86400".into());
        }
        if self.ca_pem.as_ref().is_some_and(|p| p.len() > 65_536) {
            return Err("ca_pem is too large".into());
        }
        if !has_secret {
            return Err("the Wazuh API password is required".into());
        }
        if let Some(raw) = secret {
            let s = WazuhSecret::parse(raw)?;
            if indexer.is_some() && s.indexer_password.is_none() {
                return Err("indexer_password is required with indexer_url".into());
            }
        }
        Ok(())
    }

    fn indexer(&self) -> Option<&str> {
        self.indexer_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
    }
}

fn join(base: &str, path: &str) -> Result<reqwest::Url, IntegrationError> {
    let raw = format!("{}/{}", base.trim().trim_end_matches('/'), path);
    crate::validate_url(&raw).map_err(IntegrationError::Protocol)
}

/// Wazuh server version from `GET /` (needs a token).
pub async fn version(
    client: &Client,
    s: &WazuhSettings,
    secret: &str,
) -> Result<String, IntegrationError> {
    let pw = WazuhSecret::parse(secret).map_err(IntegrationError::Protocol)?;
    let token = login(client, s, &pw.api_password).await?;
    let v: Value = client
        .get_json(&join(&s.api_url, "")?, Auth::Bearer(&token))
        .await?;
    Ok(clean(
        v["data"]["api_version"].as_str().unwrap_or("unknown"),
        32,
    ))
}

async fn login(
    client: &Client,
    s: &WazuhSettings,
    password: &str,
) -> Result<String, IntegrationError> {
    let url = join(&s.api_url, "security/user/authenticate?raw=true")?;
    let token = client
        .post_text(&url, Auth::Basic(&s.api_username, password))
        .await?;
    let token = token.trim();
    if token.len() < 20 || token.len() > 8192 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(IntegrationError::Auth(
            "no token in the login response".into(),
        ));
    }
    Ok(token.to_owned())
}

pub async fn poll(
    client: &Client,
    s: &WazuhSettings,
    secret: &str,
    cursor: &Value,
) -> Result<Snapshot, IntegrationError> {
    let pw = WazuhSecret::parse(secret).map_err(IntegrationError::Protocol)?;
    let token = login(client, s, &pw.api_password).await?;
    let mut hosts = Vec::new();
    let mut offset = 0;
    loop {
        let url = join(
            &s.api_url,
            &format!(
                "agents?offset={offset}&limit={AGENT_PAGE}&select=id,name,ip,status,os.name,os.version"
            ),
        )?;
        let page: Value = client.get_json(&url, Auth::Bearer(&token)).await?;
        let (items, total) = parse_agents(&page)?;
        let n = page["data"]["affected_items"]
            .as_array()
            .map_or(0, Vec::len);
        hosts.extend(items);
        offset += n;
        if n == 0 || offset >= total || offset >= MAX_AGENTS {
            break;
        }
    }

    let mut events = Vec::new();
    let mut security_events = Vec::new();
    let mut next_cursor = cursor.clone();
    if let (Some(indexer), Some(user), Some(ipw)) = (
        s.indexer(),
        s.indexer_username.as_deref(),
        pw.indexer_password.as_deref(),
    ) {
        let since = cursor["last_timestamp"]
            .as_str()
            .and_then(parse_time)
            .unwrap_or_else(|| {
                OffsetDateTime::now_utc()
                    - time::Duration::hours(i64::from(s.initial_lookback_hours))
            });
        let url = join(indexer, &format!("{}/_search", s.alerts_index))?;
        let mut search_after: Option<Value> = None;
        let mut latest = since;
        for _ in 0..MAX_ALERT_PAGES {
            let mut q = json!({
                "size": ALERT_PAGE,
                "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
                "query": {"bool": {"filter": [
                    {"range": {"timestamp": {"gte": since.format(&Rfc3339).unwrap_or_default()}}},
                    {"range": {"rule.level": {"gte": s.min_rule_level}}}
                ]}},
                "_source": ["timestamp", "rule.level", "rule.id", "rule.description", "rule.groups",
                            "rule.mitre.id", "agent.id", "agent.name", "agent.ip", "location", "id", "full_log",
                            "decoder.name", "data.srcip", "data.src_ip", "data.srcport", "data.src_port", "data.dstip",
                            "data.dest_ip", "data.dstport", "data.dest_port", "data.srcuser", "data.dstuser",
                            "data.win.eventdata.targetUserName"]
            });
            if let Some(sa) = &search_after {
                q["search_after"] = sa.clone();
            }
            let resp: Value = client
                .post_json_auth(&url, Auth::Basic(user, ipw), &q)
                .await?;
            let (page, last_sort) = parse_alerts(&resp)?;
            if let Some(t) = page.iter().map(|e| e.occurred_at).max() {
                latest = latest.max(t);
            }
            events.extend(page);
            // What was sent, not what could be read: a skipped alert does not
            // make this the last page.
            let mut sent = 0;
            if let Some(hits) = resp["hits"]["hits"].as_array() {
                sent = hits.len();
                security_events.extend(hits.iter().filter_map(|h| {
                    invoker_security_events::wazuh::parse(&h["_source"], h["_id"].as_str())
                }));
            }
            if sent < ALERT_PAGE || last_sort.is_none() {
                break;
            }
            search_after = last_sort;
        }
        // Re-read from the newest alert seen: the overlap is deduplicated by id.
        next_cursor = json!({ "last_timestamp": latest.format(&Rfc3339).unwrap_or_default() });
    }
    Ok(Snapshot {
        hosts,
        events,
        security_events,
        events_complete: false,
        cursor: Some(next_cursor),
    })
}

/// Wazuh writes offsets as `+0000`; accept that and RFC 3339.
pub fn parse_time(s: &str) -> Option<OffsetDateTime> {
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(t);
    }
    let b = s.as_bytes();
    if b.len() > 5
        && matches!(b[b.len() - 5], b'+' | b'-')
        && b[b.len() - 4..].iter().all(u8::is_ascii_digit)
    {
        let fixed = format!("{}:{}", &s[..s.len() - 2], &s[s.len() - 2..]);
        return OffsetDateTime::parse(&fixed, &Rfc3339).ok();
    }
    None
}

fn agent_id(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    (!s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.to_owned())
}

/// Agents of one page and the total count.
pub fn parse_agents(v: &Value) -> Result<(Vec<ExternalHost>, usize), IntegrationError> {
    if v["error"].as_i64().is_some_and(|e| e == 1) {
        return Err(IntegrationError::Protocol(clean(
            v["message"].as_str().unwrap_or("GET /agents failed"),
            300,
        )));
    }
    let items = v["data"]["affected_items"]
        .as_array()
        .ok_or_else(|| IntegrationError::Protocol("GET /agents: no affected_items".into()))?;
    let total = v["data"]["total_affected_items"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(items.len());
    let mut out = Vec::with_capacity(items.len());
    for a in items {
        let Some(id) = agent_id(&a["id"]) else {
            continue;
        };
        if id == "000" {
            continue; // the manager itself
        }
        let name = clean(a["name"].as_str().unwrap_or_default(), 255);
        if name.is_empty() {
            continue;
        }
        let status = clean(a["status"].as_str().unwrap_or("unknown"), 32);
        let ip = clean(a["ip"].as_str().unwrap_or_default(), 64);
        let os = [a["os"]["name"].as_str(), a["os"]["version"].as_str()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        out.push(ExternalHost {
            external_id: id,
            display_name: (!os.is_empty()).then(|| clean(&format!("{name} ({os})"), 255)),
            name,
            ips: ip
                .parse::<std::net::IpAddr>()
                .map(|_| vec![ip.clone()])
                .unwrap_or_default(),
            availability: match status.as_str() {
                "active" => "available",
                "disconnected" => "unavailable",
                _ => "unknown",
            },
            disabled: false,
            status: Some(status),
        });
    }
    Ok((out, total))
}

pub fn severity(level: i64) -> &'static str {
    invoker_security_events::wazuh::severity(level).as_str()
}

/// Alerts of one search page and the sort values of the last hit.
pub fn parse_alerts(v: &Value) -> Result<(Vec<ExternalEvent>, Option<Value>), IntegrationError> {
    if let Some(e) = v.get("error") {
        let reason = e["reason"]
            .as_str()
            .or(e["type"].as_str())
            .unwrap_or("search failed");
        return Err(IntegrationError::Protocol(clean(reason, 300)));
    }
    let hits = v["hits"]["hits"]
        .as_array()
        .ok_or_else(|| IntegrationError::Protocol("search: no hits".into()))?;
    let mut out = Vec::with_capacity(hits.len());
    for h in hits {
        let id = clean(h["_id"].as_str().unwrap_or_default(), 128);
        let src = &h["_source"];
        let (Some(agent), Some(at)) = (
            agent_id(&src["agent"]["id"]),
            src["timestamp"].as_str().and_then(parse_time),
        ) else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        let level = src["rule"]["level"].as_i64().unwrap_or(0);
        let strings = |v: &Value, n: usize| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .take(n)
                        .map(|s| clean(s, 64))
                        .collect()
                })
                .unwrap_or_default()
        };
        let title = clean(src["rule"]["description"].as_str().unwrap_or_default(), 500);
        out.push(ExternalEvent {
            external_id: id,
            external_host_id: agent,
            severity: severity(level),
            title: if title.is_empty() {
                format!("Wazuh rule level {level}")
            } else {
                title
            },
            rule_id: src["rule"]["id"].as_str().map(|r| clean(r, 64)),
            occurred_at: at,
            acknowledged: false,
            point_in_time: true,
            data: json!({
                "kind": "alert",
                "level": level,
                "groups": strings(&src["rule"]["groups"], 10),
                "mitre": strings(&src["rule"]["mitre"]["id"], 10),
                "location": clean(src["location"].as_str().unwrap_or_default(), 200),
            }),
        });
    }
    let last = hits.last().and_then(|h| h.get("sort")).cloned();
    Ok((out, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> WazuhSettings {
        WazuhSettings {
            api_url: "https://wazuh.example.com:55000".into(),
            api_username: "invoker-ro".into(),
            indexer_url: Some("https://wazuh.example.com:9200".into()),
            indexer_username: Some("invoker-ro".into()),
            alerts_index: default_index(),
            min_rule_level: 7,
            initial_lookback_hours: 24,
            ca_pem: None,
            poll_interval_secs: 300,
        }
    }

    #[test]
    fn validation() {
        let s = settings();
        let both = r#"{"api_password": "a", "indexer_password": "b"}"#;
        assert!(s.validate(Some(both), true).is_ok());
        assert!(
            s.validate(Some(r#"{"api_password": "a"}"#), true).is_err(),
            "indexer pw"
        );
        assert!(s.validate(Some("plain"), true).is_err(), "not JSON");
        assert!(s.validate(None, false).is_err());
        assert!(s.validate(None, true).is_ok(), "stored secret kept");
        let mut s2 = settings();
        s2.alerts_index = "_all".into();
        assert!(s2.validate(None, true).is_err());
        s2.alerts_index = "wazuh-alerts/../x".into();
        assert!(s2.validate(None, true).is_err());
        let mut s3 = settings();
        s3.indexer_url = None;
        assert!(
            s3.validate(Some(r#"{"api_password": "a"}"#), true).is_ok(),
            "agents only"
        );
        s3.api_username = "a:b".into();
        assert!(s3.validate(None, true).is_err());
    }

    #[test]
    fn times() {
        let t = parse_time("2024-01-15T10:20:30.123+0000").expect("wazuh");
        assert_eq!(t.unix_timestamp(), 1_705_314_030);
        assert_eq!(
            parse_time("2024-01-15T10:20:30Z").map(|t| t.unix_timestamp()),
            Some(1_705_314_030)
        );
        assert!(parse_time("yesterday").is_none());
    }

    #[test]
    fn agents() {
        let v = json!({"data": {"affected_items": [
            {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active"},
            {"id": "001", "name": "web-01", "ip": "10.0.0.5", "status": "active",
             "os": {"name": "Rocky Linux", "version": "9.4"}},
            {"id": "002", "name": "db-01", "ip": "any", "status": "disconnected"},
            {"id": "x", "name": "bad"}
        ], "total_affected_items": 4}, "error": 0});
        let (h, total) = parse_agents(&v).expect("agents");
        assert_eq!(total, 4);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].external_id, "001");
        assert_eq!(h[0].ips, vec!["10.0.0.5"]);
        assert_eq!(h[0].availability, "available");
        assert_eq!(
            h[0].display_name.as_deref(),
            Some("web-01 (Rocky Linux 9.4)")
        );
        assert_eq!(h[1].availability, "unavailable");
        assert!(h[1].ips.is_empty(), "\"any\" is not an address");
        assert_eq!(h[1].status.as_deref(), Some("disconnected"));
    }

    #[test]
    fn alerts() {
        let v = json!({"hits": {"hits": [
            {"_id": "AY1", "sort": [1705314030123_i64, "AY1"], "_source": {
                "timestamp": "2024-01-15T10:20:30.123+0000",
                "rule": {"level": 12, "id": "5712", "description": "sshd: brute force",
                         "groups": ["syslog", "sshd"], "mitre": {"id": ["T1110"]}},
                "agent": {"id": "001", "name": "web-01"}, "location": "/var/log/secure"}},
            {"_id": "AY2", "sort": [1705314031000_i64, "AY2"], "_source": {
                "timestamp": "2024-01-15T10:20:31.000+0000", "rule": {"level": 3},
                "agent": {"id": "002"}}},
            {"_id": "AY3", "_source": {"timestamp": "bad", "agent": {"id": "001"}}}
        ]}});
        let (e, last) = parse_alerts(&v).expect("alerts");
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].severity, "high");
        assert_eq!(e[0].rule_id.as_deref(), Some("5712"));
        assert_eq!(e[0].data["mitre"], json!(["T1110"]));
        assert!(e[0].point_in_time);
        assert_eq!(e[1].title, "Wazuh rule level 3");
        assert_eq!(e[1].severity, "info");
        assert_eq!(last, None, "last hit had no sort values");
        let err = parse_alerts(
            &json!({"error": {"type": "index_not_found_exception", "reason": "no such index"}}),
        );
        assert!(err.is_err());
    }
}
