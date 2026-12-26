//! The closed list of what a model may look up.
//!
//! A tool has a typed input, and an unknown field or tool is refused. The
//! code that runs a tool checks [`Tool::permission`] of the user who asked
//! and limits the result to the hosts this user may see.

use std::time::Duration;

use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// Records in one result.
pub const MAX_RECORDS: u8 = 25;

/// What a tool can do. There is no tool that changes something: those will
/// create a request that is decided like any other (`crates/policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    /// Reads records of the platform.
    Read,
}

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub permission: Permission,
    pub risk: Risk,
    pub timeout: Duration,
    /// Whether a person has to approve each use.
    pub needs_approval: bool,
    /// Whether each use is written to the audit log.
    pub audited: bool,
    input: fn() -> Value,
    output: fn() -> Value,
}

impl Tool {
    /// JSON Schema of the input.
    pub fn input_schema(&self) -> Value {
        (self.input)()
    }

    /// JSON Schema of one record in the result.
    pub fn output_schema(&self) -> Value {
        (self.output)()
    }
}

const fn reads(
    name: &'static str,
    description: &'static str,
    permission: Permission,
    input: fn() -> Value,
    output: fn() -> Value,
) -> Tool {
    Tool {
        name,
        description,
        permission,
        risk: Risk::Read,
        timeout: Duration::from_secs(15),
        needs_approval: false,
        audited: true,
        input,
        output,
    }
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
}

/// A record: every field is there, and null when the platform does not know.
fn record(fields: &[(&str, &str)]) -> Value {
    let properties: serde_json::Map<String, Value> = fields
        .iter()
        .map(|(k, t)| ((*k).to_owned(), json!({ "type": [t, "null"] })))
        .collect();
    let required: Vec<&str> = fields.iter().map(|(k, _)| *k).collect();
    object(Value::Object(properties), &required)
}

fn host_id() -> Value {
    json!({ "type": "string", "description": "The host_id that find_hosts returned" })
}

fn limit() -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": MAX_RECORDS })
}

pub const TOOLS: &[Tool] = &[
    reads(
        "find_hosts",
        "Search the Linux hosts by name or address, environment or problem. Returns for each host its host_id, \
         state, operating system, open vulnerabilities and pending updates, and the total number of matches. \
         Without a filter it lists all hosts. Call it first when a question names a host.",
        Permission::HostsRead,
        || {
            object(
                json!({
                    "search": { "type": "string", "description": "Part of a host name or IP address" },
                    "environment": { "type": "string", "description": "For example production" },
                    "problem": { "type": "string", "enum": ["offline", "vulnerable", "security_updates", "reboot_required", "end_of_life"] },
                    "limit": limit(),
                }),
                &[],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("host_id", "string"),
                ("hostname", "string"),
                ("online", "boolean"),
                ("last_seen_at", "string"),
                ("os", "string"),
                ("kernel", "string"),
                ("environment", "string"),
                ("criticality", "string"),
                ("ip_addresses", "array"),
                ("reboot_required", "boolean"),
                ("updates", "integer"),
                ("security_updates", "integer"),
                ("open_vulnerabilities", "integer"),
                ("critical_risk", "integer"),
                ("overdue", "integer"),
                ("os_support", "string"),
            ])
        },
    ),
    reads(
        "host_metrics",
        "CPU, memory, disk and network use of one host: the newest sample with its filesystems and the programs \
         that use the most, and averages over the chosen period. Percentages are 0 to 100, traffic is in bytes per second.",
        Permission::MetricsRead,
        || {
            object(
                json!({
                    "host_id": host_id(),
                    "period": { "type": "string", "enum": ["1h", "6h", "24h", "7d", "30d", "90d"] },
                }),
                &["host_id", "period"],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("level", "string"),
                ("sampled_at", "string"),
                ("newest_sample", "object"),
                ("period", "array"),
            ])
        },
    ),
    reads(
        "service_checks",
        "Results of the service checks (service, process, port, web page, certificate) that run on the hosts, \
         problems first. Leave out host_id for all hosts.",
        Permission::MetricsRead,
        || {
            object(
                json!({
                    "host_id": host_id(),
                    "state": { "type": "string", "enum": ["failing", "ok", "waiting", "stale", "unsupported"] },
                    "limit": limit(),
                }),
                &[],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("check", "string"),
                ("state", "string"),
                ("found", "string"),
                ("since", "string"),
                ("certificate_ends", "string"),
            ])
        },
    ),
    reads(
        "alerts",
        "Alerts of the platform, newest first. Leave out host_id for all hosts. By default only alerts that are still open.",
        Permission::NotificationsRead,
        || {
            object(
                json!({
                    "host_id": host_id(),
                    "min_severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
                    "include_ended": { "type": "boolean" },
                    "limit": limit(),
                }),
                &[],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("severity", "string"),
                ("title", "string"),
                ("summary", "string"),
                ("state", "string"),
                ("started_at", "string"),
                ("ended_at", "string"),
            ])
        },
    ),
    reads(
        "host_vulnerabilities",
        "Open vulnerabilities of one host, highest risk first: CVE, package, installed and fixed version, and whether \
         it is known to be exploited (CISA KEV).",
        Permission::VulnerabilitiesRead,
        || {
            object(
                json!({
                    "host_id": host_id(),
                    "known_exploited": { "type": "boolean", "description": "Only those in the CISA KEV catalogue" },
                    "limit": limit(),
                }),
                &["host_id"],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("cve", "string"),
                ("package", "string"),
                ("installed", "string"),
                ("fixed_in", "string"),
                ("risk", "string"),
                ("risk_score", "integer"),
                ("cvss", "number"),
                ("epss", "number"),
                ("known_exploited", "boolean"),
                ("first_found_at", "string"),
                ("due_at", "string"),
            ])
        },
    ),
];

/// The model ends its work with this tool, so that the answer has a form
/// that can be checked.
pub const ANSWER: &str = "answer";
pub const ANSWER_DESCRIPTION: &str =
    "Give the final answer. Call it exactly once, alone, when you have looked up what you need.";

pub fn answer_schema() -> Value {
    object(
        json!({
            "text": { "type": "string", "description": "The answer as plain text, in the language of the question. Put the ref of the record behind each statement in square brackets, like [R3]." },
            "refs": { "type": "array", "items": { "type": "string" }, "description": "Every ref that the text names" },
        }),
        &["text", "refs"],
    )
}

pub fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    Offline,
    Vulnerable,
    SecurityUpdates,
    RebootRequired,
    EndOfLife,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindHosts {
    pub search: Option<String>,
    pub environment: Option<String>,
    pub problem: Option<Problem>,
    pub limit: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostMetrics {
    pub host_id: Uuid,
    pub period: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceChecks {
    pub host_id: Option<Uuid>,
    pub state: Option<String>,
    pub limit: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alerts {
    pub host_id: Option<Uuid>,
    pub min_severity: Option<String>,
    #[serde(default)]
    pub include_ended: bool,
    pub limit: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostVulnerabilities {
    pub host_id: Uuid,
    pub known_exploited: Option<bool>,
    pub limit: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub text: String,
    pub refs: Vec<String>,
}

/// A checked call of one tool.
#[derive(Clone, Debug, PartialEq)]
pub enum Call {
    FindHosts(FindHosts),
    HostMetrics(HostMetrics),
    ServiceChecks(ServiceChecks),
    Alerts(Alerts),
    HostVulnerabilities(HostVulnerabilities),
}

fn typed<T: serde::de::DeserializeOwned>(input: &Value) -> Result<T, String> {
    serde_json::from_value(input.clone()).map_err(|e| format!("the input is not valid: {e}"))
}

/// Values outside the lists and limits of the schema are refused, not
/// corrected: a model that sends them did not follow the schema.
fn one_of(name: &str, value: Option<&str>, allowed: &Value) -> Result<(), String> {
    match (value, allowed["enum"].as_array()) {
        (Some(v), Some(list)) if !list.iter().any(|a| a == v) => {
            Err(format!("{name} is not one of the allowed values"))
        }
        _ => Ok(()),
    }
}

impl Call {
    pub fn parse(name: &str, input: &Value) -> Result<Self, String> {
        let tool = find(name).ok_or("there is no such tool")?;
        let call = match name {
            "find_hosts" => Self::FindHosts(typed(input)?),
            "host_metrics" => Self::HostMetrics(typed(input)?),
            "service_checks" => Self::ServiceChecks(typed(input)?),
            "alerts" => Self::Alerts(typed(input)?),
            "host_vulnerabilities" => Self::HostVulnerabilities(typed(input)?),
            _ => return Err("there is no such tool".into()),
        };
        let schema = tool.input_schema();
        let p = &schema["properties"];
        for key in ["period", "state", "min_severity"] {
            one_of(key, input[key].as_str(), &p[key])?;
        }
        for key in ["search", "environment"] {
            if input[key].as_str().is_some_and(|s| s.chars().count() > 100) {
                return Err(format!("{key} is too long"));
            }
        }
        if input["limit"]
            .as_u64()
            .is_some_and(|n| n == 0 || n > u64::from(MAX_RECORDS))
        {
            return Err(format!("limit must be 1 to {MAX_RECORDS}"));
        }
        Ok(call)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value that fits a property of an input schema.
    fn example(p: &Value) -> Value {
        if let Some(e) = p["enum"].get(0) {
            return e.clone();
        }
        match p["type"].as_str() {
            Some("integer") => json!(1),
            Some("boolean") => json!(true),
            _ => json!("00000000-0000-0000-0000-000000000001"),
        }
    }

    #[test]
    fn schemas_and_types_agree() {
        for t in TOOLS {
            let s = t.input_schema();
            let all = s["properties"].as_object().expect("properties");
            let full: Value = all.iter().map(|(k, p)| (k.clone(), example(p))).collect();
            Call::parse(t.name, &full).unwrap_or_else(|e| panic!("{}: {e}", t.name));
            let required: Vec<&str> = s["required"]
                .as_array()
                .expect("required")
                .iter()
                .filter_map(Value::as_str)
                .collect();
            for (k, p) in all {
                let mut without = full.clone();
                without.as_object_mut().expect("object").remove(k);
                assert_eq!(
                    Call::parse(t.name, &without).is_err(),
                    required.contains(&k.as_str()),
                    "{}.{k}",
                    t.name
                );
                if p["enum"].is_array() {
                    let mut wrong = full.clone();
                    wrong[k] = json!("zzz");
                    assert!(Call::parse(t.name, &wrong).is_err(), "{}.{k}", t.name);
                }
            }
        }
    }

    #[test]
    fn refuses_what_is_not_listed() {
        let id = "00000000-0000-0000-0000-000000000001";
        for (name, input) in [
            ("run_command", json!({"command": "id"})),
            (ANSWER, json!({})),
            ("find_hosts", json!({"tenant_id": id})),
            ("find_hosts", json!({"limit": 0})),
            ("find_hosts", json!({"limit": 200})),
            ("find_hosts", json!({"search": "a".repeat(101)})),
            ("find_hosts", json!("web")),
            (
                "host_metrics",
                json!({"host_id": "web-1; rm -rf /", "period": "1h"}),
            ),
        ] {
            assert!(Call::parse(name, &input).is_err(), "{name} {input}");
        }
    }

    #[test]
    fn no_tool_changes_anything() {
        for t in TOOLS {
            assert_eq!(t.risk, Risk::Read, "{}", t.name);
            assert!(t.audited, "{}", t.name);
            assert!(t.permission.code().ends_with(".read"), "{}", t.name);
        }
    }
}
