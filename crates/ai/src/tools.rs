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
/// How far a tool looks back.
pub const MAX_DAYS: u8 = 30;
pub const DEFAULT_DAYS: u8 = 7;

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

fn days() -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": MAX_DAYS, "description": "7 when left out" })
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
                    "host_id": { "type": "string", "description": "Only this host" },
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
                    "alert_id": { "type": "integer", "description": "Only this alert, also if it has ended" },
                    "limit": limit(),
                }),
                &[],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("alert_id", "integer"),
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
    reads(
        "host_trend",
        "Compares the last hour of one host with what is usual for it at this time of day in the 14 days before, and \
         says when its filesystems will be full. The comparison and the forecast are calculated by the platform: use \
         them as they are. `unknown` means that there is too little history.",
        Permission::MetricsRead,
        || object(json!({ "host_id": host_id() }), &["host_id"]),
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("last_hour_samples", "integer"),
                ("days_compared", "integer"),
                ("figures", "array"),
                ("filesystems", "array"),
                ("filesystems_total", "integer"),
            ])
        },
    ),
    reads(
        "host_services",
        "Services (systemd) and Docker containers of one host that have a problem: failed, restarting again and again, \
         unhealthy, or still running files that an update replaced. Also containers that are stopped, which can be on \
         purpose, and how many run. A list holds at most 25 entries, its total counts all. With a `docker_error` \
         nothing is known about the containers.",
        Permission::InventoryRead,
        || object(json!({ "host_id": host_id() }), &["host_id"]),
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("services_reported_at", "string"),
                ("services_running", "integer"),
                ("services_failed", "array"),
                ("services_failed_total", "integer"),
                ("services_with_old_files", "array"),
                ("services_with_old_files_total", "integer"),
                ("docker_reported_at", "string"),
                ("docker_error", "string"),
                ("containers_running", "integer"),
                ("containers_with_problems", "array"),
                ("containers_with_problems_total", "integer"),
                ("containers_stopped", "array"),
                ("containers_stopped_total", "integer"),
            ])
        },
    ),
    reads(
        "package_changes",
        "Packages that were installed, updated or removed on one host in the last days, by the time at which the agent \
         noticed it. The change itself can be earlier.",
        Permission::InventoryRead,
        || {
            object(
                json!({ "host_id": host_id(), "days": days() }),
                &["host_id"],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("since", "string"),
                ("changes", "integer"),
                ("newest", "array"),
            ])
        },
    ),
    reads(
        "host_actions",
        "What people did to one host through the platform in the last days: patch jobs with their result and the \
         reboot after them, and restarts of services.",
        Permission::PatchesRead,
        || {
            object(
                json!({ "host_id": host_id(), "days": days() }),
                &["host_id"],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("since", "string"),
                ("patch_jobs", "array"),
                ("service_restarts", "array"),
            ])
        },
    ),
    reads(
        "runbooks",
        "The runbooks that a person can run on a host: name, what it does, whether it needs a service, and whether it \
         changes the host (then another person must approve it). You cannot run one.",
        Permission::RunbooksRead,
        || object(json!({}), &[]),
        || {
            record(&[
                ("ref", "string"),
                ("runbooks", "array"),
                ("runbooks_total", "integer"),
            ])
        },
    ),
    reads(
        "runbook_runs",
        "The newest runs of runbooks on one host. Each step has its result, and the end of what it printed, such as \
         lines of a service log, if the customer lets you read that (`output_shared`).",
        Permission::RunbooksRead,
        || {
            object(
                json!({ "host_id": host_id(), "limit": limit() }),
                &["host_id"],
            )
        },
        || {
            record(&[
                ("ref", "string"),
                ("hostname", "string"),
                ("runbook", "string"),
                ("state", "string"),
                ("requested_at", "string"),
                ("finished_at", "string"),
                ("error", "string"),
                ("output_shared", "boolean"),
                ("steps", "array"),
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

/// The model ends a diagnosis with this tool. Facts, assumptions and advice
/// are apart, so that the page can show which is which.
pub const DIAGNOSIS: &str = "diagnosis";
pub const DIAGNOSIS_DESCRIPTION: &str = "Give the diagnosis. Call it exactly once, alone, when you have looked up what you need. \
     All texts are plain text in the language that was asked for.";
pub const MAX_FACTS: usize = 12;
pub const MAX_CAUSES: usize = 5;
pub const MAX_ADVICE: usize = 8;

pub fn diagnosis_schema() -> Value {
    let refs =
        |what: &str| json!({ "type": "array", "items": { "type": "string" }, "description": what });
    let list =
        |items: Value, what: &str| json!({ "type": "array", "items": items, "description": what });
    let text = |what: &str| json!({ "type": "string", "description": what });
    object(
        json!({
            "summary": text("One to three sentences: is there a problem, which one, and since when"),
            "facts": list(
                object(
                    json!({
                        "text": text("One statement that the records show, with its time and figures"),
                        "refs": refs("The refs of the records that show it, like R3. At least one"),
                    }),
                    &["text", "refs"],
                ),
                "What the records show. No conclusions here",
            ),
            "causes": list(
                object(
                    json!({
                        "text": text("A possible cause, as an assumption"),
                        "confidence": { "type": "string", "enum": ["low", "medium", "high"] },
                        "refs": refs("Refs of the records that speak for it"),
                        "against": text("What speaks against it, or what would have to be true. Empty if nothing"),
                    }),
                    &["text", "confidence", "refs", "against"],
                ),
                "Possible causes, the most likely first. Empty when there is no problem, or when the records do not point to a cause",
            ),
            "unknown": list(
                json!({ "type": "string" }),
                "What could not be found out and would decide between the causes, such as the log of a service",
            ),
            "advice": list(
                object(
                    json!({
                        "text": text("One step for a person, the first one to do first. Prefer steps that only look"),
                        "side_effects": text("What this step can break or interrupt. Empty if it only looks"),
                        "refs": refs("Refs of the records that are the reason for it"),
                        "runbook": text("The exact name of a runbook from the tool `runbooks` that does this step. Empty if none does"),
                        "service": text("The service that the runbook needs, without .service. Empty if it needs none"),
                    }),
                    &["text", "side_effects", "refs", "runbook", "service"],
                ),
                "What a person could do next",
            ),
        }),
        &["summary", "facts", "causes", "unknown", "advice"],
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
    pub host_id: Option<Uuid>,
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
    /// One alert, ended or not.
    pub alert_id: Option<i64>,
    pub limit: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostVulnerabilities {
    pub host_id: Uuid,
    pub known_exploited: Option<bool>,
    pub limit: Option<u8>,
}

/// Input of the tools that need only a host.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneHost {
    pub host_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLimit {
    pub host_id: Uuid,
    pub limit: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoInput {}

/// Input of the tools that look back over some days.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDays {
    pub host_id: Uuid,
    pub days: Option<u8>,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub text: String,
    pub refs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cause {
    pub text: String,
    pub confidence: Confidence,
    pub refs: Vec<String>,
    pub against: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advice {
    pub text: String,
    pub side_effects: String,
    pub refs: Vec<String>,
    #[serde(default)]
    pub runbook: String,
    #[serde(default)]
    pub service: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnosis {
    pub summary: String,
    pub facts: Vec<Fact>,
    pub causes: Vec<Cause>,
    pub unknown: Vec<String>,
    pub advice: Vec<Advice>,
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
    HostTrend(OneHost),
    HostServices(OneHost),
    PackageChanges(HostDays),
    HostActions(HostDays),
    Runbooks,
    RunbookRuns(HostLimit),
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
            "host_trend" => Self::HostTrend(typed(input)?),
            "host_services" => Self::HostServices(typed(input)?),
            "package_changes" => Self::PackageChanges(typed(input)?),
            "host_actions" => Self::HostActions(typed(input)?),
            "runbooks" => {
                typed::<NoInput>(input)?;
                Self::Runbooks
            }
            "runbook_runs" => Self::RunbookRuns(typed(input)?),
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
        if input["days"]
            .as_u64()
            .is_some_and(|n| n == 0 || n > u64::from(MAX_DAYS))
        {
            return Err(format!("days must be 1 to {MAX_DAYS}"));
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
            ("package_changes", json!({"host_id": id, "days": 0})),
            ("host_actions", json!({"host_id": id, "days": 31})),
            (DIAGNOSIS, json!({})),
            ("runbooks", json!({"run": "Recover a service"})),
            (
                "host_metrics",
                json!({"host_id": "web-1; rm -rf /", "period": "1h"}),
            ),
        ] {
            assert!(Call::parse(name, &input).is_err(), "{name} {input}");
        }
    }

    #[test]
    fn a_diagnosis_has_the_form_of_its_schema() {
        fn fill(s: &Value) -> Value {
            match s["type"].as_str() {
                Some("object") => {
                    let p = s["properties"].as_object().expect("properties");
                    assert_eq!(s["required"].as_array().map(Vec::len), Some(p.len()));
                    p.iter().map(|(k, v)| (k.clone(), fill(v))).collect()
                }
                Some("array") => json!([fill(&s["items"])]),
                _ => s["enum"].get(0).cloned().unwrap_or(json!("x")),
            }
        }
        let full = fill(&diagnosis_schema());
        let d: Diagnosis = serde_json::from_value(full).expect("fits");
        assert_eq!((d.facts.len(), d.causes.len(), d.advice.len()), (1, 1, 1));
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
