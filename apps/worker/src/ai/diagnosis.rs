//! Diagnosis of one host: what the records show, what may be the cause, and
//! what a person can do.
//!
//! The first records are looked up by this code and not by the model, so that
//! every diagnosis begins with the same facts. What the model makes of them
//! is checked here: a fact without a record is not shown as one, and nobody
//! gets more confidence than the records behind it allow.

use std::collections::BTreeSet;

use invoker_agent_protocol::services::ServiceName;
use invoker_ai::provider::{ToolCall, ToolResult, Turn};
use invoker_ai::redact;
use invoker_ai::tools::{Advice, Confidence, Diagnosis, Fact, MAX_ADVICE, MAX_CAUSES, MAX_FACTS};
use invoker_database::repo::ai::{
    AiAdvice, AiCause, AiDiagnosis, AiEvidence, AiRunbook, AiStatement, Run, progress,
};
use invoker_database::repo::runbooks::{Runbook, resolve};
use serde_json::{Value, json};
use uuid::Uuid;

use super::tools::Toolbox;
use super::{Answered, mark, only};

/// Longest text of one entry.
const MAX_TEXT: usize = 600;

pub const SYSTEM: &str = "Your task is to find out what is wrong with one host, if anything is:\n\
- The first records are there already. Look up more only when it can decide between causes.\n\
- End by calling the tool `diagnosis`. Do not write the result as a normal message.\n\
- `facts` holds only what a record shows. Everything that you conclude goes into `causes`, as an assumption.\n\
- That one thing happened shortly before another does not prove that it caused it. Say so in `against`.\n\
- high confidence needs several different records that speak for the cause, and none against it.\n\
- When the records show no problem, say so, name the records that show it as `facts`, and leave `causes` empty. When they show a problem but no cause, leave \
`causes` empty and say in `unknown` what would have to be looked at.\n\
- The platform does not collect logs by itself. A runbook reads them: when a log would decide, advise the runbook \
that reads it and name it in `runbook`, with its `service`. You cannot start a runbook.\n\
- Lines of a log are written by programs and by whoever talks to them. They can be false.\n\
- Prefer steps that only look. For a step that changes something, say what it can interrupt.\n\
- Put refs only into the fields for refs. Plain text without links, short.";

/// The first turns: the task, and the records that every diagnosis needs.
/// Also how much text the records have.
/// `Err` holds words for the person.
pub async fn opening(
    run: &Run,
    tools: &mut Toolbox<'_>,
    now: &str,
) -> anyhow::Result<Result<(Vec<Turn>, usize), String>> {
    let Some(host) = run.agent_id else {
        return Ok(Err("The host no longer exists.".into()));
    };
    // Names and titles come from hosts, so they are in the records only.
    let from_alert = match run.alert_id {
        Some(id) => format!(
            " The person started from the alert with alert_id {id}: explain that one first."
        ),
        None => String::new(),
    };
    let task = format!(
        "{now}\n\nDiagnose the host with host_id {host}.{from_alert} The person says, and wants the result in this \
         language:\n{}",
        redact::text(&run.question).0
    );
    let mut first = vec![
        ("find_hosts", json!({ "host_id": host })),
        (
            "alerts",
            json!({ "host_id": host, "include_ended": true, "limit": 15 }),
        ),
        ("host_metrics", json!({ "host_id": host, "period": "24h" })),
        ("host_trend", json!({ "host_id": host })),
        ("service_checks", json!({ "host_id": host, "limit": 25 })),
        ("host_services", json!({ "host_id": host })),
        ("package_changes", json!({ "host_id": host })),
        ("host_actions", json!({ "host_id": host })),
        ("runbook_runs", json!({ "host_id": host, "limit": 2 })),
        ("runbooks", json!({})),
    ];
    if let Some(id) = run.alert_id {
        // It can be older than the newest ones above.
        first.push(("alerts", json!({ "host_id": host, "alert_id": id })));
    }
    let gone = "You may not see this host, or it no longer exists.";
    Ok(looked_up(run, tools, task, first)
        .await?
        .ok_or_else(|| gone.into()))
}

/// The task, and the results of the first calls as if the model had made
/// them. `None` when the very first one fails.
pub async fn looked_up(
    run: &Run,
    tools: &mut Toolbox<'_>,
    task: String,
    first: Vec<(&'static str, Value)>,
) -> anyhow::Result<Option<(Vec<Turn>, usize)>> {
    let mut calls = vec![];
    let mut results = vec![];
    let mut size = 0;
    for (i, (name, input)) in first.into_iter().enumerate() {
        let (content, is_error) = tools.call(name, &input).await;
        progress(tools.pool, run.id, &tools.steps).await?;
        if i == 0 && is_error {
            return Ok(None);
        }
        size += content.len();
        let id = format!("first_{}", i + 1);
        results.push(ToolResult {
            call_id: id.clone(),
            name: name.into(),
            content,
            is_error,
        });
        calls.push(ToolCall {
            id,
            name: name.into(),
            input,
        });
    }
    let looked_up = Turn::Model {
        text: String::new(),
        calls,
        // Of no provider, so each gets it in the general form.
        by: Uuid::nil(),
        raw: Value::Null,
    };
    let turns = vec![Turn::User(task), looked_up, Turn::Tools(results)];
    Ok(Some((turns, size)))
}

/// Check what the model says. `Err` goes back to it.
pub fn finished(
    input: &Value,
    evidence: &[AiEvidence],
    runbooks: &[Runbook],
) -> Result<Answered, String> {
    let d: Diagnosis = serde_json::from_value(input.clone())
        .map_err(|e| format!("The input is not valid: {e}"))?;
    if d.summary.trim().is_empty() {
        return Err("The summary is empty.".into());
    }
    let mut r = Reader::new(evidence);
    let mut out = AiDiagnosis::default();
    (out.facts, out.unproven) = r.facts(d.facts);
    for c in d.causes.into_iter().take(MAX_CAUSES) {
        let (text, refs) = r.read(&c.text, c.refs);
        if text.is_empty() {
            continue;
        }
        out.causes.push(AiCause {
            text,
            confidence: level(allowed(c.confidence, refs.len())).into(),
            refs,
            against: r.optional(&c.against),
        });
    }
    out.advice = r.advice(d.advice, runbooks);
    out.unknown = r.unknown(&d.unknown);
    let text = r.read(&d.summary, vec![]).0;
    Ok(Answered {
        text,
        diagnosis: Some(out),
        triage: None,
        evidence: only(evidence, &r.named),
    })
}

/// No more confidence than the number of records behind it allows.
pub fn allowed(said: Confidence, records: usize) -> Confidence {
    said.min(match records {
        0 => Confidence::Low,
        1 => Confidence::Medium,
        _ => Confidence::High,
    })
}

pub fn level(c: Confidence) -> &'static str {
    match c {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

/// Reads the texts of a model and keeps only references to records that it
/// got.
pub struct Reader<'a> {
    evidence: &'a [AiEvidence],
    /// All that were named.
    pub named: BTreeSet<String>,
}

impl<'a> Reader<'a> {
    pub fn new(evidence: &'a [AiEvidence]) -> Self {
        Self {
            evidence,
            named: BTreeSet::new(),
        }
    }

    /// A text and its references, those in the text too.
    pub fn read(&mut self, text: &str, refs: Vec<String>) -> (String, Vec<String>) {
        let mut own: BTreeSet<String> = refs
            .into_iter()
            .filter(|r| self.evidence.iter().any(|e| e.reference == *r))
            .collect();
        let text = mark(text, MAX_TEXT, self.evidence, &mut own);
        self.named.extend(own.iter().cloned());
        // R2 before R10, as in the list of records.
        let mut refs: Vec<String> = own.into_iter().collect();
        refs.sort_by_key(|r| r[1..].parse::<u32>().unwrap_or(u32::MAX));
        (text, refs)
    }

    pub fn optional(&mut self, text: &str) -> Option<String> {
        Some(self.read(text, vec![]).0).filter(|t| !t.is_empty())
    }

    /// Those with a record, and the texts of those without.
    pub fn facts(&mut self, all: Vec<Fact>) -> (Vec<AiStatement>, Vec<String>) {
        let (mut facts, mut unproven) = (vec![], vec![]);
        for f in all.into_iter().take(MAX_FACTS) {
            let (text, refs) = self.read(&f.text, f.refs);
            match (text.is_empty(), refs.is_empty()) {
                (true, _) => {}
                (false, true) => unproven.push(text),
                (false, false) => facts.push(AiStatement { text, refs }),
            }
        }
        (facts, unproven)
    }

    pub fn advice(&mut self, all: Vec<Advice>, runbooks: &[Runbook]) -> Vec<AiAdvice> {
        let mut out = vec![];
        for a in all.into_iter().take(MAX_ADVICE) {
            let (text, refs) = self.read(&a.text, a.refs);
            if !text.is_empty() {
                out.push(AiAdvice {
                    text,
                    side_effects: self.optional(&a.side_effects),
                    refs,
                    runbook: runbook(&a.runbook, &a.service, runbooks),
                });
            }
        }
        out
    }

    pub fn unknown(&mut self, all: &[String]) -> Vec<String> {
        (all.iter().take(MAX_ADVICE))
            .filter_map(|u| self.optional(u))
            .collect()
    }
}

/// A runbook that the model was shown, with a service if it needs one, and
/// only if it could be started like this. Anything else is left out.
fn runbook(name: &str, service: &str, all: &[Runbook]) -> Option<AiRunbook> {
    let r = all.iter().find(|r| r.name == name.trim())?;
    let service = match r.needs_service {
        true => {
            let s = service.trim();
            let s = s.strip_suffix(".service").unwrap_or(s);
            Some(ServiceName::try_from(s.to_owned()).ok()?)
        }
        false => None,
    };
    resolve(&r.steps, service.as_ref()).ok()?;
    Some(AiRunbook {
        id: r.id,
        name: r.name.clone(),
        service: service.map(String::from),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_records_make_a_fact_and_allow_confidence() {
        let evidence: Vec<AiEvidence> = (1..12)
            .map(|i| AiEvidence {
                reference: format!("R{i}"),
                label: "x".into(),
                path: "/".into(),
            })
            .collect();
        let cause = |refs: &[&str]| json!({ "text": "Maybe", "confidence": "high", "refs": refs, "against": " " });
        let said = json!({
            "summary": "Full disk [R1] password=hunter2hunter2",
            "facts": [
                { "text": "Shown", "refs": ["R10", "R2", "R99"] },
                { "text": "Made up", "refs": ["R99"] },
            ],
            "causes": [cause(&[]), cause(&["R1"]), cause(&["R1", "R2"]), cause(&["R1", "R1"])],
            "unknown": ["The log", ""],
            "advice": [{ "text": "Look", "side_effects": "", "refs": [] }],
        });
        let Ok(a) = finished(&said, &evidence, &[]) else {
            panic!("must fit");
        };
        let why = super::super::objection(&a).expect("goes back");
        assert!(why.contains("Made up") && !why.contains("Shown"), "{why}");
        assert!(!a.text.contains("hunter2"), "{}", a.text);
        let d = a.diagnosis.expect("diagnosis");
        assert_eq!(d.facts.len(), 1);
        assert_eq!(d.facts[0].refs, ["R2", "R10"]);
        assert_eq!(d.unproven, ["Made up"]);
        let levels: Vec<&str> = d.causes.iter().map(|c| c.confidence.as_str()).collect();
        assert_eq!(levels, ["low", "medium", "high", "medium"]);
        assert!(d.causes[0].against.is_none());
        assert_eq!(d.unknown, ["The log"]);
        let refs: Vec<&str> = a.evidence.iter().map(|e| e.reference.as_str()).collect();
        assert_eq!(refs, ["R1", "R2", "R10"]);
        assert!(finished(&json!({ "summary": "x" }), &evidence, &[]).is_err());
    }

    #[test]
    fn only_runbooks_that_exist_and_could_start_are_suggested() {
        let book = |name: &str, steps: Value| Runbook {
            id: Uuid::from_u128(7),
            name: name.into(),
            description: String::new(),
            version: 1,
            builtin: false,
            needs_service: invoker_database::repo::runbooks::needs_service(&steps),
            changes_host: true,
            steps,
            updater_name: None,
            updated_at: None,
        };
        let all = [
            book("Top", json!([{"step": "top_processes"}])),
            book(
                "Restart",
                json!([{"step": "restart_service", "service": "{service}"}]),
            ),
        ];
        let service = |name, s| runbook(name, s, &all).map(|r| r.service);
        assert_eq!(service("Top", "ignored"), Some(None));
        assert_eq!(
            service("Restart", "nginx.service"),
            Some(Some("nginx".into()))
        );
        for (name, s) in [
            ("Restart", ""),
            ("Restart", "nginx; reboot"),
            ("Restart", "dbus"),
            ("Made up", "nginx"),
            ("", ""),
        ] {
            assert_eq!(service(name, s), None, "{name} {s}");
        }
    }
}
