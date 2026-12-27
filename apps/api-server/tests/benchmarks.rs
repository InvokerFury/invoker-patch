//! CIS benchmark scans: from the request to the stored result.

mod common;

use axum::http::StatusCode;
use common::*;
use invoker_agent_protocol::benchmark::{
    BenchmarkProfile, Rule, RuleResult, RuleSeverity, ScanReport, ScannerStatus,
};
use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation, SignedJob};
use invoker_agent_protocol::{EnrollResponse, paths};
use serde_json::{Value, json};
use sqlx::PgPool;

fn rule(id: &str, section: &str, severity: RuleSeverity, result: RuleResult) -> Rule {
    Rule {
        id: id.into(),
        title: format!("Title of {id}"),
        section: Some(section.into()),
        severity,
        result,
    }
}

fn result(job: &SignedJob, scan: Option<ScanReport>) -> JobResult {
    JobResult {
        restarts: vec![],
        health: vec![],
        steps: vec![],
        job_id: job.job.id,
        outcome: JobOutcome::Succeeded,
        started_at: 1,
        finished_at: 2,
        exit_code: None,
        plan: None,
        transaction: vec![],
        reboot_required: false,
        output: String::new(),
        error: None,
        scan,
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_scan_is_requested_run_and_stored(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let port = h.start_listener().await;
    let tok = h.new_token(1).await;
    let (s, enrolled, key) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{enrolled}");
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    let (id, c) = (enrolled.agent_id, client(&enrolled, &key));
    let inventory = async |scanner: Option<ScannerStatus>| {
        let mut r = report(vec![pkg("bash", "5.1", "1.el9")], 'a');
        r.scanner = scanner;
        agent_post(&c, port, paths::INVENTORY, &r, &nonce())
            .await
            .expect("inventory")
            .error_for_status()
            .expect("accepted");
    };
    let scan = async || {
        let body = json!({"profile": "cis_level1_server", "agent_ids": [id]});
        let (s, r) = h
            .admin("POST", "/api/v1/benchmarks/scans", Some(body))
            .await;
        assert_eq!(s, StatusCode::OK, "{r}");
        r
    };
    let next = async || -> Option<SignedJob> {
        agent_post(&c, port, paths::JOBS_NEXT, &json!({}), &nonce())
            .await
            .expect("next")
            .json()
            .await
            .expect("job")
    };
    let finish = async |r: JobResult| {
        agent_post(&c, port, paths::JOB_RESULT, &r, &nonce())
            .await
            .expect("result")
            .status()
            .as_u16()
    };
    let host = async || -> Value {
        h.admin("GET", &format!("/api/v1/hosts/{id}/benchmark"), None)
            .await
            .1
    };

    // An older agent, then one without content: never sent a scan.
    inventory(None).await;
    assert_eq!(scan().await["not_ready"], 1);
    assert!(host().await["openscap"].is_null());
    inventory(Some(ScannerStatus {
        openscap: true,
        content: None,
    }))
    .await;
    assert_eq!(scan().await["not_ready"], 1);
    assert!(next().await.is_none());

    inventory(Some(ScannerStatus {
        openscap: true,
        content: Some("ssg-rl9-ds.xml".into()),
    }))
    .await;
    assert_eq!(scan().await["queued"], 1);
    assert_eq!(scan().await["busy"], 1);
    assert_eq!(host().await["scans"][0]["status"], "queued");
    let job = next().await.expect("scan");
    assert_eq!(
        job.job.operation,
        Operation::BenchmarkScan {
            profile: BenchmarkProfile::CisLevel1Server
        }
    );
    assert_eq!(host().await["scans"][0]["status"], "running");
    let mut found = ScanReport {
        profile: BenchmarkProfile::CisLevel1Server,
        benchmark: "Guide".into(),
        content_version: "0.1.80".into(),
        score: 62.5,
        not_applicable: 7,
        rules: vec![
            rule("ok", "1.1", RuleSeverity::High, RuleResult::Pass),
            rule("later", "5.10", RuleSeverity::Medium, RuleResult::Fail),
            rule("earlier", "5.9", RuleSeverity::Medium, RuleResult::Fail),
            rule("worst", "6.1", RuleSeverity::High, RuleResult::Fail),
            rule("by_hand", "2.1", RuleSeverity::Low, RuleResult::Unclear),
        ],
    };
    let mut bad = found.clone();
    bad.score = 200.0;
    assert_eq!(finish(result(&job, Some(bad))).await, 422);
    assert_eq!(finish(result(&job, Some(found.clone()))).await, 200);

    let r = host().await;
    let scan1 = &r["scans"][0];
    assert_eq!(
        (&scan1["status"], &scan1["score"]),
        (&json!("completed"), &json!(62.5))
    );
    assert_eq!(
        (&scan1["passed"], &scan1["failed"], &scan1["unclear"]),
        (&json!(1), &json!(3), &json!(1))
    );
    assert_eq!(scan1["requested_by"], "admin");
    let order: Vec<&str> = r["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter_map(|x| x["rule_id"].as_str())
        .collect();
    assert_eq!(order, ["worst", "earlier", "later", "by_hand", "ok"]);

    // The next scan replaces the rules, and its failure keeps them.
    assert_eq!(scan().await["queued"], 1);
    let job = next().await.expect("scan");
    found.rules.retain(|r| r.id != "worst");
    found.score = 80.0;
    assert_eq!(finish(result(&job, Some(found))).await, 200);
    assert_eq!(scan().await["queued"], 1);
    let job = next().await.expect("scan");
    let mut failed = result(&job, None);
    failed.outcome = JobOutcome::Failed;
    failed.error = Some("oscap failed".into());
    assert_eq!(finish(failed).await, 200);
    let r = host().await;
    assert_eq!(r["rules"].as_array().map(Vec::len), Some(4));
    assert_eq!(r["scans"][0]["error"], "oscap failed");

    let (_, list) = h
        .admin("GET", "/api/v1/benchmarks/hosts?status=scanned", None)
        .await;
    let row = &list["items"][0];
    assert_eq!(
        (&row["score"], &row["failed"], &row["failed_high"]),
        (&json!(80.0), &json!(2), &json!(0))
    );
    assert_eq!(row["last_error"], "oscap failed");
    let (_, other) = h
        .admin(
            "GET",
            "/api/v1/benchmarks/hosts?profile=cis_level2_server&status=scanned",
            None,
        )
        .await;
    assert_eq!(other["total"], 0);
    let (_, rules) = h.admin("GET", "/api/v1/benchmarks/rules", None).await;
    assert_eq!(
        (&rules["total"], &rules["items"][0]["hosts"]),
        (&json!(2), &json!(1))
    );
    let (_, sum) = h.admin("GET", "/api/v1/benchmarks/summary", None).await;
    assert_eq!(
        (
            &sum["hosts_ready"],
            &sum["hosts_scanned"],
            &sum["average_score"]
        ),
        (&json!(1), &json!(1), &json!(80.0))
    );
    let (s, csv) = h
        .admin("GET", "/api/v1/reports/benchmark?format=csv", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{csv}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn requests_and_the_schedule_are_checked(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for body in [
        json!({"profile": "cis_level9_server"}),
        json!({"profile": "--remediate"}),
        json!({"profile": "cis_level1_server", "agent_ids": []}),
    ] {
        let (s, r) = h
            .admin("POST", "/api/v1/benchmarks/scans", Some(body))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    }
    let set = async |schedule: Value| {
        h.admin(
            "PUT",
            "/api/v1/benchmarks/schedule",
            Some(json!({ "schedule": schedule })),
        )
        .await
        .0
    };
    let current =
        async || h.admin("GET", "/api/v1/benchmarks/summary", None).await.1["schedule"].clone();
    assert!(current().await.is_null());
    let weekly = json!({"profile": "cis_level1_server", "interval_days": 7});
    assert_eq!(set(weekly.clone()).await, StatusCode::NO_CONTENT);
    assert_eq!(current().await, weekly);
    for bad in [
        json!({"profile": "cis_level1_server", "interval_days": 0}),
        json!({"profile": "x", "interval_days": 7}),
    ] {
        assert_eq!(set(bad).await, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(set(Value::Null).await, StatusCode::NO_CONTENT);
    assert!(current().await.is_null());
}
