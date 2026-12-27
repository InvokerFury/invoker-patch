//! Patch job lifecycle over the API and the agent's mTLS channel: plan
//! (signed dry-run delivery and result), separate approval, start, cancel,
//! re-plan, and maintenance windows.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use http_body_util::BodyExt;
use invoker_agent_protocol::jobs::{
    self, ChangeAction, JobOutcome, JobResult, Operation, PackageChange, PackageSelection, Plan,
    SignedJob,
};
use invoker_agent_protocol::{EnrollResponse, paths};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const APPROVER_PW: &str = "Sign-Off-Battery-Staple-77";

struct Host {
    c: reqwest::Client,
    port: u16,
    id: Uuid,
    key: ed25519_dalek::VerifyingKey,
}

async fn enrolled_host(h: &Harness) -> Host {
    let tok = h.new_token(1).await;
    let (s, enrolled, key_pem) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{enrolled}");
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    let port = h.start_listener().await;
    let c = client(&enrolled, &key_pem);
    let r = report(vec![pkg("openssl", "3.0.7", "24.el9")], 'a');
    let resp = agent_post(&c, port, paths::INVENTORY, &r, &nonce())
        .await
        .expect("inventory");
    assert_eq!(resp.status(), 200);
    let raw = STANDARD
        .decode(enrolled.config.job_signing_key.as_deref().expect("job key"))
        .expect("b64");
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&raw.try_into().expect("32 bytes")).expect("key");
    Host {
        c,
        port,
        id: enrolled.agent_id,
        key,
    }
}

impl Host {
    async fn post(&self, path: &str, body: &impl serde::Serialize) -> reqwest::Response {
        agent_post(&self.c, self.port, path, body, &nonce())
            .await
            .expect("agent request")
    }

    async fn next_job(&self) -> Option<SignedJob> {
        let resp = self.post(paths::JOBS_NEXT, &json!({})).await;
        assert_eq!(resp.status(), 200);
        resp.json().await.expect("json")
    }

    async fn jobs_pending(&self) -> bool {
        let hb: Value = self
            .post(paths::HEARTBEAT, &heartbeat())
            .await
            .json()
            .await
            .expect("json");
        hb["jobs_pending"].as_bool().expect("jobs_pending")
    }
}

fn upgrade(name: &str, from: &str, to: &str) -> PackageChange {
    PackageChange {
        action: ChangeAction::Upgrade,
        name: name.into(),
        arch: "x86_64".into(),
        from: Some(from.into()),
        to: Some(to.into()),
    }
}

fn result(job_id: Uuid, outcome: JobOutcome, plan: Option<Plan>) -> JobResult {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    JobResult {
        restarts: vec![],
        health: vec![],
        steps: vec![],
        job_id,
        outcome,
        started_at: now,
        finished_at: now,
        exit_code: Some(0),
        plan,
        transaction: vec![],
        reboot_required: false,
        output: "simulated".into(),
        error: None,
        scan: None,
    }
}

async fn create_job(h: &Harness, body: Value, key: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/v1/patch-jobs")
        .header(header::COOKIE, &h.cookie)
        .header("x-csrf-token", &h.csrf)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(k) = key {
        req = req.header("idempotency-key", k);
    }
    let resp = h
        .app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).expect("req"))
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn as_user(
    h: &Harness,
    auth: &(String, String),
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    json_req(&h.app, method, uri, body, Some((&auth.0, &auth.1))).await
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn plan_approve_start_cancel(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let host = enrolled_host(&h).await;
    assert!(!host.jobs_pending().await);

    // Maintenance window: Saturday 22:00 local (UTC+7) for 4 hours.
    let (s, win) = h
        .admin(
            "POST",
            "/api/v1/maintenance-windows",
            Some(
                json!({"name": "Saturday night", "days_of_week": [6], "start_time": "22:00",
                        "duration_minutes": 240, "utc_offset_minutes": 420}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{win}");
    let win_id = win["id"].as_str().expect("id").to_owned();
    let (s, _) = h
        .admin(
            "POST",
            "/api/v1/maintenance-windows",
            Some(
                json!({"name": "bad", "days_of_week": [8], "start_time": "22:00",
                        "duration_minutes": 240}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let body = json!({
        "name": "Security updates",
        "agent_ids": [host.id],
        "selection": {"kind": "security"},
        "maintenance_window_id": win_id,
    });
    let (s, created) = create_job(&h, body.clone(), Some("req-1")).await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let job_id = created["id"].as_str().expect("id").to_owned();
    // Same idempotency key: the same job, not a second one.
    let (s, again) = create_job(&h, body, Some("req-1")).await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert_eq!(again["id"], created["id"]);
    assert_eq!(again["existing"], true);

    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{job_id}"), None)
        .await;
    assert_eq!(job["status"], "planning", "{job}");
    assert_eq!(job["target_count"], 1);
    assert_eq!(job["targets"][0]["status"], "planning");
    // The list is searched by name or ID; `%` is a literal, not a wildcard.
    for (term, hits) in [
        ("SECURITY", 1),
        (&job_id[..8], 1),
        ("kernel", 0),
        ("%25", 0),
    ] {
        let (_, found) = h
            .admin("GET", &format!("/api/v1/patch-jobs?search={term}"), None)
            .await;
        assert_eq!(found["total"], hits, "{term}: {found}");
    }

    // The host collects a signed dry-run.
    assert!(host.jobs_pending().await);
    let signed = host.next_job().await.expect("dry-run job");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    jobs::verify(&signed, &host.key, host.id, now).expect("valid signature");
    assert_eq!(
        signed.job.operation,
        Operation::DryRun {
            selection: PackageSelection::SecurityOnly
        }
    );
    // A tampered job no longer verifies.
    let mut forged = signed.clone();
    forged.job.operation = Operation::Reboot { delay_secs: 0 };
    assert!(jobs::verify(&forged, &host.key, host.id, now).is_err());
    assert!(host.next_job().await.is_none(), "delivered only once");

    let plan = Plan::new(vec![upgrade("openssl", "3.0.7-24.el9", "3.0.7-27.el9")]);
    let digest = plan.digest.clone();
    let resp = host
        .post(
            paths::JOB_RESULT,
            &result(signed.job.id, JobOutcome::Succeeded, Some(plan.clone())),
        )
        .await;
    assert_eq!(resp.status(), 200);
    // A second report of the same job is refused, so the agent drops it.
    let resp = host
        .post(
            paths::JOB_RESULT,
            &result(signed.job.id, JobOutcome::Succeeded, Some(plan)),
        )
        .await;
    assert_eq!(resp.status(), 409);
    // So is a result for a job that was never issued.
    let resp = host
        .post(
            paths::JOB_RESULT,
            &result(Uuid::new_v4(), JobOutcome::Succeeded, None),
        )
        .await;
    assert_eq!(resp.status(), 409);

    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{job_id}"), None)
        .await;
    assert_eq!(job["status"], "awaiting_approval", "{job}");
    let target = &job["targets"][0];
    assert_eq!(target["status"], "planned");
    assert_eq!(target["plan_changes"], 1);
    assert_eq!(target["plan_digest"], digest.as_str());
    let (s, detail) = h
        .admin(
            "GET",
            &format!("/api/v1/patch-jobs/{job_id}/targets/{}", target["id"]),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{detail}");
    assert_eq!(detail["plan"]["changes"][0]["name"], "openssl");

    // The creator cannot approve their own job.
    let (s, err) = h
        .admin(
            "POST",
            &format!("/api/v1/patch-jobs/{job_id}/approve"),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{err}");
    // Starting before approval is refused.
    let (s, _) = h
        .admin("POST", &format!("/api/v1/patch-jobs/{job_id}/start"), None)
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    invoker_api::bootstrap::create_admin(&pool, &h.state.cfg, "approver", None, APPROVER_PW)
        .await
        .expect("approver");
    let approver = login(&h.app, "approver", APPROVER_PW).await;
    let (s, err) = as_user(
        &h,
        &approver,
        "POST",
        &format!("/api/v1/patch-jobs/{job_id}/approve"),
        Some(json!({"comment": "CAB-1234"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let (s, _) = as_user(
        &h,
        &approver,
        "POST",
        &format!("/api/v1/patch-jobs/{job_id}/reject"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "already decided");

    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{job_id}"), None)
        .await;
    assert_eq!(job["status"], "approved");
    assert_eq!(job["approved_by_name"], "approver");
    assert_eq!(job["approvals"][0]["comment"], "CAB-1234");
    assert_eq!(
        job["approvals"][0]["plan_digests"][host.id.to_string()],
        digest.as_str()
    );

    // The window is in use: deleting it is refused.
    let (s, _) = h
        .admin(
            "DELETE",
            &format!("/api/v1/maintenance-windows/{win_id}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, err) = h
        .admin("POST", &format!("/api/v1/patch-jobs/{job_id}/start"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{job_id}"), None)
        .await;
    assert_eq!(job["status"], "running", "{job}");
    // Hosts wait as planned until the worker dispatches their batch.
    assert_eq!(job["targets"][0]["status"], "planned");
    assert_eq!(job["targets"][0]["batch"], 0, "first host is the canary");

    let (s, _) = h
        .admin("POST", &format!("/api/v1/patch-jobs/{job_id}/cancel"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{job_id}"), None)
        .await;
    assert_eq!(job["status"], "cancelled", "{job}");
    assert_eq!(job["targets"][0]["status"], "cancelled");
    assert!(!host.jobs_pending().await);

    let (s, _) = h
        .admin("POST", &format!("/api/v1/patch-jobs/{job_id}/cancel"), None)
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (_, logs) = h
        .admin("GET", "/api/v1/audit-logs?action=patch_job.approve", None)
        .await;
    assert_eq!(logs["total"], 1, "{logs}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn reboot_removals_and_replan(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let host = enrolled_host(&h).await;
    invoker_api::bootstrap::create_admin(&pool, &h.state.cfg, "approver", None, APPROVER_PW)
        .await
        .expect("approver");
    let approver = login(&h.app, "approver", APPROVER_PW).await;

    // Bad selections are refused before anything is queued.
    for sel in [
        json!({"kind": "cves", "ids": ["not-a-cve"]}),
        json!({"kind": "packages", "names": ["bash; rm -rf /"]}),
        json!({"kind": "packages", "names": []}),
    ] {
        let (s, v) = create_job(
            &h,
            json!({"name": "x", "agent_ids": [host.id], "selection": sel}),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    }
    let (s, v) = create_job(
        &h,
        json!({"name": "x", "agent_ids": [Uuid::new_v4()], "selection": {"kind": "all"}}),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    let (s, created) = create_job(
        &h,
        json!({"name": "Kernel", "agent_ids": [host.id],
               "selection": {"kind": "packages", "names": ["kernel"]}, "reboot": "if_required"}),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let job_id = created["id"].as_str().expect("id").to_owned();
    let signed = host.next_job().await.expect("dry-run");
    let mut removal = upgrade("kernel-old", "5.14.0-1", "5.14.0-1");
    removal.action = ChangeAction::Remove;
    removal.to = None;
    let plan = Plan::new(vec![upgrade("kernel", "5.14.0-1", "5.14.0-2"), removal]);
    let resp = host
        .post(
            paths::JOB_RESULT,
            &result(signed.job.id, JobOutcome::Succeeded, Some(plan)),
        )
        .await;
    assert_eq!(resp.status(), 200);

    let approve_uri = format!("/api/v1/patch-jobs/{job_id}/approve");
    let approve = |body: Value| as_user(&h, &approver, "POST", &approve_uri, Some(body));
    // The plan removes a package, but the job did not allow removals.
    let (s, err) = approve(json!({"authorize_reboot": true})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{err}");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("remov"),
        "{err}"
    );

    // Re-plan: the host now reports a plan without the removal.
    let (s, _) = h
        .admin("POST", &format!("/api/v1/patch-jobs/{job_id}/replan"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let signed = host.next_job().await.expect("second dry-run");
    let plan = Plan::new(vec![upgrade("kernel", "5.14.0-1", "5.14.0-2")]);
    host.post(
        paths::JOB_RESULT,
        &result(signed.job.id, JobOutcome::Succeeded, Some(plan)),
    )
    .await;

    // A reboot-capable job needs the reboot ticked explicitly.
    let (s, err) = approve(json!({})).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    let (s, err) = approve(json!({"authorize_reboot": true})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{job_id}"), None)
        .await;
    assert_eq!(job["reboot_authorized_by_name"], "approver", "{job}");
    // The approver saw what could be undone: partial at best, kernels kept.
    assert_eq!(job["rollback"]["feasibility"], "partial");
    let notes = job["rollback"]["notes"].to_string();
    assert!(
        notes.contains("dnf history undo") && notes.contains("Kernels"),
        "{notes}"
    );

    // A failed dry-run marks the host as not plannable.
    let (s, created) = create_job(
        &h,
        json!({"name": "All", "agent_ids": [host.id], "selection": {"kind": "all"}}),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let signed = host.next_job().await.expect("dry-run");
    let mut failed = result(signed.job.id, JobOutcome::Failed, None);
    failed.error = Some("dnf: repository unreachable".into());
    host.post(paths::JOB_RESULT, &failed).await;
    let (_, job) = h
        .admin(
            "GET",
            &format!("/api/v1/patch-jobs/{}", created["id"].as_str().expect("id")),
            None,
        )
        .await;
    assert_eq!(job["targets"][0]["status"], "plan_failed", "{job}");
    assert_eq!(job["targets"][0]["error"], "dnf: repository unreachable");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn install_remove_and_retry(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let host = enrolled_host(&h).await;
    let body = |sel: Value, removals: bool| {
        json!({"name": "Tools", "agent_ids": [host.id], "selection": sel,
               "allow_removals": removals, "max_failures": 3})
    };
    // Removing packages is refused unless the job says so.
    let remove = json!({"kind": "remove", "names": ["telnet"]});
    let (s, v) = create_job(&h, body(remove.clone(), false), None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (s, v) = create_job(&h, body(remove, true), None).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().expect("id").to_owned();
    let signed = host.next_job().await.expect("dry-run");
    let Operation::DryRun {
        selection: PackageSelection::Remove { names },
    } = &signed.job.operation
    else {
        panic!("{:?}", signed.job.operation);
    };
    assert_eq!(names[0].as_str(), "telnet");

    // Not finished: nothing to retry.
    let retry = format!("/api/v1/patch-jobs/{id}/retry");
    let (s, _) = h.admin("POST", &retry, None).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let mut failed = result(signed.job.id, JobOutcome::Failed, None);
    failed.error = Some("telnet is not installed".into());
    host.post(paths::JOB_RESULT, &failed).await;
    let (s, v) = h.admin("POST", &retry, None).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let new_id = v["id"].as_str().expect("id").to_owned();
    assert_ne!(new_id, id);
    // The same settings, planned from scratch.
    assert!(host.next_job().await.is_some());
    let (_, job) = h
        .admin("GET", &format!("/api/v1/patch-jobs/{new_id}"), None)
        .await;
    assert_eq!(job["name"], "Tools (retry)");
    assert_eq!(job["selection"]["kind"], "remove");
    assert_eq!(job["allow_removals"], true);
    assert_eq!(job["max_failures"], 3);
    assert!(job["approved_at"].is_null());
    // A double click does not create a second job.
    let (s, v) = h.admin("POST", &retry, None).await;
    assert_eq!(
        (s, v["id"].as_str()),
        (StatusCode::OK, Some(new_id.as_str()))
    );
}
