//! Runbooks: typed steps only, a second person for what changes a host, one
//! signed job, and no way around the policies for restarts.

mod common;

use axum::http::StatusCode;
use common::*;
use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation, SignedJob};
use invoker_agent_protocol::runbook::{Step, StepResult};
use invoker_agent_protocol::{EnrollResponse, paths};
use serde_json::{Value, json};
use sqlx::PgPool;

const BOOKS: &str = "/api/v1/runbooks";
const RUNS: &str = "/api/v1/runbook-runs";
const PW: &str = "Runbook-Battery-Staple-77";

fn found(ok: bool, output: &str) -> StepResult {
    StepResult {
        ok,
        output: output.into(),
        detail: (!ok).then(|| "it is down".into()),
    }
}

fn answer(job: &SignedJob, outcome: JobOutcome, steps: Vec<StepResult>) -> JobResult {
    JobResult {
        job_id: job.job.id,
        outcome,
        started_at: 1,
        finished_at: 2,
        exit_code: None,
        plan: None,
        transaction: vec![],
        reboot_required: false,
        output: String::new(),
        error: None,
        scan: None,
        restarts: vec![],
        health: vec![],
        steps,
    }
}

async fn user(h: &Harness, pool: &PgPool, name: &str, permissions: &[&str]) -> (String, String) {
    let (s, r) = h
        .admin(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": name, "description": "", "permissions": permissions})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, u) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": name, "password": PW, "role_ids": [r["id"]]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = $1")
        .bind(name)
        .execute(pool)
        .await
        .expect("password");
    login(&h.app, name, PW).await
}

/// The id and version of a runbook by its name.
async fn book(h: &Harness, name: &str) -> (Value, Value) {
    let (s, all) = h.admin("GET", BOOKS, None).await;
    assert_eq!(s, StatusCode::OK, "{all}");
    let all = all.as_array().expect("list");
    let b = all.iter().find(|b| b["name"] == name).expect(name);
    (b["id"].clone(), b["version"].clone())
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_run_reads_at_once_and_changes_only_after_approval(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let port = h.start_listener().await;
    let tok = h.new_token(1).await;
    let (s, enrolled, key) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{enrolled}");
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    let (id, c) = (enrolled.agent_id, client(&enrolled, &key));
    let inventory = async |able: bool| {
        let mut r = report(vec![pkg("bash", "5.1", "1.el9")], 'a');
        r.runs_steps = able;
        agent_post(&c, port, paths::INVENTORY, &r, &nonce())
            .await
            .expect("inventory")
            .error_for_status()
            .expect("accepted");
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
    let start = async |name: &str, service: Option<&str>| {
        let (runbook, version) = book(&h, name).await;
        let body = json!({"agent_id": id, "runbook_id": runbook, "version": version, "service": service, "note": "slow"});
        h.admin("POST", RUNS, Some(body)).await
    };
    let get = async |id: &Value| {
        let (s, r) = h
            .admin("GET", &format!("{RUNS}/{}", id.as_str().expect("id")), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{r}");
        r
    };

    // An agent that does not know the operation is never sent it.
    inventory(false).await;
    let (s, _) = start("Look into a service", Some("nginx")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    inventory(true).await;

    for (name, service) in [
        ("Look into a service", None),
        ("Look into a service", Some("--all")),
        ("Look into a service", Some("nginx; reboot")),
        ("Look into a service", Some("{service}")),
        ("Recover a service", Some("dbus")),
        ("Recover a service", Some("docker")),
        ("Nginx", Some("nginx")),
    ] {
        let (s, r) = start(name, service).await;
        assert_eq!(
            s,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name} {service:?}: {r}"
        );
    }

    // One that only reads needs nobody else.
    let (s, r) = start("Look into a service", Some("nginx")).await;
    assert_eq!(
        (s, &r["status"]),
        (StatusCode::CREATED, &json!("queued")),
        "{r}"
    );
    let (s, _) = start("Nginx", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "one at a time");
    let job = next().await.expect("job");
    let Operation::RunSteps { steps } = &job.job.operation else {
        panic!("{:?}", job.job.operation);
    };
    assert_eq!(steps.len(), 3);
    assert!(!steps.iter().any(Step::changes_host));
    assert_eq!(get(&r["id"]).await["status"], "running");
    let log = "user=dana password=hunter2hunter2 logged in\nport 80 in use";
    let done = vec![found(true, "active"), found(true, log), found(true, "ps")];
    assert_eq!(finish(answer(&job, JobOutcome::Succeeded, done)).await, 200);
    let run = get(&r["id"]).await;
    assert_eq!(run["status"], "completed", "{run}");
    assert!(run["decider_name"].is_null(), "nobody decided it");
    let output = run["results"][1]["output"].as_str().expect("output");
    assert!(
        output.contains("port 80 in use") && !output.contains("hunter2"),
        "{output}"
    );
    let stored: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM runbook_runs WHERE results::text LIKE '%hunter2%')",
    )
    .fetch_one(&pool)
    .await
    .expect("stored");
    assert!(!stored, "a secret in a log is not stored");
    // A list says nothing about what was found.
    let (_, l) = h.admin("GET", RUNS, None).await;
    assert_eq!(l["items"][0]["results"], json!([]));

    // One that restarts waits for somebody else.
    let (s, r) = start("Recover a service", Some("nginx")).await;
    assert_eq!(
        (s, &r["status"]),
        (StatusCode::CREATED, &json!("requested")),
        "{r}"
    );
    assert_eq!(r["risk"], "high", "a host without environment");
    assert!(next().await.is_none(), "nothing before the approval");
    let one = format!("{RUNS}/{}", r["id"].as_str().expect("id"));
    let (s, _) = h.admin("POST", &format!("{one}/approve"), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "not by the requester");
    let runner = user(&h, &pool, "runner", &["runbooks.read", "runbooks.run"]).await;
    let approver = user(
        &h,
        &pool,
        "approver",
        &["runbooks.read", "runbooks.approve"],
    )
    .await;
    let post = async |u: &(String, String), uri: &str, body: Option<Value>| {
        json_req(&h.app, "POST", uri, body, Some((&u.0, &u.1))).await
    };
    let approve = format!("{one}/approve");
    assert_eq!(get(&r["id"]).await["can_decide"], false, "own request");
    let (_, seen) = json_req(&h.app, "GET", &one, None, Some((&approver.0, &approver.1))).await;
    assert_eq!(seen["can_decide"], true, "{seen}");
    assert_eq!(post(&runner, &approve, None).await.0, StatusCode::FORBIDDEN);
    let (_, waiting) = json_req(
        &h.app,
        "GET",
        "/api/v1/approvals",
        None,
        Some((&approver.0, &approver.1)),
    )
    .await;
    assert_eq!(
        (
            &waiting["items"][0]["action"],
            &waiting["items"][0]["can_decide"]
        ),
        (&json!("runbook.run"), &json!(true)),
        "{waiting}"
    );
    let (s, r) = post(&approver, &approve, None).await;
    assert_eq!((s, &r["status"]), (StatusCode::OK, &json!("queued")), "{r}");
    assert_eq!(
        post(&approver, &approve, None).await.0,
        StatusCode::CONFLICT,
        "only once"
    );
    let job = next().await.expect("job");
    // The host says it worked but leaves steps out: that is not believed.
    let done = vec![found(true, ""), found(true, ""), found(true, "")];
    assert_eq!(finish(answer(&job, JobOutcome::Succeeded, done)).await, 200);
    let run = get(&r["id"]).await;
    assert_eq!(
        (&run["status"], &run["decider_name"]),
        (&json!("failed"), &json!("approver"))
    );
    assert_eq!(run["error"], "The host did not confirm every step.");

    // What a step printed is in its result only, not in the error, which
    // goes into alerts and is kept longer.
    let (_, r) = start("Nginx", None).await;
    let job = next().await.expect("job");
    let mut a = answer(
        &job,
        JobOutcome::Failed,
        vec![found(true, ""), found(false, "")],
    );
    a.error = Some("step 2 failed, 2 left out: it is down".into());
    assert_eq!(finish(a).await, 200);
    let run = get(&r["id"]).await;
    assert_eq!(run["error"], "Step 2 failed, 2 left out.");
    assert_eq!(run["results"][1]["detail"], "it is down");
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_jobs WHERE kind = 'run_steps' AND result ->> 'error' IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("jobs");
    assert_eq!(kept, 0);

    // Withdrawn before the host took it.
    let (_, r) = start("Nginx", None).await;
    let one = format!("{RUNS}/{}/cancel", r["id"].as_str().expect("id"));
    assert_eq!(post(&approver, &one, None).await.0, StatusCode::FORBIDDEN);
    let (s, r) = post(&runner, &one, None).await;
    assert_eq!(
        (s, &r["status"]),
        (StatusCode::OK, &json!("cancelled")),
        "{r}"
    );
    assert!(next().await.is_none());

    for (action, n) in [
        ("runbook_run.request", 4),
        ("runbook_run.approve", 1),
        ("runbook_run.cancel", 1),
    ] {
        let (_, a) = h
            .admin("GET", &format!("/api/v1/audit-logs?action={action}"), None)
            .await;
        assert_eq!(a["total"], n, "{action}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn runbooks_keep_versions_and_only_typed_steps(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let body = |name: &str, steps: Value| json!({"name": name, "description": "d", "steps": steps});
    let top = json!([{"step": "top_processes"}]);
    for bad in [
        json!([]),
        json!("top_processes"),
        json!([{"step": "shell", "command": "id"}]),
        json!([{"step": "top_processes", "command": "id"}]),
        json!([{"step": "disk_usage", "directory": "/etc"}]),
        json!([{"step": "restart_service", "service": "dbus"}]),
        json!([{"step": "restart_service", "service": "apt-daily-upgrade"}]),
        json!([{"step": "restart_service", "service": "dbus-org.freedesktop.login1"}]),
        json!([{"step": "turn_off_service", "service": "sshd"}]),
        json!([{"step": "turn_off_service", "service": "firewalld"}]),
        json!([{"step": "turn_off_service", "service": "dbus"}]),
        json!([{"step": "turn_on_service", "service": "docker"}]),
        json!([{"step": "service_log", "service": "{service}", "lines": 100000}]),
        json!(vec![json!({"step": "top_processes"}); 11]),
    ] {
        let (s, r) = h
            .admin("POST", BOOKS, Some(body("Mine", bad.clone())))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {r}");
    }
    let (s, _) = h.admin("POST", BOOKS, Some(body(" ", top.clone()))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // The name of a runbook of the platform would mislead.
    let (s, _) = h
        .admin("POST", BOOKS, Some(body("nginx", top.clone())))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, r) = h
        .admin("POST", BOOKS, Some(body("Mine", top.clone())))
        .await;
    assert_eq!(
        (s, &r["changes_host"]),
        (StatusCode::CREATED, &json!(false)),
        "{r}"
    );
    let one = format!("{BOOKS}/{}", r["id"].as_str().expect("id"));
    let mut new = body(
        "Mine",
        json!([{"step": "restart_service", "service": "{service}"}]),
    );
    new["version"] = json!(1);
    let (s, r) = h.admin("PUT", &one, Some(new.clone())).await;
    assert_eq!((s, &r["version"]), (StatusCode::OK, &json!(2)), "{r}");
    assert_eq!(
        (&r["changes_host"], &r["needs_service"]),
        (&json!(true), &json!(true))
    );
    let (s, _) = h.admin("PUT", &one, Some(new)).await;
    assert_eq!(s, StatusCode::CONFLICT, "somebody else changed it");
    let (_, v) = h.admin("GET", &format!("{one}/versions"), None).await;
    assert_eq!(v.as_array().map(Vec::len), Some(2));
    assert_eq!(v[1]["steps"], top);

    let (platform, _) = book(&h, "Nginx").await;
    let platform = format!("{BOOKS}/{}", platform.as_str().expect("id"));
    assert_eq!(
        h.admin("DELETE", &platform, None).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.admin("DELETE", &one, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.admin("DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
    // Reading and running does not include writing.
    let u = user(&h, &pool, "runner", &["runbooks.read", "runbooks.run"]).await;
    let (s, _) = json_req(
        &h.app,
        "POST",
        BOOKS,
        Some(body("Theirs", top)),
        Some((&u.0, &u.1)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_runbook_is_no_way_around_policies(pool: PgPool) {
    let h = Harness::new(&pool).await;
    sqlx::query(
        "INSERT INTO agents (machine_id, hostname, agent_version, environment, criticality, runs_steps, repairs_host) \
         VALUES (repeat('a', 32), 'web', '0.7.0', 'staging', 'low', true, true)",
    )
    .execute(&pool)
    .await
    .expect("host");
    let (host,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM agents")
        .fetch_one(&pool)
        .await
        .expect("host");
    let policy = async |action: &str, mode: &str, on: bool| {
        sqlx::query("DELETE FROM action_policies WHERE action = $1 AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.policy_id = action_policies.id)")
            .bind(action)
            .execute(&pool)
            .await
            .expect("delete");
        sqlx::query("UPDATE action_policies SET status = 'disabled' WHERE action = $1")
            .bind(action)
            .execute(&pool)
            .await
            .expect("disable");
        if on {
            sqlx::query(
                "INSERT INTO action_policies (name, action, mode, environment, status, updater_name, decided_at, max_per_day) \
                 VALUES (gen_random_uuid()::text, $1, $2, 'staging', 'active', 'x', now(), 1)",
            )
            .bind(action)
            .bind(mode)
            .execute(&pool)
            .await
            .expect("policy");
        }
    };
    let start = async |name: &str, service: Option<&str>| {
        sqlx::raw_sql(
            "UPDATE agent_jobs SET status = 'cancelled'; UPDATE runbook_runs SET status = 'cancelled'",
        )
        .execute(&pool)
        .await
        .expect("free");
        let (id, version) = book(&h, name).await;
        let body =
            json!({"agent_id": host, "runbook_id": id, "version": version, "service": service});
        h.admin("POST", RUNS, Some(body)).await
    };
    let status = async |name: &str, service: Option<&str>| {
        let (s, r) = start(name, service).await;
        match s {
            StatusCode::CREATED => r["status"].as_str().expect("status").to_owned(),
            s => s.as_u16().to_string(),
        }
    };
    let recover = async || status("Recover a service", Some("nginx")).await;

    // A policy that approves restarts says nothing about runbooks.
    policy("service.restart", "autonomous", true).await;
    assert_eq!(recover().await, "requested");
    policy("service.restart", "autonomous", false).await;
    policy("runbook.run", "autonomous", true).await;
    // A database always needs a person.
    assert_eq!(
        status("Recover a service", Some("postgresql")).await,
        "requested"
    );
    // Nor does a policy turn a service off: that stays until somebody undoes it.
    for (name, service) in [
        ("Turn off a failed service", Some("mcelog")),
        ("Turn on a service", Some("mcelog")),
        ("Make room on the disk", None),
        ("Set the clock right", None),
    ] {
        let (s, r) = start(name, service).await;
        assert_eq!(
            (s, &r["status"]),
            (StatusCode::CREATED, &json!("requested")),
            "{name}: {r}"
        );
        assert!(
            r["policy_note"]
                .as_str()
                .expect("why")
                .contains("needs a person"),
            "{r}"
        );
    }
    // One that asks or forbids for restarts also holds for runbooks.
    policy("service.restart", "approval", true).await;
    assert_eq!(recover().await, "requested");
    policy("service.restart", "recommend", true).await;
    assert_eq!(recover().await, "409");
    assert_eq!(
        status("Nginx", None).await,
        "queued",
        "reading is still possible"
    );
    policy("service.restart", "recommend", false).await;
    assert_eq!(recover().await, "queued");
    assert_eq!(recover().await, "requested", "the limit of the day");

    // The database accepts no job that changes a host on the word of one
    // person, and no other steps than those that were approved.
    let job = async |basis: &str, approved: Value, sent: Value| {
        sqlx::query(
            "WITH d AS (INSERT INTO decisions (action, subject_id, title, risk, outcome, basis, scope, requester_name, decider_name) \
               VALUES ('runbook.run', gen_random_uuid(), 'x', 'medium', 'approved', $1, jsonb_build_object($2::uuid::text, $3::jsonb), 'x', 'x') \
               RETURNING id) SELECT id FROM d",
        )
        .bind(basis)
        .bind(host)
        .bind(&approved)
        .fetch_one(&pool)
        .await
        .expect("decision");
        sqlx::query(
            "INSERT INTO agent_jobs (agent_id, kind, operation, deadline, decision_id) \
             SELECT $1, 'run_steps', jsonb_build_object('op', 'run_steps', 'steps', $2::jsonb), now() + interval '1 hour', id \
             FROM decisions ORDER BY decided_at DESC LIMIT 1",
        )
        .bind(host)
        .bind(&sent)
        .execute(&pool)
        .await
        .is_ok()
    };
    let read = json!([{"step": "top_processes"}]);
    let restart = json!([{"step": "restart_service", "service": "nginx"}]);
    assert!(job("direct", read.clone(), read.clone()).await);
    assert!(job("person", restart.clone(), restart.clone()).await);
    assert!(!job("direct", restart.clone(), restart.clone()).await);
    assert!(!job("direct", json!([{"step": "new"}]), json!([{"step": "new"}])).await);
    assert!(!job("person", read, restart).await);
}

/// The advice about a problem offers only what this person may do on this
/// host and what its agent can do.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_problem_comes_with_steps_and_what_can_be_done(pool: PgPool) {
    let h = Harness::new(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO agents (machine_id, hostname, agent_version, runs_steps) \
         VALUES (repeat('a', 32), 'web', '0.9.0', true)",
    )
    .execute(&pool)
    .await
    .expect("host");
    let alert = async |kind: &str, details: Value| -> i64 {
        sqlx::query_scalar(
            "INSERT INTO alert_events (kind, severity, dedup_key, title, summary, details, agent_id) \
             SELECT $1, 'high', gen_random_uuid()::text, 't', 's', $2, id FROM agents RETURNING id",
        )
        .bind(kind)
        .bind(details)
        .fetch_one(&pool)
        .await
        .expect("alert")
    };
    let id = alert("host.service_failed", json!({"service": "mcelog"})).await;
    let uri = |id: i64| format!("/api/v1/alerts/{id}/fix");
    let labels = |r: &Value| -> Vec<(String, bool)> {
        let all = r["actions"].as_array().expect("actions").iter();
        all.map(|a| {
            (
                a["label"].as_str().expect("label").to_owned(),
                a["unavailable"].is_null(),
            )
        })
        .collect()
    };
    let of = |l: &[(&str, bool)]| -> Vec<(String, bool)> {
        l.iter().map(|(a, b)| ((*a).to_owned(), *b)).collect()
    };

    // An agent of 0.9 can restart, but not turn off.
    let (s, r) = h.admin("GET", &uri(id), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let old = [
        ("Turn it off", false),
        ("Restart it", true),
        ("Read its log", true),
    ];
    assert_eq!(labels(&r), of(&old), "{r}");
    let run = async |action: &Value| {
        let (_, all) = h.admin("GET", BOOKS, None).await;
        let all = all.as_array().expect("list").clone();
        let b = all
            .iter()
            .find(|b| b["id"] == action["runbook_id"])
            .expect("the advice names a runbook that exists");
        assert_eq!(b["changes_host"], action["changes_host"], "{b}");
        let (host,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM agents")
            .fetch_one(&pool)
            .await
            .expect("host");
        let body = json!({"agent_id": host, "runbook_id": b["id"], "version": b["version"], "service": action["service"]});
        h.admin("POST", RUNS, Some(body)).await
    };
    let (s, e) = run(&r["actions"][0]).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{e}");
    assert!(e.to_string().contains("0.10"), "{e}");

    sqlx::raw_sql("UPDATE agents SET repairs_host = true")
        .execute(&pool)
        .await
        .expect("update");
    let (_, r) = h.admin("GET", &uri(id), None).await;
    assert!(labels(&r).iter().all(|(_, can)| *can), "{r}");
    let (s, e) = run(&r["actions"][0]).await;
    assert_eq!(
        (s, &e["status"]),
        (StatusCode::CREATED, &json!("requested")),
        "{e}"
    );
    let summary: String = sqlx::query_scalar(
        "SELECT summary FROM alert_events WHERE kind = 'runbook.approval_needed'",
    )
    .fetch_one(&pool)
    .await
    .expect("alert");
    assert!(summary.contains("turns off mcelog"), "{summary}");

    // Asking for the approval in the same step is no way around it.
    let me = json!({"agent_id": e["agent_id"], "runbook_id": e["runbook_id"], "version": 1,
        "service": "mcelog", "approve": true});
    let (s, no) = h.admin("POST", RUNS, Some(me)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{no}");
    assert!(no.to_string().contains("second person"), "{no}");

    // The panel follows the run that is open, and shows its steps before.
    let (_, r) = h.admin("GET", &uri(id), None).await;
    assert_eq!(r["open_run"], e["id"], "{r}");
    assert_eq!(r["approves_alone"], false, "{r}");
    assert_eq!(r["actions"][0]["steps"], e["steps"], "{r}");
    let mounts = async |all: &[&str]| {
        let all: Vec<Value> = all.iter().map(|m| json!({ "mount_point": m })).collect();
        sqlx::query(
            "INSERT INTO host_metrics_latest (agent_id, sampled_at, sample, cpu, memory, disk) SELECT id, now(), $1, 1, 1, 1 FROM agents \
             ON CONFLICT (agent_id) DO UPDATE SET sample = EXCLUDED.sample",
        )
        .bind(json!({ "filesystems": all }))
        .execute(&pool)
        .await
        .expect("sample");
    };
    mounts(&["/", "/var"]).await;
    let full = alert("host.disk_full", json!({"mount_point": "/var"})).await;
    let (_, r) = h.admin("GET", &uri(full), None).await;
    let steps = json!([{"step": "clean_package_cache"}, {"step": "trim_journal"}]);
    assert_eq!(r["actions"][0]["steps"], steps, "{r}");
    // Not where it would delete log lines and free nothing.
    mounts(&["/", "/var", "/var/log", "/var/cache"]).await;
    let (_, r) = h.admin("GET", &uri(full), None).await;
    assert_eq!(labels(&r), of(&[("See what takes the space", true)]), "{r}");
    // Nothing reaches a host whose clock is too far off.
    let clock = alert("host.clock_off", json!({})).await;
    let (_, r) = h.admin("GET", &uri(clock), None).await;
    assert_eq!(labels(&r), of(&[("Set the clock right", true)]), "{r}");
    sqlx::raw_sql("UPDATE host_metrics_latest SET clock_offset = -301")
        .execute(&pool)
        .await
        .expect("clock");
    let (_, r) = h.admin("GET", &uri(clock), None).await;
    assert_eq!(labels(&r), of(&[("Set the clock right", false)]), "{r}");

    // Who may not run runbooks sees the steps and no button.
    let reader = user(&h, &pool, "reader", &["notifications.read"]).await;
    let get = async |u: &(String, String), id: i64| {
        json_req(&h.app, "GET", &uri(id), None, Some((&u.0, &u.1))).await
    };
    let (s, r) = get(&reader, id).await;
    assert_eq!((s, &r["actions"]), (StatusCode::OK, &json!([])), "{r}");
    assert_eq!(r["open_run"], Value::Null, "{r}");
    assert!(r["steps"].as_array().expect("steps").len() > 1);
    let other = user(&h, &pool, "other", &["hosts.read"]).await;
    assert_eq!(get(&other, id).await.0, StatusCode::FORBIDDEN);

    // A name that no service can have gets no button and no command.
    let bad = alert("host.service_failed", json!({"service": "$(reboot)"})).await;
    let (_, r) = h.admin("GET", &uri(bad), None).await;
    assert_eq!(r["actions"], json!([]), "{r}");
    assert!(!r.to_string().contains("$(reboot)"), "{r}");
    let kev = alert("vulnerability.kev", json!({})).await;
    assert_eq!(
        h.admin("GET", &uri(kev), None).await,
        (StatusCode::OK, Value::Null)
    );
    assert_eq!(h.admin("GET", &uri(0), None).await.0, StatusCode::NOT_FOUND);
    // Nothing to press once it is over.
    sqlx::query("UPDATE alert_events SET state = 'resolved', resolved_at = now() WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("resolve");
    let (_, r) = h.admin("GET", &uri(id), None).await;
    assert_eq!(r["actions"], json!([]), "{r}");
}

/// Only where the server allows it does the panel approve what the same person
/// asked for.
#[sqlx::test(migrations = "../../migrations")]
async fn one_person_repairs_alone_only_if_the_server_allows_it(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.patching.allow_self_approval = true).await;
    sqlx::raw_sql(
        "INSERT INTO agents (machine_id, hostname, agent_version, runs_steps, repairs_host) \
         VALUES (repeat('a', 32), 'web', '0.10.0', true, true); \
         INSERT INTO alert_events (kind, severity, dedup_key, title, summary, details, agent_id) \
         SELECT 'host.clock_off', 'medium', 'x', 't', 's', '{}', id FROM agents",
    )
    .execute(&pool)
    .await
    .expect("host");
    let (alert, host): (i64, uuid::Uuid) =
        sqlx::query_as("SELECT id, agent_id FROM alert_events WHERE dedup_key = 'x'")
            .fetch_one(&pool)
            .await
            .expect("alert");
    let uri = format!("/api/v1/alerts/{alert}/fix");
    let (_, r) = h.admin("GET", &uri, None).await;
    assert_eq!(r["approves_alone"], true, "{r}");
    let a = &r["actions"][0];
    assert_eq!(a["label"], "Set the clock right", "{r}");
    let body = json!({"agent_id": host, "runbook_id": a["runbook_id"], "version": a["version"], "service": a["service"], "approve": true});
    let asks = user(
        &h,
        &pool,
        "asks",
        &["notifications.read", "runbooks.read", "runbooks.run"],
    )
    .await;
    let post = Some(body.clone());
    let (s, r) = json_req(&h.app, "POST", RUNS, post, Some((&asks.0, &asks.1))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{r}");
    let (s, run) = h.admin("POST", RUNS, Some(body)).await;
    assert_eq!(
        (s, &run["status"]),
        (StatusCode::CREATED, &json!("queued")),
        "{run}"
    );

    let asked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_events WHERE kind = 'runbook.approval_needed'",
    )
    .fetch_one(&pool)
    .await
    .expect("alerts");
    assert_eq!(asked, 0, "nobody else has to decide");
    let logged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action IN ('runbook_run.request', 'runbook_run.approve')",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(logged, 2);

    // Without the right to approve it is a request for somebody else.
    let (_, r) = json_req(&h.app, "GET", &uri, None, Some((&asks.0, &asks.1))).await;
    assert_eq!(r["approves_alone"], false, "{r}");
    assert_eq!(r["open_run"], run["id"], "{r}");
}
