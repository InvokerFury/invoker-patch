//! Restarting services: only outdated ones, a second person, one signed job
//! and the agent's answer per service.

mod common;

use axum::http::StatusCode;
use common::*;
use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation, SignedJob};
use invoker_agent_protocol::services::{RestartResult, ServiceName, ServiceRestart};
use invoker_agent_protocol::{EnrollResponse, Service, ServiceState, paths};
use serde_json::{Value, json};
use sqlx::PgPool;

const PATH: &str = "/api/v1/service-restarts";
const PW: &str = "Restart-Battery-Staple-77";

fn service(name: &str, outdated: bool) -> Service {
    Service {
        name: name.into(),
        description: String::new(),
        state: ServiceState::Running,
        outdated_files: Some(if outdated {
            vec!["/usr/lib64/libssl.so.3".into()]
        } else {
            vec![]
        }),
    }
}

fn answer(job: &SignedJob, outcome: JobOutcome, done: &[(&str, RestartResult)]) -> JobResult {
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
        restarts: done
            .iter()
            .map(|(s, result)| ServiceRestart {
                service: ServiceName::try_from((*s).to_owned()).expect("name"),
                result: *result,
                detail: None,
            })
            .collect(),
        health: vec![],
        steps: vec![],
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

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_second_person_restarts_outdated_services(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let port = h.start_listener().await;
    let tok = h.new_token(1).await;
    let (s, enrolled, key) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{enrolled}");
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    let (id, c) = (enrolled.agent_id, client(&enrolled, &key));
    let inventory = async |able: bool| {
        let mut r = report(vec![pkg("bash", "5.1", "1.el9")], 'a');
        r.services = Some(vec![
            service("nginx", true),
            service("php-fpm", true),
            service("dbus", true),
            service("crond", false),
        ]);
        r.restarts_services = able;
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
    let ask = async |services: &[&str]| {
        h.admin(
            "POST",
            PATH,
            Some(json!({"agent_id": id, "services": services, "note": "after openssl"})),
        )
        .await
    };

    // An agent that does not know the operation is never sent it.
    inventory(false).await;
    assert_eq!(ask(&["nginx"]).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    inventory(true).await;
    let (_, seen) = h
        .admin("GET", &format!("/api/v1/hosts/{id}/services"), None)
        .await;
    assert_eq!(seen["can_restart"], true);
    let of = |n: &str| -> Value {
        let all = seen["services"].as_array().expect("services");
        all.iter().find(|s| s["name"] == n).expect("service")["protected"].clone()
    };
    assert!(of("dbus").is_string() && of("nginx").is_null());

    for bad in [
        &[][..],
        &["crond"],
        &["unknown"],
        &["dbus"],
        &["nginx", "crond"],
        &["--now"],
        &["ngin*"],
        &["nginx.service"],
        &["nginx; reboot"],
    ] {
        let (s, r) = ask(bad).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}: {r}");
    }
    let (s, r) = ask(&["php-fpm", "nginx", "nginx"]).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["services"], json!(["nginx", "php-fpm"]));
    assert_eq!(
        ask(&["nginx"]).await.0,
        StatusCode::CONFLICT,
        "one at a time"
    );
    assert!(next().await.is_none(), "nothing before the approval");
    let one = format!("{PATH}/{}", r["id"].as_str().expect("id"));

    let (s, _) = h.admin("POST", &format!("{one}/approve"), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "not by the requester");
    let planner = user(&h, &pool, "planner", &["patches.read", "patches.plan"]).await;
    let approver = user(&h, &pool, "approver", &["patches.read", "patches.approve"]).await;
    let post = async |u: &(String, String), uri: String| {
        json_req(&h.app, "POST", &uri, None, Some((&u.0, &u.1))).await
    };
    let (s, _) = post(&planner, format!("{one}/approve")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "not without the permission");
    // An older agent was installed again since the request.
    inventory(false).await;
    let (s, _) = post(&approver, format!("{one}/approve")).await;
    assert_eq!(s, StatusCode::CONFLICT);
    inventory(true).await;
    let (s, r) = post(&approver, format!("{one}/approve")).await;
    assert_eq!((s, &r["status"]), (StatusCode::OK, &json!("queued")), "{r}");
    let (s, _) = post(&approver, format!("{one}/approve")).await;
    assert_eq!(s, StatusCode::CONFLICT, "only once");

    let job = next().await.expect("job");
    let Operation::RestartServices { services } = &job.job.operation else {
        panic!("{:?}", job.job.operation);
    };
    let names: Vec<_> = services.iter().map(ServiceName::as_str).collect();
    assert_eq!(names, ["nginx", "php-fpm"]);
    let (s, _) = post(&planner, format!("{one}/cancel")).await;
    assert_eq!(s, StatusCode::CONFLICT, "the host already has it");
    // A success that says nothing about php-fpm is not a success.
    let half = answer(
        &job,
        JobOutcome::Succeeded,
        &[
            ("nginx", RestartResult::Restarted),
            ("sshd", RestartResult::Restarted),
        ],
    );
    assert_eq!(finish(half).await, 200);
    let (_, l) = h.admin("GET", &format!("{PATH}?agent_id={id}"), None).await;
    let r = &l["items"][0];
    assert_eq!(r["status"], "failed");
    assert_eq!(r["results"].as_array().map(Vec::len), Some(1), "{r}");
    assert_eq!(r["results"][0]["result"], "restarted");

    // Cancelled before the host collects it, then a complete run.
    let (_, r) = ask(&["nginx"]).await;
    let one = format!("{PATH}/{}", r["id"].as_str().expect("id"));
    assert_eq!(
        post(&approver, format!("{one}/approve")).await.0,
        StatusCode::OK
    );
    let (s, r) = post(&planner, format!("{one}/cancel")).await;
    assert_eq!((s, &r["status"]), (StatusCode::OK, &json!("cancelled")));
    assert!(next().await.is_none());
    let (_, r) = ask(&["nginx"]).await;
    let one = format!("{PATH}/{}", r["id"].as_str().expect("id"));
    assert_eq!(
        post(&approver, format!("{one}/approve")).await.0,
        StatusCode::OK
    );
    let job = next().await.expect("job");
    let done = answer(
        &job,
        JobOutcome::Succeeded,
        &[("nginx", RestartResult::NotNeeded)],
    );
    assert_eq!(finish(done).await, 200);
    let (_, l) = h
        .admin("GET", &format!("{PATH}?status=completed"), None)
        .await;
    assert_eq!(l["total"], 1);

    // Someone limited to other hosts neither sees nor decides it.
    let (_, r) = ask(&["nginx"]).await;
    let one = format!("{PATH}/{}", r["id"].as_str().expect("id"));
    sqlx::query("UPDATE users SET restricted_to_groups = true WHERE username = 'approver'")
        .execute(&pool)
        .await
        .expect("restrict");
    let (_, l) = json_req(&h.app, "GET", PATH, None, Some((&approver.0, &approver.1))).await;
    assert_eq!(l["total"], 0, "{l}");
    let (s, _) = post(&approver, format!("{one}/approve")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, audit) = h
        .admin(
            "GET",
            "/api/v1/audit-logs?action=service_restart.approve",
            None,
        )
        .await;
    assert_eq!(audit["total"], 3, "{audit}");
}
