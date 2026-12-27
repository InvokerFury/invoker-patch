//! Policies and the record of decisions: a policy approves only what two
//! people allowed it to, a freeze stops everybody, and the database takes no
//! job that changes a host without a decision that covers it.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use invoker_agent_protocol::jobs::{Operation, SignedJob};
use invoker_agent_protocol::{EnrollResponse, Service, ServiceState, paths};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const PATH: &str = "/api/v1/policies";
const RESTARTS: &str = "/api/v1/service-restarts";

/// A second administrator.
async fn bob(h: &Harness, pool: &PgPool) -> (String, String) {
    sqlx::query(
        "WITH u AS (INSERT INTO users (username, password_hash) \
           SELECT 'bob', password_hash FROM users WHERE username = 'admin' RETURNING id) \
         INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM u, roles r WHERE r.name = 'administrator'",
    )
    .execute(pool)
    .await
    .expect("bob");
    login(&h.app, "bob", ADMIN_PW).await
}

fn auto() -> Value {
    json!({"name": "Staging restarts", "action": "service.restart", "mode": "autonomous",
        "environment": "staging", "max_per_day": 1})
}

struct Fleet {
    h: Harness,
    bob: (String, String),
    c: reqwest::Client,
    port: u16,
    host: Uuid,
}

impl Fleet {
    async fn new(pool: &PgPool) -> Self {
        let h = Harness::new(pool).await;
        let bob = bob(&h, pool).await;
        let port = h.start_listener().await;
        let tok = h.new_token(1).await;
        let (_, enrolled, key) = h.enroll(tok["secret"].as_str().expect("secret")).await;
        let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
        let c = client(&enrolled, &key);
        let mut r = report(vec![pkg("bash", "5.1", "1.el9")], 'a');
        r.restarts_services = true;
        r.services = Some(
            ["nginx", "php-fpm", "postgresql"]
                .map(|name| Service {
                    name: name.into(),
                    description: String::new(),
                    state: ServiceState::Running,
                    outdated_files: Some(vec!["/usr/lib64/libssl.so.3".into()]),
                })
                .into(),
        );
        let s = agent_post(&c, port, paths::INVENTORY, &r, &nonce())
            .await
            .expect("inventory");
        assert_eq!(s.status(), 200);
        Self {
            h,
            bob,
            c,
            port,
            host: enrolled.agent_id,
        }
    }

    async fn bob(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let auth = Some((self.bob.0.as_str(), self.bob.1.as_str()));
        json_req(&self.h.app, method, uri, body, auth).await
    }

    async fn ask(&self, services: &[&str]) -> (StatusCode, Value) {
        let body = json!({"agent_id": self.host, "services": services});
        self.h.admin("POST", RESTARTS, Some(body)).await
    }

    /// Withdraw whatever is open, so the next request is not a conflict.
    async fn clear(&self, pool: &PgPool) {
        sqlx::raw_sql(
            "UPDATE agent_jobs SET status = 'cancelled' WHERE status <> 'completed'; \
             UPDATE service_restarts SET status = 'cancelled'",
        )
        .execute(pool)
        .await
        .expect("clear");
    }

    async fn next(&self) -> Option<SignedJob> {
        agent_post(&self.c, self.port, paths::JOBS_NEXT, &json!({}), &nonce())
            .await
            .expect("next")
            .json()
            .await
            .expect("job")
    }
}

async fn place(pool: &PgPool, environment: Option<&str>, criticality: &str) {
    sqlx::query("UPDATE agents SET environment = $1, criticality = $2")
        .bind(environment)
        .bind(criticality)
        .execute(pool)
        .await
        .expect("place");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_policy_approves_only_within_its_limits(pool: PgPool) {
    let f = Fleet::new(&pool).await;
    place(&pool, Some("staging"), "low").await;
    let (s, p) = f.h.admin("POST", PATH, Some(auto())).await;
    assert_eq!(
        (s, &p["status"]),
        (StatusCode::CREATED, &json!("waiting")),
        "{p}"
    );
    let one = format!("{PATH}/{}", p["id"].as_str().expect("id"));

    // Nothing changes before a second person approves the policy.
    let (s, r) = f.ask(&["nginx"]).await;
    assert_eq!(
        (s, &r["status"]),
        (StatusCode::CREATED, &json!("requested")),
        "{r}"
    );
    f.clear(&pool).await;
    let seen = |p: &Value| Some(json!({"updated_at": p["updated_at"]}));
    let approve_policy = format!("{one}/approve");
    let (s, _) = f.h.admin("POST", &approve_policy, seen(&p)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "not by its author");
    // A change while the other person reviews: they did not see it.
    let old = p;
    let mut wide = auto();
    wide["max_per_day"] = json!(1000);
    assert_eq!(f.h.admin("PUT", &one, Some(wide)).await.0, StatusCode::OK);
    let (s, r) = f.bob("POST", &approve_policy, seen(&old)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{r}");
    let (_, p) = f.h.admin("PUT", &one, Some(auto())).await;
    let (_, w) = f.bob("GET", "/api/v1/approvals", None).await;
    assert_eq!(w["items"][0]["action"], "policy.activate");
    assert_eq!(w["items"][0]["can_decide"], true);
    let (_, w) = f.h.admin("GET", "/api/v1/approvals", None).await;
    assert_eq!(w["items"][0]["can_decide"], false, "{w}");
    let (s, p) = f.bob("POST", &approve_policy, seen(&p)).await;
    assert_eq!((s, &p["status"]), (StatusCode::OK, &json!("active")), "{p}");

    // High risk stays with a person, with the reason.
    for (environment, criticality, service, why) in [
        (Some("production"), "low", "nginx", None),
        (None, "low", "nginx", None),
        (Some("staging"), "critical", "nginx", Some("criticality")),
        (Some("staging"), "low", "postgresql", Some("database")),
    ] {
        place(&pool, environment, criticality).await;
        let (_, r) = f.ask(&[service]).await;
        assert_eq!(
            (&r["status"], &r["risk"]),
            (&json!("requested"), &json!("high")),
            "{r}"
        );
        if let Some(why) = why {
            assert!(
                r["policy_note"].as_str().expect("note").contains(why),
                "{r}"
            );
        }
        f.clear(&pool).await;
    }

    place(&pool, Some("staging"), "medium").await;
    let (s, r) = f.ask(&["nginx"]).await;
    assert_eq!(
        (s, &r["status"]),
        (StatusCode::CREATED, &json!("queued")),
        "{r}"
    );
    assert_eq!(r["decider_name"], "policy Staging restarts");
    let job = f.next().await.expect("job");
    assert!(matches!(
        job.job.operation,
        Operation::RestartServices { .. }
    ));
    let (_, d) =
        f.h.admin("GET", "/api/v1/decisions?basis=policy", None)
            .await;
    assert_eq!(
        (&d["total"], &d["items"][0]["hosts"]),
        (&json!(1), &json!(1)),
        "{d}"
    );
    let (_, a) =
        f.h.admin(
            "GET",
            "/api/v1/audit-logs?action=service_restart.approve",
            None,
        )
        .await;
    assert_eq!(a["items"][0]["actor_type"], "system", "{a}");

    // One a day: the second waits for a person, who can still approve it.
    f.clear(&pool).await;
    let (_, r) = f.ask(&["nginx"]).await;
    assert_eq!(r["status"], "requested", "{r}");
    assert!(r["policy_note"].as_str().expect("note").contains("limit"));
    let approve = format!("{RESTARTS}/{}/approve", r["id"].as_str().expect("id"));
    let (s, r) = f.bob("POST", &approve, None).await;
    assert_eq!((s, &r["status"]), (StatusCode::OK, &json!("queued")), "{r}");

    // A change takes the approval away.
    let mut more = auto();
    more["max_per_day"] = json!(1000);
    let (s, p) = f.bob("PUT", &one, Some(more)).await;
    assert_eq!(
        (s, &p["status"]),
        (StatusCode::OK, &json!("waiting")),
        "{p}"
    );
    f.clear(&pool).await;
    assert_eq!(f.ask(&["nginx"]).await.1["status"], "requested");
    let (s, _) = f.bob("POST", &approve_policy, seen(&p)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "the last author is another now");
}

/// The window is part of what the second person approved.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_policy_does_not_act_outside_its_window(pool: PgPool) {
    let f = Fleet::new(&pool).await;
    place(&pool, Some("staging"), "low").await;
    // Opened 30 minutes ago, for an hour.
    let from = time::OffsetDateTime::now_utc() - time::Duration::minutes(30);
    let window = json!({"name": "Night", "days_of_week": [1, 2, 3, 4, 5, 6, 7],
        "start_time": format!("{:02}:{:02}", from.hour(), from.minute()),
        "duration_minutes": 60, "utc_offset_minutes": 0, "enabled": true});
    let (s, w) =
        f.h.admin("POST", "/api/v1/maintenance-windows", Some(window.clone()))
            .await;
    assert_eq!(s, StatusCode::CREATED, "{w}");
    let uri = format!(
        "/api/v1/maintenance-windows/{}",
        w["id"].as_str().expect("id")
    );
    let mut policy = auto();
    policy["maintenance_window_id"] = w["id"].clone();
    policy["max_per_day"] = json!(10);
    let (s, p) = f.h.admin("POST", PATH, Some(policy.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let one = format!("{PATH}/{}", p["id"].as_str().expect("id"));
    let seen = Some(json!({"updated_at": p["updated_at"]}));

    // Waiting or active, its window keeps its times.
    let mut longer = window.clone();
    longer["duration_minutes"] = json!(1440);
    let put = async |body: &Value| f.h.admin("PUT", &uri, Some(body.clone())).await.0;
    assert_eq!(put(&longer).await, StatusCode::CONFLICT);
    let (s, p) = f.bob("POST", &format!("{one}/approve"), seen).await;
    assert_eq!((s, &p["status"]), (StatusCode::OK, &json!("active")), "{p}");
    assert_eq!(put(&longer).await, StatusCode::CONFLICT);
    let mut renamed = window.clone();
    renamed["name"] = json!("Late");
    assert_eq!(put(&renamed).await, StatusCode::OK);

    // The host must collect the restart before the window closes, also when
    // it is busy with another job.
    let (_, r) = f.ask(&["nginx"]).await;
    assert_eq!(r["status"], "queued", "{r}");
    let left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM deadline - now())::float8 FROM agent_jobs WHERE kind = 'restart_services'",
    )
    .fetch_one(&pool)
    .await
    .expect("deadline");
    assert!((60.0..=1800.0).contains(&left), "{left}");
    sqlx::raw_sql(
        "UPDATE agent_jobs SET deadline = now() - interval '1 second'; \
         INSERT INTO agent_jobs (agent_id, kind, operation, deadline, status, delivered_at) \
           SELECT id, 'benchmark_scan', '{}', now() + interval '1 hour', 'delivered', now() FROM agents",
    )
    .execute(&pool)
    .await
    .expect("closed");
    assert!(f.next().await.is_none());
    f.clear(&pool).await;

    // Turning the window off is always possible, and stops the policy.
    renamed["enabled"] = json!(false);
    assert_eq!(put(&renamed).await, StatusCode::OK);
    let (_, r) = f.ask(&["nginx"]).await;
    assert_eq!(r["status"], "requested", "{r}");
    assert!(r["policy_note"].as_str().expect("note").contains("window"));
    renamed["enabled"] = json!(true);
    assert_eq!(put(&renamed).await, StatusCode::CONFLICT);
    policy["enabled"] = json!(false);
    assert_eq!(f.h.admin("PUT", &one, Some(policy)).await.0, StatusCode::OK);
    assert_eq!(put(&longer).await, StatusCode::OK);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn unsafe_policies_are_refused(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for change in [
        json!({"environment": null}),
        json!({"environment": "production"}),
        json!({"environment": "eu_prod"}),
        json!({"environment": "Bad Name"}),
        json!({"action": "patch.apply"}),
        json!({"action": "host.shell"}),
        json!({"mode": "yolo"}),
        json!({"max_per_day": 0}),
        json!({"name": " "}),
        json!({"group_id": Uuid::from_u128(5)}),
        json!({"maintenance_window_id": Uuid::from_u128(5)}),
        json!({"mode": "approval", "maintenance_window_id": Uuid::from_u128(5)}),
        json!({"command": "rm"}),
    ] {
        let mut b = auto();
        b.as_object_mut()
            .expect("object")
            .extend(change.as_object().expect("change").clone());
        let (s, r) = h.admin("POST", PATH, Some(b)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{change}: {r}");
    }
    // A program with the token of an administrator cannot change them.
    let token = json!({"name": "t", "permissions": ["policies.read", "policies.write"]});
    let (s, t) = h.admin("POST", "/api/v1/auth/tokens", Some(token)).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let secret = t
        .as_object()
        .expect("object")
        .values()
        .find_map(|v| v.as_str().filter(|s| s.len() > 40))
        .expect("secret");
    let call = async |method: &str, body: String| {
        let req = Request::builder()
            .method(method)
            .uri(PATH)
            .header(header::AUTHORIZATION, format!("Bearer {secret}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("req");
        h.app.clone().oneshot(req).await.expect("resp").status()
    };
    assert_eq!(call("GET", String::new()).await, StatusCode::OK);
    assert_eq!(
        call("POST", auto().to_string()).await,
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_freeze_stops_restarts_and_patch_jobs(pool: PgPool) {
    let f = Fleet::new(&pool).await;
    let (_, waiting) = f.ask(&["nginx"]).await;
    let freeze = |action: &str| json!({"name": format!("Freeze {action}"), "action": action, "mode": "recommend"});
    for action in ["service.restart", "patch.apply"] {
        let (s, p) = f.h.admin("POST", PATH, Some(freeze(action))).await;
        assert_eq!(
            (s, &p["status"]),
            (StatusCode::CREATED, &json!("active")),
            "{p}"
        );
    }
    // Neither a request from before nor a new one gets through.
    let old = format!("{RESTARTS}/{}", waiting["id"].as_str().expect("id"));
    let (s, r) = f.bob("POST", &format!("{old}/approve"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{r}");
    let (s, _) = f.bob("POST", &format!("{old}/reject"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(f.ask(&["nginx"]).await.0, StatusCode::CONFLICT);

    let job: Uuid = sqlx::query_scalar(
        "WITH j AS (INSERT INTO patch_jobs (name, selection, status, created_by) \
           SELECT 'monthly', '{\"kind\":\"all\"}', 'awaiting_approval', id FROM users WHERE username = 'admin' RETURNING id), \
         t AS (INSERT INTO patch_job_targets (job_id, agent_id, status, plan_digest) \
           SELECT j.id, a.id, 'planned', repeat('a', 64) FROM j, agents a) SELECT id FROM j",
    )
    .fetch_one(&pool)
    .await
    .expect("job");
    let uri = format!("/api/v1/patch-jobs/{job}");
    let (s, r) = f
        .bob("POST", &format!("{uri}/approve"), Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{r}");
    assert!(r.to_string().contains("Freeze patch.apply"), "{r}");

    // Without the freeze it is approved; a new freeze still stops the start.
    let (_, all) = f.h.admin("GET", PATH, None).await;
    let of = all.as_array().expect("list").iter();
    let id = of
        .clone()
        .find(|p| p["action"] == "patch.apply")
        .expect("freeze")["id"]
        .clone();
    let one = format!("{PATH}/{}", id.as_str().expect("id"));
    let mut off = freeze("patch.apply");
    off["enabled"] = json!(false);
    assert_eq!(f.h.admin("PUT", &one, Some(off)).await.0, StatusCode::OK);
    let (s, r) = f
        .bob("POST", &format!("{uri}/approve"), Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{r}");
    let on = freeze("patch.apply");
    assert_eq!(f.h.admin("PUT", &one, Some(on)).await.0, StatusCode::OK);
    let (s, _) = f.h.admin("POST", &format!("{uri}/start"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        f.h.admin("DELETE", &one, None).await.0,
        StatusCode::NO_CONTENT
    );
    let (s, _) = f.h.admin("POST", &format!("{uri}/start"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

/// The last line, below every handler and the worker.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_database_refuses_jobs_without_a_decision(pool: PgPool) {
    sqlx::raw_sql(
        "INSERT INTO tenants (id, name) VALUES ('00000000-0000-0000-0000-0000000000b0', 'Other'); \
         INSERT INTO agents (id, machine_id, hostname, agent_version) VALUES \
           ('00000000-0000-0000-0000-0000000000a1', md5('1'), 'a1', '1.0.0'), \
           ('00000000-0000-0000-0000-0000000000a2', md5('2'), 'a2', '1.0.0'); \
         INSERT INTO agents (id, tenant_id, machine_id, hostname, agent_version) VALUES \
           ('00000000-0000-0000-0000-0000000000a3', '00000000-0000-0000-0000-0000000000b0', md5('3'), 'a3', '1.0.0')",
    )
    .execute(&pool)
    .await
    .expect("hosts");
    let host = |n: u8| format!("00000000-0000-0000-0000-0000000000a{n}");
    let decision = async |action: &str, outcome: &str, scope: Value, reboot: bool| -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO decisions (action, subject_id, title, risk, outcome, basis, scope, reboot, \
               requester_name, decider_name) \
             VALUES ($1, gen_random_uuid(), 't', 'high', $2, 'person', $3, $4, 'a', 'b') RETURNING id",
        )
        .bind(action)
        .bind(outcome)
        .bind(scope)
        .bind(reboot)
        .fetch_one(&pool)
        .await
        .expect("decision")
    };
    let queue = async |n: u8, kind: &str, op: Value, decision: Option<Uuid>| {
        sqlx::query(
            "INSERT INTO agent_jobs (agent_id, kind, operation, deadline, decision_id) \
             VALUES ($1::uuid, $2, $3, now() + interval '1 hour', $4)",
        )
        .bind(host(n))
        .bind(kind)
        .bind(op)
        .bind(decision)
        .execute(&pool)
        .await
        .is_ok()
    };
    let everywhere = |v: Value| json!({ host(1): v.clone(), host(3): v });
    let plan = decision("patch.apply", "approved", everywhere(json!("d1")), false).await;
    let refused = decision("patch.apply", "rejected", everywhere(json!("d1")), true).await;
    let reboot = decision("patch.apply", "approved", everywhere(json!("d1")), true).await;
    let restart = decision(
        "service.restart",
        "approved",
        everywhere(json!(["nginx"])),
        false,
    )
    .await;
    let update = decision("agent.update", "approved", everywhere(json!("r1")), false).await;
    let apply = |d: &str| json!({ "expected_plan": d });
    let services = |s: &[&str]| json!({ "services": s });

    assert!(
        queue(1, "dry_run", json!({}), None).await,
        "reading needs none"
    );
    for (n, kind, op, d, ok) in [
        (1, "apply", apply("d1"), None, false),
        (1, "apply", apply("d1"), Some(plan), true),
        (1, "apply", apply("d2"), Some(plan), false),
        (1, "apply", json!({}), Some(plan), false),
        (2, "apply", apply("d1"), Some(plan), false),
        // Named in the decision, but of another customer.
        (3, "apply", apply("d1"), Some(plan), false),
        (1, "apply", apply("d1"), Some(refused), false),
        (1, "apply", apply("d1"), Some(restart), false),
        (1, "reboot", json!({}), None, false),
        (1, "reboot", json!({}), Some(plan), false),
        (1, "reboot", json!({}), Some(refused), false),
        (2, "reboot", json!({}), Some(reboot), false),
        (1, "reboot", json!({}), Some(reboot), true),
        (1, "restart_services", services(&["nginx"]), None, false),
        (
            1,
            "restart_services",
            services(&["nginx", "sshd"]),
            Some(restart),
            false,
        ),
        (
            1,
            "restart_services",
            services(&["nginx"]),
            Some(restart),
            true,
        ),
        (
            1,
            "update_agent",
            json!({"release_id": "r2"}),
            Some(update),
            false,
        ),
        (
            1,
            "update_agent",
            json!({"release_id": "r1"}),
            Some(update),
            true,
        ),
    ] {
        assert_eq!(
            queue(n, kind, op.clone(), d).await,
            ok,
            "{kind} on a{n}: {op}"
        );
    }
    for sql in [
        "UPDATE agent_jobs SET operation = '{\"expected_plan\": \"d2\"}' WHERE kind = 'apply'",
        "UPDATE agent_jobs SET kind = 'apply' WHERE kind = 'dry_run'",
        "UPDATE decisions SET scope = '{}'",
        "DELETE FROM decisions",
        "UPDATE decisions SET outcome = 'approved'",
        "INSERT INTO decisions (action, subject_id, title, risk, outcome, basis, policy_id, requester_name, decider_name) \
         VALUES ('service.restart', gen_random_uuid(), 't', 'high', 'approved', 'policy', gen_random_uuid(), 'a', 'b')",
        "INSERT INTO action_policies (name, action, mode, environment, status, updater_name) \
         VALUES ('p', 'patch.apply', 'autonomous', 'staging', 'waiting', 'a')",
        "INSERT INTO action_policies (name, action, mode, environment, status, updater_name) \
         VALUES ('p', 'service.restart', 'autonomous', 'staging', 'active', 'a')",
    ] {
        assert!(sqlx::query(sql).execute(&pool).await.is_err(), "{sql}");
    }
}
