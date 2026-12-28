//! Service checks: from the form to the host and back.

mod common;

use axum::http::StatusCode;
use common::{Harness, agent_post, client, heartbeat, json_req, login, nonce};
use invoker_agent_protocol::monitor::{CheckReport, CheckResult};
use invoker_agent_protocol::{EnrollResponse, HeartbeatResponse, paths};
use serde_json::{Value, json};
use sqlx::PgPool;

const CHECKS: &str = "/api/v1/aiops/checks";
static RUN: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

struct Host {
    id: uuid::Uuid,
    client: reqwest::Client,
    port: u16,
}

impl Host {
    async fn new(h: &Harness) -> Self {
        let t = h.new_token(1).await;
        let (s, v, key) = h.enroll(t["secret"].as_str().expect("token")).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let e: EnrollResponse = serde_json::from_value(v).expect("enrolled");
        Self {
            id: e.agent_id,
            client: client(&e, &key),
            port: h.start_listener().await,
        }
    }

    async fn beat(&self, checks: Option<CheckReport>) -> HeartbeatResponse {
        let mut hb = heartbeat();
        hb.checks = checks;
        let r = agent_post(&self.client, self.port, paths::HEARTBEAT, &hb, &nonce())
            .await
            .expect("heartbeat");
        assert_eq!(r.status(), 200);
        r.json().await.expect("json")
    }
}

/// Each report is a new run.
fn found(version: &str, results: Vec<CheckResult>) -> Option<CheckReport> {
    Some(CheckReport {
        version: version.into(),
        run: RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        results: Some(results),
        reads_logs: false,
    })
}

fn result(id: &Value, ok: bool) -> CheckResult {
    CheckResult {
        id: id.as_str().expect("id").parse().expect("uuid"),
        ok,
        detail: (!ok).then(|| "nothing listens".into()),
        expires_at: None,
    }
}

fn port(name: &str, port: u16) -> Value {
    json!({"name": name, "probe": {"kind": "port", "port": port}})
}

async fn create(h: &Harness, body: Value) -> Value {
    let (s, v) = h.admin("POST", CHECKS, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v
}

async fn get(h: &Harness, uri: &str) -> Value {
    let (s, v) = h.admin("GET", uri, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

async fn state(h: &Harness) -> Value {
    get(h, &format!("{CHECKS}/results")).await["items"][0]["state"].clone()
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_check_reaches_the_host_and_its_result_comes_back(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let host = Host::new(&h).await;
    let db = create(&h, port("Database", 5432)).await;
    assert_eq!(db["severity"], "high");

    // An agent of an earlier version is not given checks it cannot run.
    assert_eq!(host.beat(None).await.checks, None);
    assert_eq!(state(&h).await, "unsupported");

    let plan = host
        .beat(Some(CheckReport::default()))
        .await
        .checks
        .expect("checks");
    assert_eq!(plan.checks.len(), 1);
    assert_eq!(plan.checks[0].probe, json!({"kind": "port", "port": 5432}));
    assert_eq!(state(&h).await, "waiting");

    let v = plan.version.as_str();
    let other = uuid::Uuid::new_v4().to_string();
    let sent = vec![result(&db["id"], false), result(&json!(other), false)];
    let sent = found(v, sent);
    assert_eq!(host.beat(sent.clone()).await.checks, None, "same checks");
    let all = get(&h, &format!("{CHECKS}/results")).await;
    assert_eq!(all["total"], 1, "a check the host does not have is ignored");
    assert_eq!(all["items"][0]["state"], "failing");
    assert_eq!(all["items"][0]["detail"], "nothing listens");
    let since = all["items"][0]["since"].clone();
    let failures = async || -> i16 {
        sqlx::query_scalar("SELECT failures FROM service_check_results")
            .fetch_one(&pool)
            .await
            .expect("row")
    };
    host.beat(sent).await;
    assert_eq!(failures().await, 1, "the same run, sent again");
    for _ in 0..3 {
        host.beat(found(v, vec![result(&db["id"], false)])).await;
    }
    assert_eq!(failures().await, 2);
    // A heartbeat without results changes nothing.
    host.beat(Some(CheckReport {
        version: v.into(),
        run: 0,
        ..CheckReport::default()
    }))
    .await;
    let one = &get(&h, &format!("{CHECKS}/results?state=failing&search=data")).await["items"][0];
    assert_eq!(one["since"], since, "still the same failure");
    let sum = &get(&h, CHECKS).await[0];
    assert_eq!(
        (&sum["hosts"], &sum["failing"], &sum["ok"]),
        (&json!(1), &json!(1), &json!(0))
    );

    host.beat(found(v, vec![result(&db["id"], true)])).await;
    assert_eq!((state(&h).await, failures().await), (json!("ok"), 0));

    // A silent host is not a working one.
    sqlx::query("UPDATE agents SET checks_at = now() - interval '1 day' WHERE id = $1")
        .bind(host.id)
        .execute(&pool)
        .await
        .expect("update");
    assert_eq!(state(&h).await, "stale");
    assert_eq!(get(&h, CHECKS).await[0]["ok"], 0);

    // Another probe: the old result says nothing about it, also when the
    // host sends it once more.
    let uri = format!("{CHECKS}/{}", db["id"].as_str().expect("id"));
    let (s, _) = h.admin("PUT", &uri, Some(port("Database", 5433))).await;
    assert_eq!(s, StatusCode::OK);
    let new = host.beat(found(v, vec![result(&db["id"], true)])).await;
    let new = new.checks.expect("new checks");
    assert_ne!(new.version, v);
    assert_eq!(state(&h).await, "waiting");

    let (s, _) = h.admin("DELETE", &uri, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let none = host.beat(found(&new.version, vec![])).await.checks;
    assert_eq!(none.map(|p| p.checks.len()), Some(0));
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE target_type = 'service_check' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        [
            "service_check.create",
            "service_check.update",
            "service_check.delete"
        ]
    );
}

/// An agent that does not know the check would report it as failing.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn log_files_are_checked_only_by_agents_that_can(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let host = Host::new(&h).await;
    let log = json!({"name": "Memory", "probe": {"kind": "log", "path": "/var/log/messages",
        "text": "Out of memory", "ignore_case": true}});
    let log = create(&h, log).await;
    assert_eq!(log["probe"]["minutes"], 15);
    let old = Some(CheckReport::default());
    assert_eq!(host.beat(old.clone()).await.checks, None);
    assert_eq!(state(&h).await, "unsupported");
    // Its other checks go on.
    let db = create(&h, port("Database", 5432)).await;
    let plan = host.beat(old).await.checks.expect("checks");
    assert_eq!(plan.checks.len(), 1);
    assert_eq!(json!(plan.checks[0].id), db["id"]);

    // After an update of the agent.
    let new = |version: &str, results| CheckReport {
        reads_logs: true,
        ..found(version, results).expect("report")
    };
    let plan = host.beat(Some(new(&plan.version, vec![]))).await.checks;
    let plan = plan.expect("checks");
    assert_eq!(plan.checks.len(), 2);
    let sent = vec![result(&log["id"], false), result(&db["id"], true)];
    let sent = new(&plan.version, sent);
    assert_eq!(host.beat(Some(sent)).await.checks, None);
    let failing = get(&h, &format!("{CHECKS}/results?state=failing")).await;
    assert_eq!(failing["total"], 1);
    assert_eq!(failing["items"][0]["name"], "Memory");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn only_hosts_in_scope_get_a_check(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let host = Host::new(&h).await;
    let (_, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "db"})))
        .await;
    let mut in_group = port("In group", 1);
    in_group["group_id"] = g["id"].clone();
    let group_check = create(&h, in_group.clone()).await;
    let mut staging = port("Staging", 2);
    staging["environment"] = json!("staging");
    create(&h, staging).await;
    let mut off = port("Off", 3);
    off["enabled"] = json!(false);
    create(&h, off).await;
    // One of another customer.
    let other = "00000000-0000-0000-0000-0000000000b0";
    for sql in [
        "INSERT INTO tenants (id, name) VALUES ($1::uuid, 'Other')",
        "INSERT INTO service_checks (tenant_id, name, probe, severity, updater_name) \
         VALUES ($1::uuid, 'x', '{\"kind\": \"port\", \"port\": 4}', 'high', 'x')",
    ] {
        sqlx::query(sql)
            .bind(other)
            .execute(&pool)
            .await
            .expect(sql);
    }
    assert_eq!(host.beat(Some(CheckReport::default())).await.checks, None);
    assert_eq!(get(&h, CHECKS).await.as_array().map(Vec::len), Some(3));

    let members = format!(
        "/api/v1/host-groups/{}/members",
        g["id"].as_str().expect("id")
    );
    let (s, _) = h
        .admin("PUT", &members, Some(json!({"agent_ids": [host.id]})))
        .await;
    assert!(s.is_success());
    let plan = host.beat(Some(CheckReport::default())).await.checks;
    let plan = plan.expect("checks");
    assert_eq!(plan.checks.len(), 1);
    assert_eq!(json!(plan.checks[0].id), group_check["id"]);

    // Without its group the check would run everywhere.
    let group = format!("/api/v1/host-groups/{}", g["id"].as_str().expect("id"));
    let (s, v) = h.admin("DELETE", &group, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn bad_checks_and_readers_are_refused(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for (field, value) in [
        ("name", json!(" ")),
        ("severity", json!("urgent")),
        ("environment", json!("No Spaces")),
        ("group_id", json!(uuid::Uuid::new_v4())),
        ("probe", json!({"kind": "command", "command": "id"})),
        ("probe", json!({"kind": "service", "name": "a; reboot"})),
        ("probe", json!({"kind": "port", "port": 0})),
        (
            "probe",
            json!({"kind": "port", "port": 1, "address": "192.0.2.1"}),
        ),
        (
            "probe",
            json!({"kind": "http", "port": 80, "path": "/ HTTP/1.1\r\nX: y"}),
        ),
        (
            "probe",
            json!({"kind": "http", "port": 80, "path": "/", "host": "a\r\nb"}),
        ),
        (
            "probe",
            json!({"kind": "certificate", "port": 1, "days": 999}),
        ),
        (
            "probe",
            json!({"kind": "log", "path": "/var/log/../../etc/shadow", "text": "root"}),
        ),
        (
            "probe",
            json!({"kind": "log", "path": "/var/log/messages", "text": "error", "minutes": 1}),
        ),
    ] {
        let mut body = port("x", 1);
        body[field] = value;
        let (s, v) = h.admin("POST", CHECKS, Some(body.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
    }
    let c = create(&h, port("One", 1)).await;
    let (s, _) = h.admin("POST", CHECKS, Some(port("One", 2))).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (_, roles) = h.admin("GET", "/api/v1/roles", None).await;
    let auditor = roles
        .as_array()
        .expect("roles")
        .iter()
        .find(|r| r["name"] == "auditor")
        .expect("auditor")["id"]
        .clone();
    let pw = "Initial-Passw0rd-123";
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "reader", "password": pw, "role_ids": [auditor]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "reader", pw).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let one = format!("{CHECKS}/{}", c["id"].as_str().expect("id"));
    for (method, uri, body, want) in [
        ("GET", CHECKS, None, StatusCode::OK),
        ("POST", CHECKS, Some(port("Two", 2)), StatusCode::FORBIDDEN),
        ("PUT", &one, Some(port("Two", 2)), StatusCode::FORBIDDEN),
        ("DELETE", &one, None, StatusCode::FORBIDDEN),
    ] {
        let (s, v) = json_req(&h.app, method, uri, body, auth).await;
        assert_eq!(s, want, "{method} {uri}: {v}");
    }

    sqlx::query(
        "INSERT INTO service_checks (name, probe, severity, updater_name) \
         SELECT 'n' || i, '{}', 'high', 'x' FROM generate_series(1, 99) i",
    )
    .execute(&pool)
    .await
    .expect("fill");
    let (s, v) = h.admin("POST", CHECKS, Some(port("Last", 1))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}
