//! Customers as the operator of the installation manages them. That they stay
//! apart is tested in `security.rs`.

mod common;

use axum::http::StatusCode;
use common::{Harness, agent_post, client, json_req, login, nonce, pkg, report};
use invoker_agent_protocol::{AdvisoryRef, AvailableUpdate, EnrollResponse, UpdateStatus, paths};
use invoker_database::scope;
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;

const FIRST_PW: &str = "Initial-Passw0rd-123";
const NEW_PW: &str = "Chosen-Passw0rd-456";

fn acme() -> Value {
    json!({"name": " Acme ", "admin": {"username": "acme-admin", "email": "it@acme.example", "password": FIRST_PW}})
}

async fn try_login(h: &Harness, password: &str) -> StatusCode {
    let body = json!({"username": "acme-admin", "password": password});
    json_req(&h.app, "POST", "/api/v1/auth/login", Some(body), None)
        .await
        .0
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_operator_adds_a_customer_that_starts_empty(pool: PgPool) {
    let h = Harness::new(&pool).await;
    h.new_token(1).await;
    let (s, t) = h.admin("POST", "/api/v1/tenants", Some(acme())).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert_eq!(
        (&t["name"], &t["users"], &t["hosts"], &t["is_operator"]),
        (&json!("Acme"), &json!(1), &json!(0), &json!(false))
    );

    // The name of the customer and the user names are unique.
    let mut again = acme();
    again["name"] = json!("ACME");
    again["admin"] = json!({"username": "someone", "password": FIRST_PW});
    let (s, v) = h.admin("POST", "/api/v1/tenants", Some(again)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let mut again = acme();
    again["name"] = json!("Another");
    let (s, v) = h.admin("POST", "/api/v1/tenants", Some(again)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    for (field, bad) in [
        ("name", json!("  ")),
        ("name", json!("x".repeat(129))),
        ("name", json!("a\u{202e}b")),
        ("admin", json!({"username": "weak", "password": "short"})),
        ("admin", json!({"username": "a b", "password": FIRST_PW})),
    ] {
        let mut body = json!({"name": "Bad", "admin": {"username": "bad", "password": FIRST_PW}});
        body[field] = bad;
        let (s, v) = h.admin("POST", "/api/v1/tenants", Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    }
    // Nothing is left of the attempts that failed.
    let (_, all) = h.admin("GET", "/api/v1/tenants", None).await;
    let names: Vec<&str> = all
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, ["Default", "Acme"]);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .expect("users");
    assert_eq!(users, 2);

    // The administrator has to choose a password and then sees only Acme.
    let (cookie, csrf) = login(&h.app, "acme-admin", FIRST_PW).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let (s, _) = json_req(&h.app, "GET", "/api/v1/users", None, auth).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let body = json!({"current_password": FIRST_PW, "new_password": NEW_PW});
    let (s, v) = json_req(&h.app, "POST", "/api/v1/auth/password", Some(body), auth).await;
    assert!(s.is_success(), "{v}");
    let (cookie, csrf) = login(&h.app, "acme-admin", NEW_PW).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let (_, me) = json_req(&h.app, "GET", "/api/v1/auth/me", None, auth).await;
    assert_eq!(
        (&me["operator"], &me["roles"]),
        (&json!(false), &json!(["administrator"]))
    );
    let (_, me) = h.admin("GET", "/api/v1/auth/me", None).await;
    assert_eq!(me["operator"], json!(true));
    let (_, users) = json_req(&h.app, "GET", "/api/v1/users", None, auth).await;
    assert_eq!(users["total"], json!(1), "{users}");
    let (_, tokens) = json_req(&h.app, "GET", "/api/v1/enrollment-tokens", None, auth).await;
    assert!(!tokens.to_string().contains("\"test\""), "{tokens}");

    // Each audit log has its own part.
    let (_, log) = json_req(&h.app, "GET", "/api/v1/audit-logs?limit=100", None, auth).await;
    let text = log.to_string();
    assert!(
        text.contains("users.create")
            && !text.contains("tenants.create")
            && !text.contains("\"admin\""),
        "{text}"
    );
    let (_, log) = h.admin("GET", "/api/v1/audit-logs?limit=100", None).await;
    let text = log.to_string();
    assert!(
        text.contains("tenants.create") && !text.contains("users.create"),
        "{text}"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_paused_customer_is_locked_out_and_gets_no_jobs(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, t) = h.admin("POST", "/api/v1/tenants", Some(acme())).await;
    let uri = format!("/api/v1/tenants/{}", t["id"].as_str().expect("id"));
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "acme-admin", FIRST_PW).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let job = "INSERT INTO agents (tenant_id, machine_id, hostname, agent_version) \
               SELECT id, md5('a'), 'acme-1', '0.7.0' FROM tenants WHERE name = 'Acme'; \
               INSERT INTO agent_jobs (agent_id, kind, operation, deadline) \
               SELECT id, 'collect_inventory', '{\"op\":\"collect_inventory\"}', now() + interval '1 day' FROM agents";
    sqlx::raw_sql(job).execute(&pool).await.expect("job");
    let agent: uuid::Uuid = sqlx::query_scalar("SELECT id FROM agents")
        .fetch_one(&pool)
        .await
        .expect("agent");
    let queued = async || -> String {
        sqlx::query_scalar("SELECT status FROM agent_jobs")
            .fetch_one(&pool)
            .await
            .expect("status")
    };

    let (s, t) = h
        .admin("PATCH", &uri, Some(json!({"is_active": false})))
        .await;
    assert_eq!((s, &t["is_active"]), (StatusCode::OK, &json!(false)), "{t}");
    let (s, _) = json_req(&h.app, "GET", "/api/v1/auth/me", None, auth).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(try_login(&h, FIRST_PW).await, StatusCode::UNAUTHORIZED);
    let mut conn = pool.acquire().await.expect("conn");
    let next = invoker_database::repo::patches::take_next(&mut conn, agent).await;
    assert!(next.expect("take").is_none());
    assert_eq!(queued().await, "queued");

    let (s, _) = h
        .admin("PATCH", &uri, Some(json!({"is_active": true})))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(try_login(&h, FIRST_PW).await, StatusCode::OK);
    let next = invoker_database::repo::patches::take_next(&mut conn, agent).await;
    assert!(next.expect("take").is_some());

    // The operator would lock out everybody who could undo it.
    let own = format!(
        "/api/v1/tenants/{}",
        invoker_database::scope::DEFAULT_TENANT
    );
    let (s, _) = h
        .admin("PATCH", &own, Some(json!({"is_active": false})))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = h
        .admin(
            "PATCH",
            "/api/v1/tenants/00000000-0000-0000-0000-0000000000ff",
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// The server connects from inside the operator's network, so a customer may
/// only name addresses of the public internet.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn customers_cannot_reach_the_operators_network(pool: PgPool) {
    let mut h = Harness::new(&pool).await;
    let key = SecretBox::generate_key().expect("key");
    h.state = h
        .state
        .clone()
        .with_secrets(SecretBox::new(Some(&key), &[]).expect("box"));
    h.app = invoker_api::router(h.state.clone());
    let (s, _) = h.admin("POST", "/api/v1/tenants", Some(acme())).await;
    assert_eq!(s, StatusCode::CREATED);
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "acme-admin", FIRST_PW).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let inside = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", inside.local_addr().expect("address"));

    let targets = [
        (
            "/api/v1/notification-channels",
            json!({"name": "w", "settings": {"kind": "webhook", "url": url}}),
        ),
        (
            "/api/v1/notification-channels",
            json!({"name": "n", "settings": {"kind": "ntfy", "server": url, "topic": "alerts"}}),
        ),
        (
            "/api/v1/integrations",
            json!({"name": "z", "settings": {"kind": "zabbix", "url": url}, "secret": "0123456789abcdef0123456789abcdef"}),
        ),
    ];
    for (uri, body) in &targets {
        let (s, v) = json_req(&h.app, "POST", uri, Some(body.clone()), auth).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let test = format!("{uri}/{}/test", v["id"].as_str().expect("id"));
        let (s, v) = json_req(&h.app, "POST", &test, Some(json!({})), auth).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v.to_string().contains("private network"), "{v}");
    }
    let wait = std::time::Duration::from_millis(100);
    assert!(tokio::time::timeout(wait, inside.accept()).await.is_err());

    // The operator may.
    let (uri, body) = &targets[0];
    let (_, v) = h.admin("POST", uri, Some(body.clone())).await;
    let test = format!("{uri}/{}/test", v["id"].as_str().expect("id"));
    let (_, came) = tokio::join!(h.admin("POST", &test, Some(json!({}))), async {
        // Closed again, so the test ends.
        tokio::time::timeout(std::time::Duration::from_secs(5), inside.accept())
            .await
            .is_ok()
    });
    assert!(came);
}

/// What a host says about its system and its updates is not shown to others.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn reports_of_a_host_stay_with_its_customer(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (s, _) = h.admin("POST", "/api/v1/tenants", Some(acme())).await;
    assert_eq!(s, StatusCode::CREATED);
    sqlx::raw_sql(
        "UPDATE users SET must_change_password = false; \
         INSERT INTO vendor_advisories (id, kind, severity, source) VALUES ('RLSA-1', 'security', 'critical', 'osv_rocky')",
    )
    .execute(&pool)
    .await
    .expect("rows");
    let (cookie, csrf) = login(&h.app, "acme-admin", FIRST_PW).await;
    let acme = Some((cookie.as_str(), csrf.as_str()));
    let port = h.start_listener().await;
    let first = h.new_token(1).await;
    let body = json!({"name": "acme", "max_uses": 1});
    let (_, other) = json_req(
        &h.app,
        "POST",
        "/api/v1/enrollment-tokens",
        Some(body),
        acme,
    )
    .await;

    let mut hosts = vec![];
    // The host of the other customer reports last, with made-up values.
    for (token, name, severity) in [
        (&first, "Rocky Linux", "important"),
        (&other, "Made up", "low"),
    ] {
        let (s, e, key) = h.enroll(token["secret"].as_str().expect("secret")).await;
        assert_eq!(s, StatusCode::OK, "{e}");
        let e: EnrollResponse = serde_json::from_value(e).expect("enrolled");
        let mut r = report(vec![pkg("bash", "5.1", "1")], 'a');
        r.facts.os.name = name.into();
        r.facts.os.pretty_name = name.into();
        r.update_status = Some(UpdateStatus {
            state: "ok".into(),
            ..Default::default()
        });
        r.updates = vec![AvailableUpdate {
            name: "bash".into(),
            arch: "x86_64".into(),
            version: "5.1-2".into(),
            installed: Some("5.1-1".into()),
            repository: None,
            security: true,
            advisories: ["RLSA-1", "RLSA-2"]
                .map(|id| AdvisoryRef {
                    id: id.into(),
                    kind: "security".into(),
                    severity: Some(severity.into()),
                })
                .to_vec(),
        }];
        let c = client(&e, &key);
        let answer = agent_post(&c, port, paths::INVENTORY, &r, &nonce())
            .await
            .expect("sent");
        assert!(answer.status().is_success(), "{}", answer.status());
        hosts.push(e.agent_id);
    }

    let (_, v) = h
        .admin("GET", &format!("/api/v1/hosts/{}", hosts[0]), None)
        .await;
    let text = v.to_string();
    assert!(text.contains("Rocky") && !text.contains("Made up"), "{v}");
    let severities: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT id, severity FROM vendor_advisories")
            .fetch_all(&pool)
            .await
            .expect("advisories");
    assert_eq!(severities, [("RLSA-1".into(), Some("critical".into()))]);
    // The vendor's own word counts first, also for the host that lied.
    let updates = format!("/api/v1/hosts/{}/updates", hosts[1]);
    let (_, v) = json_req(&h.app, "GET", &updates, None, acme).await;
    assert_eq!(v["items"][0]["severity"], json!("critical"), "{v}");
    sqlx::query("DELETE FROM vendor_advisories")
        .execute(&pool)
        .await
        .expect("no feed");
    let (_, v) = json_req(&h.app, "GET", &updates, None, acme).await;
    assert_eq!(v["items"][0]["severity"], json!("low"), "{v}");
    let (_, v) = h
        .admin("GET", &format!("/api/v1/hosts/{}/updates", hosts[0]), None)
        .await;
    assert_eq!(v["items"][0]["severity"], json!("important"), "{v}");
}

/// A browser that two people share, of two customers.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_login_ends_the_session_of_another_customer(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (s, t) = h.admin("POST", "/api/v1/tenants", Some(acme())).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let body = json!({"username": "acme-admin", "password": FIRST_PW});
    let auth = Some((h.cookie.as_str(), ""));
    let (s, v) = json_req(&h.app, "POST", "/api/v1/auth/login", Some(body), auth).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = h.admin("GET", "/api/v1/auth/me", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// With one plan for all values, PostgreSQL reads whole tables for a query
/// whose filter is set, while the reports of hosts are faster with it. See
/// docs/operations/capacity.md.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn requests_of_people_are_planned_for_their_values(pool: PgPool) {
    async fn mode(pool: &PgPool) -> String {
        sqlx::query_scalar("SHOW plan_cache_mode")
            .fetch_one(pool)
            .await
            .expect("mode")
    }
    assert_eq!(mode(&scope::open_copy(&pool)).await, "force_custom_plan");
    // The same connection serves both in turn.
    let api = scope::closed_copy(&pool);
    for _ in 0..2 {
        assert_eq!(scope::request(mode(&api)).await, "force_custom_plan");
        assert_eq!(scope::host(mode(&api)).await, "auto");
    }
}
