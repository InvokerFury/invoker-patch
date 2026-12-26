//! Security incidents: related events become one, people decide what they
//! are, and every step stays on record.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use invoker_database::repo::incidents::{Placed, place_waiting};
use invoker_database::repo::security_events as events;
use invoker_security_events::json as parser;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

async fn source(h: &Harness, level: Option<&str>) -> Uuid {
    let mut b =
        json!({"name": format!("S{}", Uuid::new_v4()), "kind": "webhook", "format": "json"});
    if let Some(l) = level {
        b["incident_severity"] = json!(l);
    }
    let (s, v) = h.admin("POST", "/api/v1/soc/sources", Some(b)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["source"]["id"].as_str().expect("id").parse().expect("id")
}

fn event(rule: &str, host: &str, ip: &str) -> Value {
    json!({"id": Uuid::new_v4(), "title": format!("Rule {rule}"), "rule_id": rule, "host": host, "source_ip": ip,
        "severity": "high", "category": "authentication"})
}

/// One second between them, in this order.
async fn store(pool: &PgPool, source: Uuid, list: &[Value]) {
    let start = time::OffsetDateTime::now_utc().unix_timestamp() - 60;
    let list: Vec<_> = (start..)
        .zip(list)
        .map(|(at, v)| {
            let mut v = v.clone();
            v["time"] = json!(at);
            parser::parse(&v).expect("event")
        })
        .collect();
    let mut c = pool.acquire().await.expect("connection");
    events::store(&mut c, source, &list, 0, None)
        .await
        .expect("store");
}

async fn place(pool: &PgPool) -> Placed {
    place_waiting(pool, 100).await.expect("place")
}

async fn list(h: &Harness, query: &str) -> Vec<Value> {
    let (s, v) = h
        .admin("GET", &format!("/api/v1/soc/incidents?{query}"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["items"].as_array().expect("items").clone()
}

async fn detail(h: &Harness, id: &Value) -> Value {
    let uri = format!("/api/v1/soc/incidents/{}", id.as_str().expect("id"));
    let (s, v) = h.admin("GET", &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn post(h: &Harness, id: &Value, what: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("/api/v1/soc/incidents/{}/{what}", id.as_str().expect("id"));
    h.admin("POST", &uri, Some(body)).await
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn related_events_become_one_incident(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let src = source(&h, None).await;
    sqlx::query("INSERT INTO agents (machine_id, hostname, agent_version, criticality) VALUES (md5('a'), 'web-1', '0.7.0', 'critical')")
        .execute(&pool)
        .await
        .expect("agent");
    let mut quiet = event("9", "web-1", "8.8.8.8");
    quiet["severity"] = json!("medium");
    let mut worse = event("2", "WEB-1.example.com", "8.8.8.8");
    worse["severity"] = json!("critical");
    store(
        &pool,
        src,
        &[
            event("1", "web-1", "8.8.8.8"),
            event("1", "web-1", "9.9.9.9"),
            worse,
            quiet,
            // The same address and rule, but another host.
            event("1", "db-1", "8.8.8.8"),
            // Neither the same rule nor an outside address that they share.
            event("3", "web-1", "10.0.0.1"),
            event("4", "web-1", "10.0.0.1"),
        ],
    )
    .await;
    let p = place(&pool).await;
    assert_eq!((p.events, p.opened, p.muted), (6, 4, 0), "{p:?}");
    assert_eq!(place(&pool).await, Placed::default(), "nothing waits");
    let all = list(&h, "status=open").await;
    assert_eq!(all.len(), 4);
    let top = &all[0];
    assert_eq!(
        (&top["events"], &top["severity"], &top["host"]),
        (&json!(3), &json!("critical"), &json!("web-1")),
        "{top}"
    );
    assert!(top["agent_id"].is_string());
    let d = detail(&h, &top["id"]).await;
    let points: i64 = d["reasons"]
        .as_array()
        .expect("reasons")
        .iter()
        .map(|r| r["points"].as_i64().expect("points"))
        .sum();
    // Critical, different rules, a critical host.
    assert_eq!((points, &top["priority"]), (80, &json!(80)), "{d}");
    let mut why: Vec<&str> = d["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .map(|e| e["reason"].as_str().expect("reason"))
        .collect();
    why.sort_unstable();
    assert_eq!(why, ["address", "first", "rule"]);
    assert_eq!(
        d["steps"].as_array().expect("steps").len(),
        2,
        "opened, raised"
    );
    let numbers: Vec<i32> =
        sqlx::query_scalar("SELECT number FROM security_incidents ORDER BY number")
            .fetch_all(&pool)
            .await
            .expect("numbers");
    assert_eq!(numbers, [1, 2, 3, 4]);

    // A source can open incidents from another severity on, or none.
    let off = source(&h, Some("off")).await;
    let low = source(&h, Some("medium")).await;
    let mut e = event("5", "app-1", "8.8.8.8");
    e["severity"] = json!("medium");
    store(&pool, off, &[event("5", "app-1", "8.8.8.8")]).await;
    store(&pool, low, &[e]).await;
    assert_eq!(place(&pool).await.events, 1);

    // Also the source of an integration, which cannot be edited otherwise.
    sqlx::query("UPDATE security_sources SET kind = 'integration', format = NULL, token_hash = NULL WHERE id = $1")
        .bind(off)
        .execute(&pool)
        .await
        .expect("integration");
    let uri = format!("/api/v1/soc/sources/{off}/incident-severity");
    let (s, v) = h
        .admin("PUT", &uri, Some(json!({"incident_severity": "high"})))
        .await;
    assert_eq!(
        (s, &v["incident_severity"]),
        (StatusCode::OK, &json!("high")),
        "{v}"
    );
    let (s, _) = h
        .admin("PUT", &uri, Some(json!({"incident_severity": "all"})))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    store(&pool, off, &[event("6", "app-2", "8.8.8.8")]).await;
    assert_eq!(place(&pool).await.opened, 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn people_decide_and_the_record_stays(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let src = source(&h, None).await;
    store(&pool, src, &[event("1", "web-1", "8.8.8.8")]).await;
    place(&pool).await;
    let id = list(&h, "").await[0]["id"].clone();
    for bad in [
        json!({"status": "closed"}),
        json!({"status": "closed", "verdict": "benign"}),
        json!({"status": "closed", "verdict": "maybe", "note": "x"}),
        json!({"status": "contained", "verdict": "benign"}),
        json!({"status": "gone"}),
    ] {
        let (s, v) = post(&h, &id, "status", bad.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }
    let (s, _) = post(&h, &id, "status", json!({"status": "investigating"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post(&h, &id, "comments", json!({"text": "Asked the owner"})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let uri = format!(
        "/api/v1/soc/incidents/{}/assignees",
        id.as_str().expect("id")
    );
    let (_, people) = h.admin("GET", &uri, None).await;
    let me = people[0]["id"].clone();
    let (s, v) = post(&h, &id, "assignee", json!({"user_id": me})).await;
    assert_eq!((s, &v["assignee_id"]), (StatusCode::OK, &me));
    let (s, _) = post(&h, &id, "assignee", json!({"user_id": Uuid::new_v4()})).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let close = json!({"status": "closed", "verdict": "false_positive", "note": "Backup job"});
    let (s, v) = post(&h, &id, "status", close.clone()).await;
    assert_eq!(
        (s, &v["verdict"]),
        (StatusCode::OK, &json!("false_positive"))
    );
    let (s, _) = post(&h, &id, "status", close).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Events after that open a new one, which shows what became of the first.
    store(&pool, src, &[event("1", "web-1", "8.8.8.8")]).await;
    assert_eq!(place(&pool).await.opened, 1);
    let new = list(&h, "status=open").await;
    let d = detail(&h, &new[0]["id"]).await;
    assert_eq!(d["earlier"][0]["verdict"], "false_positive");
    assert_eq!(list(&h, "verdict=false_positive").await.len(), 1);
    assert_eq!(list(&h, "search=%232").await.len(), 1);

    let (s, _) = post(
        &h,
        &id,
        "status",
        json!({"status": "investigating", "note": "Again"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let d = detail(&h, &id).await;
    assert_eq!(d["incident"]["verdict"], Value::Null);
    let kinds: Vec<&str> = d["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|s| s["kind"].as_str().expect("kind"))
        .collect();
    assert_eq!(
        kinds,
        [
            "reopened", "closed", "assigned", "comment", "status", "opened"
        ]
    );
    let e = sqlx::query("UPDATE security_incident_steps SET text = 'x'")
        .execute(&pool)
        .await
        .expect_err("immutable");
    assert!(e.to_string().contains("immutable"), "{e}");
    let e = sqlx::query("DELETE FROM security_incident_steps")
        .execute(&pool)
        .await
        .expect_err("immutable");
    assert!(e.to_string().contains("immutable"), "{e}");
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action LIKE 'incident.%'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(audited, 5);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_muted_rule_opens_nothing_but_a_person_can(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let src = source(&h, None).await;
    store(&pool, src, &[event("1", "web-1", "8.8.8.8")]).await;
    place(&pool).await;
    let first = list(&h, "").await[0]["id"].clone();
    let ev = detail(&h, &first).await["evidence"][0]["event_id"].clone();
    let mute = json!({"event_id": ev, "days": 7, "reason": "Scanner of our own"});
    let (s, m) = h.admin("POST", "/api/v1/soc/mutes", Some(mute)).await;
    assert_eq!(
        (s, &m["host"]),
        (StatusCode::CREATED, &json!("web-1")),
        "{m}"
    );
    store(
        &pool,
        src,
        &[
            event("1", "web-1", "9.9.9.9"),
            event("1", "web-2", "9.9.9.9"),
        ],
    )
    .await;
    let p = place(&pool).await;
    assert_eq!((p.muted, p.opened), (1, 1));
    let (_, v) = h.admin("GET", "/api/v1/soc/mutes", None).await;
    assert_eq!(v["items"][0]["hits"], 1);

    // The muted event is there, and a person may want an incident of it.
    let (_, v) = h
        .admin("GET", "/api/v1/soc/events?ip=9.9.9.9&search=Rule", None)
        .await;
    let muted = v["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|e| e["host"] == "web-1")
        .expect("stored all the same")["id"]
        .clone();
    let open = json!({"event_id": muted});
    let (s, v) = h
        .admin("POST", "/api/v1/soc/incidents", Some(open.clone()))
        .await;
    assert_eq!(
        (s, &v["id"]),
        (StatusCode::OK, &first),
        "joins the open one"
    );
    let (s, v) = h.admin("POST", "/api/v1/soc/incidents", Some(open)).await;
    assert_eq!((s, &v["events"]), (StatusCode::OK, &json!(2)), "only once");
    let id = m["id"].as_str().expect("id");
    let (s, _) = h
        .admin("DELETE", &format!("/api/v1/soc/mutes/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    for days in [0, 366] {
        let b = json!({"event_id": ev, "days": days, "reason": "x"});
        let (s, _) = h.admin("POST", "/api/v1/soc/mutes", Some(b)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_auditor_reads_and_changes_nothing(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let src = source(&h, None).await;
    store(&pool, src, &[event("1", "web-1", "8.8.8.8")]).await;
    place(&pool).await;
    let id = list(&h, "").await[0]["id"].clone();
    let id = id.as_str().expect("id");
    sqlx::query(
        "INSERT INTO users (username, email, display_name, password_hash) \
         SELECT 'vera', 'vera@example.com', 'Vera', password_hash FROM users LIMIT 1",
    )
    .execute(&pool)
    .await
    .expect("user");
    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM users u, roles r \
         WHERE u.username = 'vera' AND r.name = 'auditor'",
    )
    .execute(&pool)
    .await
    .expect("role");
    let (cookie, csrf) = login(&h.app, "vera", common::ADMIN_PW).await;
    let ask = async |method: &str, uri: &str, body: Option<Value>| {
        json_req(&h.app, method, uri, body, Some((&cookie, &csrf)))
            .await
            .0
    };
    let base = format!("/api/v1/soc/incidents/{id}");
    assert_eq!(ask("GET", &base, None).await, StatusCode::OK);
    for (method, uri, body) in [
        (
            "POST",
            format!("{base}/status"),
            json!({"status": "contained"}),
        ),
        ("POST", format!("{base}/comments"), json!({"text": "x"})),
        ("POST", format!("{base}/assignee"), json!({"user_id": null})),
        (
            "POST",
            "/api/v1/soc/incidents".into(),
            json!({"event_id": Uuid::new_v4()}),
        ),
        (
            "POST",
            "/api/v1/soc/mutes".into(),
            json!({"event_id": Uuid::new_v4(), "days": 1, "reason": "x"}),
        ),
    ] {
        assert_eq!(
            ask(method, &uri, Some(body)).await,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn people_limited_to_groups_work_on_their_hosts(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let src = source(&h, None).await;
    sqlx::query(
        "INSERT INTO agents (machine_id, hostname, agent_version) \
         SELECT md5(n), n, '0.7.0' FROM unnest(ARRAY['web-1', 'db-1']) n",
    )
    .execute(&pool)
    .await
    .expect("agents");
    sqlx::raw_sql(
        "INSERT INTO users (username, email, display_name, password_hash, restricted_to_groups) \
           SELECT 'vera', 'vera@example.com', 'Vera', password_hash, TRUE FROM users LIMIT 1; \
         INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM users u, roles r \
           WHERE u.username = 'vera' AND r.name = 'security_analyst'; \
         INSERT INTO host_groups (name) VALUES ('web'); \
         INSERT INTO host_group_members (group_id, agent_id) SELECT g.id, a.id FROM host_groups g, agents a \
           WHERE a.hostname = 'web-1'; \
         INSERT INTO user_host_groups (user_id, group_id) SELECT u.id, g.id FROM users u, host_groups g \
           WHERE u.username = 'vera';",
    )
    .execute(&pool)
    .await
    .expect("a limited analyst");
    store(
        &pool,
        src,
        &[
            event("1", "web-1", "8.8.8.8"),
            event("1", "db-1", "8.8.8.8"),
        ],
    )
    .await;
    place(&pool).await;
    let (web, db) = (
        list(&h, "search=web-1").await,
        list(&h, "search=db-1").await,
    );
    let (web, db) = (&web[0]["id"], &db[0]["id"]);
    let (cookie, csrf) = login(&h.app, "vera", common::ADMIN_PW).await;
    for (id, status) in [(web, StatusCode::NO_CONTENT), (db, StatusCode::NOT_FOUND)] {
        let uri = format!(
            "/api/v1/soc/incidents/{}/comments",
            id.as_str().expect("id")
        );
        let body = Some(json!({"text": "Looking"}));
        let (s, v) = json_req(&h.app, "POST", &uri, body, Some((&cookie, &csrf))).await;
        assert_eq!(s, status, "{v}");
    }
    // Nobody is given what they could not open.
    let vera: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'vera'")
        .fetch_one(&pool)
        .await
        .expect("vera");
    let (s, _) = post(&h, web, "assignee", json!({"user_id": vera})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post(&h, db, "assignee", json!({"user_id": vera})).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_event_counts_once_and_a_mute_knows_its_host(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let src = source(&h, None).await;
    sqlx::query("INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('a'), 'web-1', '0.7.0')")
        .execute(&pool)
        .await
        .expect("agent");
    let many: Vec<Value> = (0..505).map(|_| event("1", "web-1", "8.8.8.8")).collect();
    store(&pool, src, &many).await;
    while place(&pool).await.events > 0 {}
    let i = list(&h, "").await[0].clone();
    assert_eq!(i["events"], 505);
    let beyond: Uuid = sqlx::query_scalar(
        "SELECT id FROM security_events WHERE id NOT IN (SELECT event_id FROM security_incident_events) LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("not kept as evidence");
    let open = json!({"event_id": beyond});
    let (s, v) = h.admin("POST", "/api/v1/soc/incidents", Some(open)).await;
    assert_eq!((s, &v["events"]), (StatusCode::OK, &json!(505)));

    let mute = json!({"event_id": beyond, "days": 1, "reason": "x"});
    let (s, _) = h.admin("POST", "/api/v1/soc/mutes", Some(mute)).await;
    assert_eq!(s, StatusCode::CREATED);
    store(&pool, src, &[event("1", "WEB-1.example.com", "8.8.8.8")]).await;
    assert_eq!(place(&pool).await.muted, 1);
}
