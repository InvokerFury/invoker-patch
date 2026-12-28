//! Alert dependencies: who may set them, and what is refused.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const URL: &str = "/api/v1/alert-dependencies";

async fn add(pool: &PgPool, sql: &'static str, name: &str) -> Uuid {
    sqlx::query_scalar(sql)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect(name)
}

async fn host(pool: &PgPool, name: &str) -> Uuid {
    add(pool, "INSERT INTO agents (machine_id, hostname, agent_version, last_seen_at) VALUES (md5($1), $1, '1', now()) RETURNING id", name).await
}

async fn check(pool: &PgPool, name: &str, kind: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO external_checks (name, target, severity, interval_secs, updater_name) \
         VALUES ($1, jsonb_build_object('kind', $2::text), 'high', 60, 'x') RETURNING id",
    )
    .bind(name)
    .bind(kind)
    .fetch_one(pool)
    .await
    .expect("check")
}

async fn switch(pool: &PgPool, name: &str) -> Uuid {
    add(pool, "INSERT INTO snmp_devices (name, access, secret, severity, interval_secs, updater_name) VALUES ($1, '{}', 'x', 'high', 60, 'x') RETURNING id", name).await
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_dependency_is_set_shown_changed_and_audited(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (core, web) = (switch(&pool, "core").await, host(&pool, "web").await);
    let shop = check(&pool, "shop", "website").await;
    let (_, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "rack"})))
        .await;
    let group = format!("/api/v1/host-groups/{}", g["id"].as_str().expect("id"));
    let front = json!({"kind": "device", "id": core});
    let body = json!({"front": front, "agent_ids": [web, web], "group_ids": [g["id"]], "check_ids": [shop]});
    let (s, d) = h.admin("POST", URL, Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    assert_eq!(
        d["front"],
        json!({"kind": "device", "id": core, "name": "core", "down": false})
    );
    assert_eq!(d["hosts"], json!([{"id": web, "name": "web"}]));
    assert_eq!(d["groups"][0]["name"], "rack");
    assert_eq!(d["checks"][0]["name"], "shop");
    let one = format!("{URL}/{}", d["id"].as_str().expect("id"));

    // One for each thing in front, and the group stays while it is named.
    let (s, v) = h.admin("POST", URL, Some(body)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = h.admin("DELETE", &group, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    sqlx::query("INSERT INTO alert_events (kind, severity, dedup_key, title, summary, details) \
                 VALUES ('network.device_down', 'high', 'd', 'd', 'd', jsonb_build_object('device_id', $1)), ('host.offline', 'high', 'x', 'x', 'x', '{}')")
        .bind(core)
        .execute(&pool)
        .await
        .expect("alert");
    let body = json!({"front": front, "check_ids": [shop]});
    // A check that expires instead is no longer shown, so the next change
    // does not name it.
    let changed = "UPDATE external_checks SET target = jsonb_build_object('kind', $1::text)";
    for (kind, n) in [("certificate", 0), ("website", 1)] {
        sqlx::query(changed)
            .bind(kind)
            .execute(&pool)
            .await
            .expect("kind");
        let (_, all) = h.admin("GET", URL, None).await;
        assert_eq!(all[0]["checks"].as_array().map(Vec::len), Some(n));
    }
    let (s, d) = h.admin("PUT", &one, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(
        (&d["front"]["down"], &d["hosts"]),
        (&json!(true), &json!([]))
    );
    assert_eq!(h.admin("DELETE", &group, None).await.0, StatusCode::OK);
    let (_, all) = h.admin("GET", URL, None).await;
    assert_eq!(all, json!([d]));

    assert_eq!(
        h.admin("DELETE", &one, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.admin("DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
    let audited: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE target_type = 'alert_dependency' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        audited,
        [
            "alert_dependency.create",
            "alert_dependency.update",
            "alert_dependency.delete"
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn what_is_refused_and_for_whom(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (core, web, db) = (
        switch(&pool, "core").await,
        host(&pool, "web").await,
        host(&pool, "db").await,
    );
    let shop = check(&pool, "shop", "website").await;
    let domain = check(&pool, "domain", "domain").await;
    let front = |kind: &str, id: Uuid| json!({"kind": kind, "id": id});
    for (body, why) in [
        (json!({"front": front("device", core)}), "at least one"),
        (
            json!({"front": front("host", core), "agent_ids": [web]}),
            "in front does not exist",
        ),
        (
            json!({"front": front("check", domain), "agent_ids": [web]}),
            "in front does not exist",
        ),
        (
            json!({"front": front("device", core), "check_ids": [domain]}),
            "website or port",
        ),
        (
            json!({"front": front("device", core), "agent_ids": [Uuid::new_v4()]}),
            "a host",
        ),
        (
            json!({"front": front("host", web), "agent_ids": [web, db]}),
            "behind itself",
        ),
    ] {
        let (s, v) = h.admin("POST", URL, Some(body.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
        assert!(v.to_string().contains(why), "{body}: {v}");
    }

    // The web server is behind the switch, the shop behind the web server.
    for body in [
        json!({"front": front("device", core), "agent_ids": [web]}),
        json!({"front": front("host", web), "check_ids": [shop]}),
    ] {
        let (s, v) = h.admin("POST", URL, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    let circle = json!({"front": front("check", shop), "device_ids": [core]});
    let (s, v) = h.admin("POST", URL, Some(circle)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("by way of another"), "{v}");
    let (_, all) = h.admin("GET", URL, None).await;
    assert_eq!(all.as_array().map(Vec::len), Some(2));

    // An auditor may look.
    let role: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'auditor'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let user =
        json!({"username": "reader", "password": "Initial-Passw0rd-123", "role_ids": [role]});
    let (s, u) = h.admin("POST", "/api/v1/users", Some(user)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "reader", "Initial-Passw0rd-123").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    assert_eq!(
        json_req(&h.app, "GET", URL, None, auth).await.0,
        StatusCode::OK
    );
    let one = format!("{URL}/{}", all[0]["id"].as_str().expect("id"));
    let body = json!({"front": front("device", core), "agent_ids": [db]});
    for (method, uri, body) in [
        ("POST", URL, Some(body.clone())),
        ("PUT", one.as_str(), Some(body)),
        ("DELETE", one.as_str(), None),
    ] {
        let (s, v) = json_req(&h.app, method, uri, body, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method}: {v}");
    }
}
