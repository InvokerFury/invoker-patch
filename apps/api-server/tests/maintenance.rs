//! Maintenance periods: what may be entered, by whom, and where it shows.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const URL: &str = "/api/v1/maintenance-periods";

fn at(minutes: i64) -> String {
    (OffsetDateTime::now_utc() + Duration::minutes(minutes))
        .format(&Rfc3339)
        .expect("time")
}

async fn host(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, last_seen_at) VALUES (md5($1), $1, '1', now()) RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("host")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_period_is_planned_shown_ended_and_audited(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (web, _) = (host(&pool, "web").await, host(&pool, "db").await);
    for (kind, key) in [("host.offline", "o"), ("host.accounts_changed", "a")] {
        sqlx::query("INSERT INTO alert_events (agent_id, kind, severity, dedup_key, title, summary) VALUES ($1, $2, 'high', $3, $3, '')")
            .bind(web)
            .bind(kind)
            .bind(key)
            .execute(&pool)
            .await
            .expect("alert");
    }
    let (s, p) = h
        .admin(
            "POST",
            URL,
            Some(json!({"name": " Upgrade ", "ends_at": at(60), "agent_ids": [web, web]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    assert_eq!(p["name"], "Upgrade");
    assert_eq!(p["hosts"], json!([{"id": web, "name": "web"}]));
    assert_eq!(p["open_until"], p["ends_at"]);
    assert_eq!((&p["over"], &p["next_at"]), (&json!(false), &Value::Null));

    let get = async |uri: &str| h.admin("GET", uri, None).await.1;
    let hosts = get("/api/v1/hosts").await;
    assert_eq!(hosts["items"][0]["maintenance_until"], Value::Null, "db");
    assert_eq!(hosts["items"][1]["maintenance_until"], p["ends_at"]);
    assert_eq!(
        get(&format!("/api/v1/hosts/{web}")).await["maintenance_until"],
        p["ends_at"]
    );
    assert_eq!(
        get("/api/v1/overview").await["monitoring"]["in_maintenance"],
        1
    );
    let held = get("/api/v1/alerts?held=true").await;
    assert_eq!(
        (&held["total"], &held["items"][0]["title"]),
        (&json!(1), &json!("o"))
    );
    let others = get("/api/v1/alerts?held=false").await;
    assert_eq!(
        (&others["total"], &others["items"][0]["title"]),
        (&json!(1), &json!("a"))
    );

    // Its start stays, whatever is sent.
    let one = format!("{URL}/{}", p["id"].as_str().expect("id"));
    let (s, q) = h
        .admin("PUT", &one, Some(json!({"name": "Upgrade", "starts_at": at(30), "ends_at": at(90), "agent_ids": [web]})))
        .await;
    assert_eq!(s, StatusCode::OK, "{q}");
    assert_eq!(q["starts_at"], p["starts_at"]);

    let (s, q) = h.admin("POST", &format!("{one}/end"), None).await;
    assert_eq!((s, &q["over"]), (StatusCode::OK, &json!(true)), "{q}");
    assert_eq!(get("/api/v1/alerts?held=true").await["total"], 0);
    let again = json!({"name": "x", "ends_at": at(90), "everything": true});
    for (method, uri, body) in [
        ("POST", format!("{one}/end"), None),
        ("PUT", one.clone(), Some(again)),
    ] {
        let (s, v) = h.admin(method, &uri, body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{method} {uri}: {v}");
    }
    let (s, _) = h.admin("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = h.admin("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE target_type = 'maintenance_period' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        ["create", "update", "end", "delete"].map(|a| format!("maintenance_period.{a}"))
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn weekly_periods_and_what_is_refused(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let weekly = json!({"days_of_week": [7, 1, 7], "start_time": "23:00", "duration_minutes": 120, "utc_offset_minutes": 420});
    let (s, p) = h
        .admin(
            "POST",
            URL,
            Some(json!({"name": "Night", "weekly": weekly, "environments": ["staging"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    assert_eq!(
        (&p["days_of_week"], &p["start_time"]),
        (&json!([1, 7]), &json!("23:00"))
    );
    assert_ne!(p["next_at"], Value::Null);
    let (s, _) = h
        .admin(
            "POST",
            &format!("{URL}/{}/end", p["id"].as_str().expect("id")),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "a weekly one has no end");

    let stranger = Uuid::new_v4();
    for bad in [
        json!({"name": "", "ends_at": at(60), "everything": true}),
        json!({"name": "a\u{7}", "ends_at": at(60), "everything": true}),
        json!({"name": "x", "everything": true}),
        json!({"name": "x", "ends_at": at(-1), "everything": true}),
        json!({"name": "x", "starts_at": at(60), "ends_at": at(30), "everything": true}),
        json!({"name": "x", "ends_at": at(91 * 1440), "everything": true}),
        json!({"name": "x", "starts_at": at(400 * 1440), "ends_at": at(400 * 1440 + 5), "everything": true}),
        json!({"name": "x", "ends_at": at(60)}),
        json!({"name": "x", "ends_at": at(60), "weekly": weekly, "everything": true}),
        json!({"name": "x", "weekly": {"days_of_week": [8], "start_time": "23:00", "duration_minutes": 60}, "everything": true}),
        json!({"name": "x", "weekly": {"days_of_week": [1], "start_time": "25:00", "duration_minutes": 60}, "everything": true}),
        json!({"name": "x", "weekly": {"days_of_week": [1], "start_time": "23:00", "duration_minutes": 1441}, "everything": true}),
        json!({"name": "x", "ends_at": at(60), "agent_ids": [stranger]}),
        json!({"name": "x", "ends_at": at(60), "group_ids": [stranger]}),
        json!({"name": "x", "ends_at": at(60), "check_ids": [stranger]}),
        json!({"name": "x", "ends_at": at(60), "device_ids": [stranger]}),
        json!({"name": "x", "ends_at": at(60), "environments": ["No Such!"]}),
        json!({"name": "x", "ends_at": at(60), "everything": true, "tenant_id": stranger}),
    ] {
        let (s, v) = h.admin("POST", URL, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }

    // An auditor sees periods and changes none.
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
    let (s, v) = json_req(&h.app, "GET", URL, None, auth).await;
    assert_eq!((s, v.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    let body = json!({"name": "x", "ends_at": at(60), "everything": true});
    let one = format!("{URL}/{}", p["id"].as_str().expect("id"));
    for (method, uri, body) in [
        ("POST", URL.to_owned(), Some(body.clone())),
        ("PUT", one.clone(), Some(body)),
        ("POST", format!("{one}/end"), None),
        ("DELETE", one, None),
    ] {
        let (s, v) = json_req(&h.app, method, &uri, body, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_group_in_use_stays_and_a_new_scope_counts_from_now(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let web = host(&pool, "web").await;
    let (_, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "db"})))
        .await;
    let group = format!("/api/v1/host-groups/{}", g["id"].as_str().expect("id"));
    let mut body = json!({"name": "x", "ends_at": at(60), "group_ids": [g["id"]]});
    let (s, p) = h.admin("POST", URL, Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let one = format!("{URL}/{}", p["id"].as_str().expect("id"));
    let (s, v) = h.admin("DELETE", &group, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    let since = async || -> OffsetDateTime {
        sqlx::query_scalar("SELECT covers_since FROM maintenance_periods")
            .fetch_one(&pool)
            .await
            .expect("since")
    };
    let first = since().await;
    body["name"] = json!("y");
    body["ends_at"] = json!(at(90));
    assert_eq!(
        h.admin("PUT", &one, Some(body.clone())).await.0,
        StatusCode::OK
    );
    assert_eq!(since().await, first, "the same hosts at the same time");
    body["agent_ids"] = json!([web]);
    assert_eq!(h.admin("PUT", &one, Some(body)).await.0, StatusCode::OK);
    assert!(since().await > first);

    assert_eq!(
        h.admin("POST", &format!("{one}/end"), None).await.0,
        StatusCode::OK
    );
    let (s, v) = h.admin("DELETE", &group, None).await;
    assert!(s.is_success(), "it is over: {v}");
}
