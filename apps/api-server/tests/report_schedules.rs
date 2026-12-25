//! Scheduled report API: validation, permissions, audit and the guards on
//! deleting what a schedule uses.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use serde_json::{Value, json};
use sqlx::PgPool;

const PATH: &str = "/api/v1/report-schedules";

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn schedules(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let call = async |m: &str, uri: &str, b: Option<Value>| {
        json_req(&h.app, m, uri, b, Some((&h.cookie, &h.csrf))).await
    };
    let channel = async |name: &str, kind: &str, settings: Value| -> String {
        sqlx::query_scalar::<_, uuid::Uuid>(
            "INSERT INTO notification_channels (name, kind, settings) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(name)
        .bind(kind)
        .bind(settings)
        .fetch_one(&pool)
        .await
        .expect("channel")
        .to_string()
    };
    let mail = channel(
        "mail",
        "email",
        json!({"host": "localhost", "port": 25, "tls": "none", "from": "a@example.com", "to": ["b@example.com"]}),
    )
    .await;
    let ntfy = channel(
        "ntfy",
        "ntfy",
        json!({"server": "https://ntfy.sh", "topic": "t"}),
    )
    .await;
    let (s, g) = call("POST", "/api/v1/host-groups", Some(json!({"name": "web"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");

    let good = json!({"name": "Weekly", "kind": "vulnerabilities", "format": "pdf", "group_id": g["id"],
        "severity": "critical", "period_days": 7, "frequency": "weekly", "weekday": 1, "hour": 8, "minute": 0,
        "timezone": "Asia/Jakarta", "channel_id": mail, "recipients": ["ciso@example.com"]});
    for (field, value) in [
        ("name", json!(" ")),
        ("kind", json!("secrets")),
        ("format", json!("exe")),
        ("severity", json!("urgent")),
        ("period_days", json!(0)),
        ("frequency", json!("hourly")),
        ("weekday", json!(8)),
        ("weekday", json!(null)),
        ("hour", json!(24)),
        ("timezone", json!("Mars/Base")),
        ("channel_id", json!(ntfy)),
        ("channel_id", json!(uuid::Uuid::new_v4())),
        ("group_id", json!(uuid::Uuid::new_v4())),
        ("recipients", json!(["not an address"])),
    ] {
        let mut b = good.clone();
        b[field] = value;
        let (s, r) = call("POST", PATH, Some(b.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {b} {r}");
    }
    let (s, c) = call("POST", PATH, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(
        (&c["channel_name"], &c["enabled"]),
        (&json!("mail"), &json!(true))
    );
    assert!(
        c["next_run_at"]
            .as_str()
            .expect("time")
            .ends_with("T01:00:00Z"),
        "{c}"
    );
    let (s, _) = call("POST", PATH, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT, "same name");

    // The channel and the group cannot disappear under the schedule.
    let (s, _) = call(
        "DELETE",
        &format!("/api/v1/notification-channels/{mail}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let group = format!("/api/v1/host-groups/{}", g["id"].as_str().expect("id"));
    let (s, r) = call("DELETE", &group, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(r.to_string().contains("Weekly"), "{r}");

    let one = format!("{PATH}/{}", c["id"].as_str().expect("id"));
    let (s, r) = call("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let mut off = good.clone();
    off["enabled"] = json!(false);
    let (s, r) = call("PUT", &one, Some(off)).await;
    assert_eq!((s, &r["enabled"]), (StatusCode::OK, &json!(false)));
    let (s, _) = call("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Reading needs reports.read, changing notifications.write as well.
    let role: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE lower(name) LIKE '%auditor%'")
            .fetch_one(&pool)
            .await
            .expect("role");
    let user =
        json!({"username": "reader", "password": "Read-Only-Battery-Staple-9", "role_ids": [role]});
    let (s, u) = call("POST", "/api/v1/users", Some(user)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'reader'")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = common::login(&h.app, "reader", "Read-Only-Battery-Staple-9").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let (s, l) = json_req(&h.app, "GET", PATH, None, auth).await;
    assert_eq!((s, l.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    for (m, uri, b) in [
        ("POST", PATH, Some(good.clone())),
        ("PUT", one.as_str(), Some(good.clone())),
        ("DELETE", one.as_str(), None),
    ] {
        let (s, _) = json_req(&h.app, m, uri, b, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {uri}");
    }

    let (s, _) = call("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call("DELETE", &group, None).await;
    assert!(s.is_success(), "{s}");
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE action LIKE 'report_schedule.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        [
            "report_schedule.create",
            "report_schedule.run",
            "report_schedule.update",
            "report_schedule.delete"
        ]
    );
}
