//! Limits of the alerts on hosts: what may be set, by whom, and what stays.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;

const URL: &str = "/api/v1/alert-limits";

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn limits_are_set_for_all_hosts_and_for_a_group(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let put = async |b: Value| h.admin("PUT", URL, Some(b)).await;
    let (s, v) = h.admin("GET", URL, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["settings"].as_array().map(Vec::len), Some(12));
    assert_eq!(
        v["settings"][0],
        json!({"name": "cpu_alert_percent", "min": 50.0, "max": 100.0, "whole": true, "default": 90.0})
    );
    assert_eq!((&v["general"], &v["groups"]), (&Value::Null, &json!([])));

    let (_, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "db"})))
        .await;
    let general = json!({"cpu_alert_percent": 80, "load_alert_per_core": 1.5});
    assert_eq!(put(json!({"limits": general})).await.0, StatusCode::OK);
    let own = json!({"group_id": g["id"], "limits": {"memory_alert_percent": 0}});
    assert_eq!(put(own.clone()).await.0, StatusCode::OK);
    // The same again changes nothing, and is not audited.
    let (_, v) = put(own).await;
    assert_eq!(
        v["general"]["limits"],
        json!({"cpu_alert_percent": 80.0, "load_alert_per_core": 1.5})
    );
    assert_eq!(v["groups"][0]["group_name"], "db");
    assert_eq!(
        v["groups"][0]["limits"],
        json!({"memory_alert_percent": 0.0})
    );
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'alert_limits.update'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(audited, 2);

    for bad in [
        json!({"limits": {"cpu_alert_percent": 49}}),
        json!({"limits": {"cpu_alert_percent": 90.5}}),
        json!({"limits": {"cpu_alert_percent": -1}}),
        json!({"limits": {"clock_alert_secs": 241}}),
        // A host is offline only after 5 minutes here.
        json!({"limits": {"offline_alert_minutes": 4}}),
        json!({"limits": {"base_backoff_secs": 1}}),
        json!({"limits": {"cpu_alert_percent": null}}),
        json!({"group_id": uuid::Uuid::new_v4(), "limits": {"cpu_alert_percent": 90}}),
        json!({"group": "db", "limits": {}}),
    ] {
        let (s, v) = put(bad.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad} {v}");
    }

    let group = format!("/api/v1/host-groups/{}", g["id"].as_str().expect("id"));
    assert_eq!(
        h.admin("DELETE", &group, None).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        put(json!({"group_id": g["id"], "limits": {}})).await.1["groups"],
        json!([])
    );
    assert!(h.admin("DELETE", &group, None).await.0.is_success());

    // An auditor sees them and changes none.
    let role: uuid::Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'auditor'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let user =
        json!({"username": "reader", "password": "Initial-Passw0rd-123", "role_ids": [role]});
    assert_eq!(
        h.admin("POST", "/api/v1/users", Some(user)).await.0,
        StatusCode::CREATED
    );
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
    let body = Some(json!({"limits": {}}));
    assert_eq!(
        json_req(&h.app, "PUT", URL, body, auth).await.0,
        StatusCode::FORBIDDEN
    );
}
