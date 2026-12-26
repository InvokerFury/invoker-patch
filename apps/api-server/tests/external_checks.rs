//! External checks: what may be entered, and who may do so.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;

const CHECKS: &str = "/api/v1/aiops/external-checks";

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn checks_are_kept_in_one_form_and_audited(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let body = |target: Value| json!({"name": "Shop", "target": target});
    let (s, c) = h
        .admin(
            "POST",
            CHECKS,
            Some(body(
                json!({"kind": "website", "url": " HTTPS://Shop.Example.COM#top"}),
            )),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(c["target"]["url"], "https://shop.example.com/");
    assert_eq!(c["interval_secs"], 300);
    assert_eq!(c["state"], Value::Null);
    let one = format!("{CHECKS}/{}", c["id"].as_str().expect("id"));

    let (s, _) = h
        .admin("POST", CHECKS, Some(body(c["target"].clone())))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "the name is used");
    for bad in [
        json!({"name": "", "target": c["target"]}),
        json!({"name": "a\nb", "target": c["target"]}),
        json!({"name": "x", "target": {"kind": "website", "url": "javascript:alert(1)"}}),
        json!({"name": "x", "target": {"kind": "website", "url": "https://u:p@x.example/"}}),
        json!({"name": "x", "target": {"kind": "run", "command": "id"}}),
        json!({"name": "x", "target": c["target"], "severity": "info"}),
        json!({"name": "x", "target": c["target"], "interval_secs": 59}),
        json!({"name": "x", "target": {"kind": "domain", "domain": "example.com", "days": 30}, "interval_secs": 300}),
        json!({"name": "x", "target": c["target"], "tenant_id": "x"}),
    ] {
        let (s, v) = h.admin("POST", CHECKS, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }

    let domain = json!({"name": "Domain", "target": {"kind": "domain", "domain": "Example.co.id", "days": 30}, "enabled": false});
    let (s, c) = h.admin("PUT", &one, Some(domain)).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["target"]["domain"], "example.co.id");
    let (s, v) = h.admin("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "it is off: {v}");
    sqlx::query("UPDATE external_checks SET enabled = true")
        .execute(&pool)
        .await
        .expect("on");
    let (s, _) = h.admin("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, v) = h
        .admin("GET", &format!("{one}/history?days=30"), None)
        .await;
    assert_eq!((s, v), (StatusCode::OK, json!([])));
    let (s, _) = h
        .admin("GET", &format!("{one}/history?days=91"), None)
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, _) = h.admin("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = h.admin("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE action LIKE 'external_check.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        [
            "external_check.create",
            "external_check.update",
            "external_check.delete"
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn reading_and_changing_need_their_permissions(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let body = json!({"name": "x", "target": {"kind": "port", "host": "x.example", "port": 25}});
    let (s, c) = h.admin("POST", CHECKS, Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let one = format!("{CHECKS}/{}", c["id"].as_str().expect("id"));
    let role: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE name = 'security_analyst'")
            .fetch_one(&pool)
            .await
            .expect("role");
    let new = json!({"username": "reader", "password": "Initial-Passw0rd-123", "role_ids": [role]});
    let (s, u) = h.admin("POST", "/api/v1/users", Some(new)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "reader", "Initial-Passw0rd-123").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let (s, all) = json_req(&h.app, "GET", CHECKS, None, auth).await;
    assert_eq!((s, all.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    for (method, uri, body) in [
        ("POST", CHECKS.to_owned(), Some(body.clone())),
        ("PUT", one.clone(), Some(body)),
        ("DELETE", one.clone(), None),
        ("POST", format!("{one}/run"), None),
    ] {
        let (s, _) = json_req(&h.app, method, &uri, body, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}
