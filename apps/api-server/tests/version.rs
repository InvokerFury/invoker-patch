//! The version in the sidebar, and who hears of a newer release.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;

#[sqlx::test(migrations = "../../migrations")]
async fn only_administrators_hear_of_a_newer_release(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let running = env!("CARGO_PKG_VERSION");
    let seen = async || h.admin("GET", "/api/v1/version", None).await.1;
    assert_eq!(seen().await, json!({"version": running, "newer": null}));

    let found = async |v: &str| {
        invoker_database::repo::server_release::set(&pool, v)
            .await
            .expect("set");
    };
    found(running).await;
    assert_eq!(seen().await["newer"], Value::Null);
    found("999.0.0").await;
    assert_eq!(seen().await["newer"], "999.0.0");

    // Somebody who cannot install it sees the version only.
    let (_, role) = h
        .admin(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "looks", "description": "", "permissions": ["hosts.read"]})),
        )
        .await;
    let (s, user) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "reader", "password": "A-Long-Passw0rd-x9", "role_ids": [role["id"]]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{role} {user}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("user");
    let (cookie, csrf) = login(&h.app, "reader", "A-Long-Passw0rd-x9").await;
    let asked = json_req(
        &h.app,
        "GET",
        "/api/v1/version",
        None,
        Some((&cookie, &csrf)),
    )
    .await;
    assert_eq!(
        asked,
        (StatusCode::OK, json!({"version": running, "newer": null}))
    );
    let (s, _) = json_req(&h.app, "GET", "/api/v1/version", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
