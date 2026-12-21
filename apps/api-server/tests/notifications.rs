//! Notification channel API: write-only credentials, validation, test
//! sends, delivery history and dead-letter requeue.

mod common;

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use common::{Harness, json_req};
use invoker_api::AppState;
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;

const TOKEN: &str = "987654321:AAF-secret_bot_token_abcdefghijkl";

type Calls = Arc<Mutex<Vec<(String, Value)>>>;

async fn mock_telegram() -> (String, Calls) {
    async fn send(
        State(calls): State<Calls>,
        Path(bot): Path<String>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let ok = body["chat_id"] == "-1001";
        calls.lock().expect("ok").push((bot, body));
        if ok {
            (StatusCode::OK, Json(json!({"ok": true, "result": {}})))
        } else {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "description": "Bad Request: chat not found"})),
            )
        }
    }
    let calls: Calls = Arc::default();
    let app = axum::Router::new()
        .route("/{bot}/sendMessage", axum::routing::post(send))
        .with_state(calls.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ok");
    let addr = l.local_addr().expect("ok");
    tokio::spawn(async move { axum::serve(l, app).await });
    (format!("http://{addr}"), calls)
}

/// The harness app, rebuilt with a master key and the mock Telegram API.
async fn setup(pool: &PgPool, with_key: bool) -> (Harness, axum::Router, Calls) {
    common::install_provider();
    let h = Harness::new(pool).await;
    let (api, calls) = mock_telegram().await;
    let mut cfg = (*h.state.cfg).clone();
    cfg.notifications.telegram_api_url = api;
    let mut state = AppState::new(pool.clone(), cfg, None);
    if with_key {
        state = state.with_secrets(
            SecretBox::new(Some(&SecretBox::generate_key().expect("ok")), &[]).expect("ok"),
        );
    }
    let app = invoker_api::router(state);
    (h, app, calls)
}

async fn call(
    h: &Harness,
    app: &axum::Router,
    m: &str,
    uri: &str,
    b: Option<Value>,
) -> (StatusCode, Value) {
    json_req(app, m, uri, b, Some((&h.cookie, &h.csrf))).await
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn credentials_are_write_only(pool: PgPool) {
    let (h, app, calls) = setup(&pool, true).await;

    // Validation: malformed token, missing token, bad chat id.
    let (s, b) = call(&h, &app, "POST", "/api/v1/notification-channels", Some(json!({
        "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1001"}, "secret": "not-a-token"
    }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, _) = call(
        &h,
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(json!({
            "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1001"}
        })),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, ch) = call(
        &h,
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(json!({
            "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1001"}, "secret": TOKEN
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    let id = ch["id"].as_str().expect("ok").to_owned();
    assert_eq!(ch["has_secret"], true);
    assert_eq!(ch["secret_hint"], "••••ijkl");
    assert!(!ch.to_string().contains("secret_bot_token"));

    // Stored sealed, not in clear.
    let stored: String = sqlx::query_scalar("SELECT secret FROM notification_channels")
        .fetch_one(&pool)
        .await
        .expect("ok");
    assert!(stored.starts_with("v1.") && !stored.contains("secret_bot_token"));

    // Duplicate name.
    let (s, b) = call(
        &h,
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(json!({
            "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1002"}, "secret": TOKEN
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");

    // Test send goes to Telegram with the stored token.
    let (s, r) = call(
        &h,
        &app,
        "POST",
        &format!("/api/v1/notification-channels/{id}/test"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r, json!({"sent": true, "error": null}));
    assert_eq!(calls.lock().expect("ok")[0].0, format!("bot{TOKEN}"));

    // Update without a secret keeps it; a new chat that Telegram refuses
    // makes the test report the reason, without the token.
    let (s, ch) = call(
        &h,
        &app,
        "PUT",
        &format!("/api/v1/notification-channels/{id}"),
        Some(json!({
            "name": "SecOps", "enabled": true, "settings": {"kind": "telegram", "chat_id": "-1009"}
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["has_secret"], true);
    let (_, r) = call(
        &h,
        &app,
        "POST",
        &format!("/api/v1/notification-channels/{id}/test"),
        None,
    )
    .await;
    assert_eq!(r["sent"], false);
    let err = r["error"].as_str().expect("ok");
    assert!(
        err.contains("chat not found") && !err.contains(TOKEN),
        "{err}"
    );

    // Kind cannot change; clearing the token of a Telegram channel is refused.
    let (s, _) = call(
        &h,
        &app,
        "PUT",
        &format!("/api/v1/notification-channels/{id}"),
        Some(json!({
            "name": "SecOps", "settings": {"kind": "email", "host": "smtp.example.com", "port": 587,
              "tls": "starttls", "from": "a@example.com", "to": ["b@example.com"]}
        })),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = call(&h, &app, "PUT", &format!("/api/v1/notification-channels/{id}"), Some(json!({
        "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1001"}, "clear_secret": true
    }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // Audit records never hold the credential.
    let audit: Vec<Value> = sqlx::query_scalar(
        "SELECT details FROM audit_logs WHERE action LIKE 'notification_channel.%'",
    )
    .fetch_all(&pool)
    .await
    .expect("ok");
    assert!(audit.len() >= 3);
    assert!(
        audit
            .iter()
            .all(|d| !d.to_string().contains("secret_bot_token"))
    );

    // A channel a rule sends to cannot be deleted.
    sqlx::query("INSERT INTO alert_rules (name, channel_ids) VALUES ('r', ARRAY[$1::uuid])")
        .bind(uuid::Uuid::parse_str(&id).expect("ok"))
        .execute(&pool)
        .await
        .expect("ok");
    let (s, b) = call(
        &h,
        &app,
        "DELETE",
        &format!("/api/v1/notification-channels/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(b.to_string().contains("alert rule"), "{b}");
    sqlx::query("DELETE FROM alert_rules")
        .execute(&pool)
        .await
        .expect("ok");
    let (s, _) = call(
        &h,
        &app,
        "DELETE",
        &format!("/api/v1/notification-channels/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn without_master_key_credentials_are_refused(pool: PgPool) {
    let (h, app, _) = setup(&pool, false).await;
    let (s, b) = call(
        &h,
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(json!({
            "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1001"}, "secret": TOKEN
        })),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(b.to_string().contains("master key"), "{b}");
    // An unauthenticated SMTP relay on localhost needs no credential.
    let (s, b) = call(&h, &app, "POST", "/api/v1/notification-channels", Some(json!({
        "name": "Relay", "settings": {"kind": "email", "host": "localhost", "port": 25, "tls": "none",
          "from": "patch@example.com", "to": ["secops@example.com"]}
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["has_secret"], false);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn deliveries_and_dead_letter_requeue(pool: PgPool) {
    let (h, app, _) = setup(&pool, true).await;
    let (_, ch) = call(
        &h,
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(json!({
            "name": "SecOps", "settings": {"kind": "telegram", "chat_id": "-1001"}, "secret": TOKEN
        })),
    )
    .await;
    let id = uuid::Uuid::parse_str(ch["id"].as_str().expect("ok")).expect("ok");
    sqlx::query("INSERT INTO alert_rules (name, channel_ids) VALUES ('r', ARRAY[$1::uuid])")
        .bind(id)
        .execute(&pool)
        .await
        .expect("ok");
    let mut tx = pool.begin().await.expect("ok");
    alerts::emit(
        &mut tx,
        &NewEvent {
            kind: "vulnerability.new".into(),
            severity: "critical".into(),
            dedup_key: "k".into(),
            title: "t".into(),
            summary: "s".into(),
            details: json!({}),
            ..NewEvent::default()
        },
    )
    .await
    .expect("ok");
    tx.commit().await.expect("ok");
    alerts::route_pending(&pool, 10).await.expect("ok");
    let (s, page) = call(
        &h,
        &app,
        "GET",
        "/api/v1/notification-deliveries?status=pending",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(page["total"], 1);
    let did = page["items"][0]["id"].as_i64().expect("ok");
    assert_eq!(page["items"][0]["channel_name"], "SecOps");

    // Only a dead letter can be requeued.
    let (s, _) = call(
        &h,
        &app,
        "POST",
        &format!("/api/v1/notification-deliveries/{did}/retry"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    alerts::mark_failed(&pool, did, id, "boom", None)
        .await
        .expect("ok");
    let (_, sum) = call(
        &h,
        &app,
        "GET",
        "/api/v1/notification-deliveries/summary",
        None,
    )
    .await;
    assert_eq!(sum, json!([{"status": "dead", "count": 1}]));
    let (s, _) = call(
        &h,
        &app,
        "POST",
        &format!("/api/v1/notification-deliveries/{did}/retry"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, page) = call(
        &h,
        &app,
        "GET",
        "/api/v1/notification-deliveries?status=pending",
        None,
    )
    .await;
    assert_eq!(page["total"], 1);
    let (s, _) = call(
        &h,
        &app,
        "GET",
        "/api/v1/notification-deliveries?status=bogus",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}
