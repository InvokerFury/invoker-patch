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
    let mut state = AppState::new(invoker_database::scope::closed_copy(pool), cfg, None);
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
    assert_eq!(
        r,
        json!({"sent": true, "error": null, "response": "Telegram accepted it", "rules": 0})
    );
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

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn alert_rules_and_feed(pool: PgPool) {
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
    let ch = ch["id"].as_str().expect("id").to_owned();

    let (s, kinds) = call(&h, &app, "GET", "/api/v1/alert-kinds", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        kinds
            .as_array()
            .expect("kinds")
            .iter()
            .any(|k| k["kind"] == "vulnerability.kev")
    );

    // Validation.
    for (body, why) in [
        (
            json!({"name": "r", "min_severity": "high", "channel_ids": []}),
            "no channel",
        ),
        (
            json!({"name": "r", "min_severity": "urgent", "channel_ids": [ch]}),
            "severity",
        ),
        (
            json!({"name": "r", "min_severity": "high", "channel_ids": [ch], "event_kinds": ["rm.rf"]}),
            "kind",
        ),
        (
            json!({"name": "r", "min_severity": "high", "channel_ids": [uuid::Uuid::new_v4()]}),
            "unknown channel",
        ),
        (
            json!({"name": "r", "min_severity": "high", "channel_ids": [ch], "escalate_after_minutes": 30}),
            "escalation channels",
        ),
        (
            json!({"name": "r", "min_severity": "high", "channel_ids": [ch], "escalate_after_minutes": 1, "escalation_channel_ids": [ch]}),
            "minutes",
        ),
    ] {
        let (s, b) = call(&h, &app, "POST", "/api/v1/alert-rules", Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{why}: {b}");
    }
    let (s, rule) = call(
        &h,
        &app,
        "POST",
        "/api/v1/alert-rules",
        Some(json!({
            "name": "Critical to SecOps", "min_severity": "critical", "channel_ids": [ch, ch],
            "event_kinds": ["vulnerability.kev", "patch.failed"],
            "escalate_after_minutes": 60, "escalation_channel_ids": [ch]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{rule}");
    assert_eq!(
        rule["channel_ids"].as_array().expect("c").len(),
        1,
        "deduplicated"
    );
    let rid = rule["id"].as_str().expect("id").to_owned();
    let (s, _) = call(
        &h,
        &app,
        "POST",
        "/api/v1/alert-rules",
        Some(json!({
            "name": "Critical to SecOps", "min_severity": "high", "channel_ids": [ch]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, rule) = call(
        &h,
        &app,
        "PUT",
        &format!("/api/v1/alert-rules/{rid}"),
        Some(json!({
            "name": "Critical to SecOps", "min_severity": "high", "channel_ids": [ch],
            "muted_until": "2030-01-01T00:00:00Z"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rule}");
    assert_eq!(rule["muted_until"], "2030-01-01T00:00:00Z");
    assert_eq!(rule["escalate_after_minutes"], Value::Null);

    // The feed and acknowledgement.
    let mut tx = pool.begin().await.expect("tx");
    let id = alerts::emit(
        &mut tx,
        &NewEvent {
            kind: "vulnerability.kev".into(),
            severity: "critical".into(),
            dedup_key: "kev:web01".into(),
            title: "web01: 1 actively exploited vulnerability".into(),
            summary: "CVE-2024-3094".into(),
            details: json!({}),
            ..NewEvent::default()
        },
    )
    .await
    .expect("emit")
    .id();
    tx.commit().await.expect("commit");
    let (_, sum) = call(&h, &app, "GET", "/api/v1/alerts/summary", None).await;
    assert_eq!(sum, json!([{"severity": "critical", "count": 1}]));
    let (_, page) = call(
        &h,
        &app,
        "GET",
        "/api/v1/alerts?state=open&min_severity=high",
        None,
    )
    .await;
    assert_eq!(page["total"], 1);
    assert_eq!(
        page["items"][0]["title"],
        "web01: 1 actively exploited vulnerability"
    );

    // A read-only auditor sees alerts but cannot silence them.
    let auditor: uuid::Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'auditor'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let (s, u) = call(
        &h,
        &app,
        "POST",
        "/api/v1/users",
        Some(json!({
            "username": "auditor1", "password": "Read-Only-Battery-Staple-9", "role_ids": [auditor]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'auditor1'")
        .execute(&pool)
        .await
        .expect("pw");
    let (ac, acsrf) = common::login(&app, "auditor1", "Read-Only-Battery-Staple-9").await;
    let (s, _) = json_req(&app, "GET", "/api/v1/alerts", None, Some((&ac, &acsrf))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = json_req(
        &app,
        "POST",
        &format!("/api/v1/alerts/{id}/acknowledge"),
        None,
        Some((&ac, &acsrf)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = json_req(
        &app,
        "POST",
        "/api/v1/alert-rules",
        Some(json!({
            "name": "x", "min_severity": "high", "channel_ids": [ch]
        })),
        Some((&ac, &acsrf)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, _) = call(
        &h,
        &app,
        "POST",
        &format!("/api/v1/alerts/{id}/acknowledge"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(
        &h,
        &app,
        "POST",
        &format!("/api/v1/alerts/{id}/acknowledge"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, page) = call(&h, &app, "GET", "/api/v1/alerts?state=acknowledged", None).await;
    assert_eq!(page["items"][0]["acknowledged_by_name"], "admin");

    let (s, _) = call(
        &h,
        &app,
        "DELETE",
        &format!("/api/v1/alert-rules/{rid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn webhook_channels(pool: PgPool) {
    let (h, app, _) = setup(&pool, true).await;
    const PATH: &str = "/api/v1/notification-channels";
    let slack = "https://hooks.slack.com/services/T000/B000/SECRETVALUE";
    let teams = "https://prod-1.westeurope.logic.azure.com/workflows/a?sig=SECRETVALUE";
    let discord = "https://discord.com/api/webhooks/1/SECRETVALUE";

    for (kind, url) in [("slack", slack), ("teams", teams), ("discord", discord)] {
        // The URL is required and must belong to the service; the refusal
        // does not repeat it.
        let body = |secret: Option<&str>| json!({"name": kind, "settings": {"kind": kind}, "secret": secret});
        let (s, _) = call(&h, &app, "POST", PATH, Some(body(None))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        let other = "https://example.com/services/SECRETVALUE";
        let (s, b) = call(&h, &app, "POST", PATH, Some(body(Some(other)))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!b.to_string().contains("SECRETVALUE"), "{b}");
        let (s, b) = call(&h, &app, "POST", PATH, Some(body(Some(url)))).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        assert_eq!(b["kind"], kind);
    }

    // A generic webhook, delivered to a local receiver.
    let got: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = got.clone();
    let hook = axum::Router::new().fallback(
        move |headers: axum::http::HeaderMap, Json(b): Json<Value>| async move {
            assert!(headers.contains_key("x-invoker-signature"));
            log.lock().expect("ok").push(b);
            StatusCode::ACCEPTED
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ok");
    let url = format!("http://{}/hook", l.local_addr().expect("ok"));
    tokio::spawn(async move { axum::serve(l, hook).await });
    let settings = json!({"kind": "webhook", "url": url, "auth": "signature"});
    let (s, _) = call(
        &h,
        &app,
        "POST",
        PATH,
        Some(json!({"name": "hook", "settings": settings})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a signing key is required"
    );
    let (s, c) = call(
        &h,
        &app,
        "POST",
        PATH,
        Some(json!({"name": "hook", "settings": settings, "secret": "SECRETVALUE"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let one = format!("{PATH}/{}", c["id"].as_str().expect("ok"));
    let (_, r) = call(&h, &app, "POST", &format!("{one}/test"), None).await;
    assert_eq!(
        r,
        json!({"sent": true, "error": null, "response": "HTTP 202", "rules": 0})
    );
    assert_eq!(got.lock().expect("ok")[0]["title"], "Test notification");

    // The stored key does not go to another server, nor out in clear as a
    // bearer token, until it is entered again.
    for moved in [
        json!({"kind": "webhook", "url": "https://attacker.example/x", "auth": "signature"}),
        json!({"kind": "webhook", "url": url, "auth": "bearer"}),
    ] {
        let body = json!({"name": "hook", "settings": moved});
        let (s, b) = call(&h, &app, "PUT", &one, Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
        assert!(b.to_string().contains("enter the credential again"), "{b}");
    }
    let body = json!({"name": "renamed", "settings": settings});
    let (s, b) = call(&h, &app, "PUT", &one, Some(body)).await;
    assert_eq!((s, &b["has_secret"]), (StatusCode::OK, &json!(true)));

    // Switching the authentication off needs the key removed as well.
    let off = json!({"kind": "webhook", "url": url, "auth": "none"});
    let (s, _) = call(
        &h,
        &app,
        "PUT",
        &one,
        Some(json!({"name": "hook", "settings": off})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, c) = call(
        &h,
        &app,
        "PUT",
        &one,
        Some(json!({"name": "hook", "settings": off, "clear_secret": true})),
    )
    .await;
    assert_eq!((s, &c["has_secret"]), (StatusCode::OK, &json!(false)));

    // Internal addresses over plain http are refused.
    let bad = json!({"kind": "webhook", "url": "http://169.254.169.254/latest"});
    let (s, _) = call(
        &h,
        &app,
        "POST",
        PATH,
        Some(json!({"name": "meta", "settings": bad})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (_, list) = call(&h, &app, "GET", PATH, None).await;
    let audit: Vec<Value> = sqlx::query_scalar("SELECT details FROM audit_logs")
        .fetch_all(&pool)
        .await
        .expect("ok");
    let all = format!("{list}{audit:?}");
    assert!(!all.contains("SECRETVALUE"), "{all}");
}

/// Everything is set up in the wrong order: an alert, a channel whose test
/// arrives, and the rule last. Each step says what is still missing, and the
/// alert is sent in the end.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_alert_says_where_it_stopped(pool: PgPool) {
    let (h, app, _) = setup(&pool, true).await;
    let alerts::Emitted::New(event) = alerts::emit(
        &mut pool.acquire().await.expect("ok"),
        &NewEvent {
            kind: "host.load_high".into(),
            severity: "medium".into(),
            dedup_key: "load".into(),
            title: "web-1 is busy".into(),
            summary: "s".into(),
            ..NewEvent::default()
        },
    )
    .await
    .expect("ok") else {
        panic!("not new")
    };
    let trace = format!("/api/v1/alerts/{event}/trace");
    let health = "/api/v1/notifications/health";
    let problem = |h: &Value, p: &str| h["problems"].as_array().expect("ok").contains(&json!(p));

    let (s, t) = call(&h, &app, "GET", &trace, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (&t["stage"], &t["routed_at"]),
        (&json!("generated"), &Value::Null)
    );
    let (_, now) = call(&h, &app, "GET", health, None).await;
    assert!(problem(&now, "no_channel") && problem(&now, "worker_stuck"));

    // The test arrives, and says that alerts will not.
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
    let id = ch["id"].as_str().expect("ok").to_owned();
    let test = format!("/api/v1/notification-channels/{id}/test");
    let (_, r) = call(&h, &app, "POST", &test, None).await;
    assert_eq!((&r["sent"], &r["rules"]), (&json!(true), &json!(0)));
    let (_, list) = call(&h, &app, "GET", "/api/v1/notification-channels", None).await;
    assert!(list[0]["last_test_at"].is_string() && list[0]["last_test_error"].is_null());
    alerts::route_pending(&pool, 10).await.expect("ok");
    let (_, t) = call(&h, &app, "GET", &trace, None).await;
    assert_eq!(t["stage"], "unmatched");
    assert_eq!(t["rules"], json!([]));
    let (_, now) = call(&h, &app, "GET", health, None).await;
    assert!(problem(&now, "no_rule") && !problem(&now, "no_channel"));

    // A rule that is too strict is named with the reason.
    let rule = |name: &str, min: &str| {
        json!({"name": name, "event_kinds": [], "min_severity": min, "criticalities": [],
            "channel_ids": [id], "notify_recovery": true, "escalation_channel_ids": []})
    };
    let (s, _) = call(
        &h,
        &app,
        "POST",
        "/api/v1/alert-rules",
        Some(rule("strict", "high")),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    alerts::route_pending(&pool, 10).await.expect("ok");
    let (_, t) = call(&h, &app, "GET", &trace, None).await;
    assert_eq!(t["stage"], "unmatched");
    assert_eq!(t["rules"][0]["unmet"], json!(["severity"]));

    // One that matches sends the alert that was already open.
    call(
        &h,
        &app,
        "POST",
        "/api/v1/alert-rules",
        Some(rule("wide", "low")),
    )
    .await;
    alerts::route_pending(&pool, 10).await.expect("ok");
    let (_, t) = call(&h, &app, "GET", &trace, None).await;
    assert_eq!(t["stage"], "queued");
    assert_eq!(t["deliveries"][0]["channel_kind"], "telegram");
    let url = format!("/api/v1/notification-deliveries?event_id={event}");
    assert_eq!(call(&h, &app, "GET", &url, None).await.1["total"], 1);
    let none = "/api/v1/notification-deliveries?event_id=0";
    assert_eq!(call(&h, &app, "GET", none, None).await.1["total"], 0);
    let (_, feed) = call(&h, &app, "GET", "/api/v1/alerts", None).await;
    assert_eq!(feed["items"][0]["delivery_stage"], "queued");

    let (s, _) = call(&h, &app, "GET", "/api/v1/alerts/0/trace", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A channel that is saved with `all_alerts` needs no rule made by hand.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_channel_gets_every_alert_by_itself(pool: PgPool) {
    const CHANNELS: &str = "/api/v1/notification-channels";
    let (h, app, _) = setup(&pool, true).await;
    let emit = async |key: &str, severity: &str| {
        let e = NewEvent {
            kind: "patch.started".into(),
            severity: severity.into(),
            dedup_key: key.into(),
            title: key.into(),
            summary: "s".into(),
            ..NewEvent::default()
        };
        alerts::emit(&mut pool.acquire().await.expect("ok"), &e)
            .await
            .expect("ok");
        alerts::route_pending(&pool, 10).await.expect("ok");
    };
    let sent = async || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM notification_deliveries")
            .fetch_one(&pool)
            .await
            .expect("ok")
    };
    let body = |all: Option<bool>| {
        let mut b = json!({"name": "Ops", "settings": {"kind": "telegram", "chat_id": "-1001"}, "secret": TOKEN});
        if let Some(all) = all {
            b["all_alerts"] = json!(all);
        }
        Some(b)
    };
    emit("early", "info").await;
    let (s, c) = call(&h, &app, "POST", CHANNELS, body(Some(true))).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!((&c["all_alerts"], &c["rules"]), (&json!(true), &json!(1)));
    let one = format!("{CHANNELS}/{}", c["id"].as_str().expect("ok"));
    emit("late", "info").await;
    assert_eq!(sent().await, 2, "what was open, and what came after");

    // Saving it again, or without a word about it, changes nothing.
    for all in [Some(true), None] {
        let (_, c) = call(&h, &app, "PUT", &one, body(all)).await;
        assert_eq!((&c["all_alerts"], &c["rules"]), (&json!(true), &json!(1)));
    }
    let (_, c) = call(&h, &app, "PUT", &one, body(Some(false))).await;
    assert_eq!((&c["all_alerts"], &c["rules"]), (&json!(false), &json!(0)));
    emit("off", "critical").await;
    assert_eq!(sent().await, 2);

    // A rule that is muted stays automatic; one that is narrowed is not.
    call(&h, &app, "PUT", &one, body(Some(true))).await;
    let rules = async || call(&h, &app, "GET", "/api/v1/alert-rules", None).await.1;
    let mut r = rules().await[0].clone();
    assert_eq!(
        (&r["automatic"], &r["name"]),
        (&json!(true), &json!("All alerts: Ops"))
    );
    let uri = format!("/api/v1/alert-rules/{}", r["id"].as_str().expect("ok"));
    for field in ["id", "automatic", "created_at", "updated_at"] {
        r.as_object_mut().expect("ok").remove(field);
    }
    r["muted_until"] = json!("2099-01-01T00:00:00Z");
    let (s, v) = call(&h, &app, "PUT", &uri, Some(r.clone())).await;
    assert_eq!((s, &v["automatic"]), (StatusCode::OK, &json!(true)), "{v}");
    r["min_severity"] = json!("high");
    let (_, v) = call(&h, &app, "PUT", &uri, Some(r)).await;
    assert_eq!(v["automatic"], false);
    // That one is somebody's own, so the channel cannot go before it.
    let (s, _) = call(&h, &app, "DELETE", &one, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    call(&h, &app, "DELETE", &uri, None).await;
    call(&h, &app, "PUT", &one, body(Some(true))).await;
    let (s, _) = call(&h, &app, "DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(rules().await, json!([]));
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action IN ('alert_rule.create', 'alert_rule.delete') \
         AND details ? 'all_alerts_of_channel'",
    )
    .fetch_one(&pool)
    .await
    .expect("ok");
    assert_eq!(n, 5);
}

/// The rule that is made with a channel does not get in the way of others:
/// theirs escalates, and a problem that was told of is also told to be over
/// after the one was replaced by the other.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_rule_by_hand_works_next_to_the_automatic_one(pool: PgPool) {
    let (h, app, _) = setup(&pool, true).await;
    let channel = |name: &str, all: bool| {
        json!({"name": name, "settings": {"kind": "telegram", "chat_id": "-1001"},
               "secret": TOKEN, "all_alerts": all})
    };
    const CHANNELS: &str = "/api/v1/notification-channels";
    let ops = call(&h, &app, "POST", CHANNELS, Some(channel("Ops", true)))
        .await
        .1;
    let boss = call(&h, &app, "POST", CHANNELS, Some(channel("Boss", false)))
        .await
        .1;
    let rule = json!({"name": "Mine", "min_severity": "low", "channel_ids": [ops["id"]], "notify_recovery": false,
                      "escalate_after_minutes": 5, "escalation_channel_ids": [boss["id"]]});
    let (s, rule) = call(&h, &app, "POST", "/api/v1/alert-rules", Some(rule)).await;
    assert_eq!(s, StatusCode::CREATED, "{rule}");
    let event = |key: &str| NewEvent {
        kind: "host.offline".into(),
        severity: "high".into(),
        dedup_key: key.into(),
        title: key.into(),
        summary: "s".into(),
        ..NewEvent::default()
    };
    let emit = async |key: &str| {
        alerts::emit(&mut pool.acquire().await.expect("ok"), &event(key))
            .await
            .expect("ok");
        alerts::route_pending(&pool, 10).await.expect("ok");
    };
    let told = async |purpose: &str, recovery: bool| {
        sqlx::query_scalar::<_, String>(
            "SELECT c.name || ':' || e.dedup_key FROM notification_deliveries d \
             JOIN alert_events e ON e.id = d.event_id JOIN notification_channels c ON c.id = d.channel_id \
             WHERE d.purpose = $1 AND (e.recovery_of IS NOT NULL) = $2 ORDER BY d.id",
        )
        .bind(purpose)
        .bind(recovery)
        .fetch_all(&pool)
        .await
        .expect("ok")
    };
    let over = async |key: &str| {
        sqlx::query("UPDATE notification_deliveries SET status = 'sent'")
            .execute(&pool)
            .await
            .expect("ok");
        alerts::resolve(&mut pool.acquire().await.expect("ok"), key, &event(key))
            .await
            .expect("ok");
        alerts::route_pending(&pool, 10).await.expect("ok");
    };
    emit("one").await;
    sqlx::query(
        "UPDATE alert_events SET created_at = now() - interval '10 minutes', released_at = NULL",
    )
    .execute(&pool)
    .await
    .expect("ok");
    alerts::escalate_due(&pool).await.expect("ok");
    assert_eq!(told("escalation", false).await, ["Boss:one"]);
    over("one").await;
    let n = told("notify", true).await.len();
    assert_eq!(
        n, 1,
        "the channel that gets everything hears that it is over"
    );

    // Only the automatic rule told of this one. Then a rule takes its place.
    let uri = format!("/api/v1/alert-rules/{}", rule["id"].as_str().expect("ok"));
    call(&h, &app, "DELETE", &uri, None).await;
    emit("two").await;
    let one = format!("{CHANNELS}/{}", ops["id"].as_str().expect("ok"));
    call(&h, &app, "PUT", &one, Some(channel("Ops", false))).await;
    let next = json!({"name": "Next", "min_severity": "low", "channel_ids": [ops["id"]]});
    call(&h, &app, "POST", "/api/v1/alert-rules", Some(next)).await;
    over("two").await;
    assert_eq!(told("notify", true).await.len(), n + 1);
}

/// "KEV only" is about vulnerabilities. It does not keep back the other kinds
/// that the same rule names.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn kev_only_does_not_hold_back_an_offline_host(pool: PgPool) {
    let (h, app, _) = setup(&pool, true).await;
    let channel = json!({"name": "Ops", "settings": {"kind": "telegram", "chat_id": "-1001"}, "secret": TOKEN});
    let c = call(
        &h,
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(channel),
    )
    .await
    .1;
    let titles = async || {
        sqlx::query_scalar::<_, String>(
            "SELECT e.title FROM notification_deliveries d JOIN alert_events e ON e.id = d.event_id ORDER BY e.id",
        )
        .fetch_all(&pool)
        .await
        .expect("ok")
    };
    for (kinds, want) in [
        (
            json!(["host.offline", "vulnerability.critical"]),
            vec!["host.offline", "vulnerability.critical kev"],
        ),
        // Without kinds it stays a rule for known exploited vulnerabilities.
        (json!([]), vec!["vulnerability.critical kev"]),
    ] {
        sqlx::raw_sql("DELETE FROM alert_rules; DELETE FROM alert_events")
            .execute(&pool)
            .await
            .expect("ok");
        let rule = json!({"name": "Critical", "min_severity": "high", "kev_only": true,
                          "event_kinds": kinds, "channel_ids": [c["id"]]});
        let (s, r) = call(&h, &app, "POST", "/api/v1/alert-rules", Some(rule)).await;
        assert_eq!(s, StatusCode::CREATED, "{r}");
        for (kind, kev) in [
            ("host.offline", false),
            ("host.disk_full", false),
            ("vulnerability.critical", false),
            ("vulnerability.critical", true),
        ] {
            let title = format!("{kind}{}", if kev { " kev" } else { "" });
            let e = NewEvent {
                kind: kind.into(),
                severity: "critical".into(),
                dedup_key: title.clone(),
                title,
                summary: "s".into(),
                kev,
                ..NewEvent::default()
            };
            alerts::emit(&mut pool.acquire().await.expect("ok"), &e)
                .await
                .expect("ok");
        }
        alerts::route_pending(&pool, 10).await.expect("ok");
        assert_eq!(titles().await, want);
    }
}
