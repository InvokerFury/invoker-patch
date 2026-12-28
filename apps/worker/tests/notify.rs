//! Notification outbox against a real database and a mock Telegram API:
//! routing, deduplication, delivery, retries with backoff, dead letters,
//! suppression, escalation and recovery notices.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_config::NotificationConfig;
use invoker_database::repo::alerts::{self, Emitted, NewEvent};
use invoker_database::repo::channels::{self, NewChannel};
use invoker_secrets::SecretBox;
use invoker_worker::notify::{Notifier, channel_context};
use sqlx::PgPool;
use uuid::Uuid;

const TOKEN: &str = "123456789:AAH-test_token_0123456789abcdef";

#[derive(Clone, Default)]
struct Mock {
    /// (token from the path, chat_id, text) of every request.
    calls: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl Mock {
    fn calls_to(&self, chat: &str) -> Vec<String> {
        self.calls
            .lock()
            .expect("ok")
            .iter()
            .filter(|c| c.1 == chat)
            .map(|c| c.2.clone())
            .collect()
    }
}

/// Chat ids pick the behaviour: `ok-*` succeeds, `flaky` gets HTTP 500,
/// `kicked` gets 403 and `busy` gets 429 with retry_after.
async fn send_message(
    State(m): State<Mock>,
    Path(bot): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> (StatusCode, Json<serde_json::Value>) {
    let chat = body["chat_id"].as_str().unwrap_or_default().to_owned();
    let text = body["text"].as_str().unwrap_or_default().to_owned();
    m.calls.lock().expect("ok").push((
        bot.trim_start_matches("bot").to_owned(),
        chat.clone(),
        text,
    ));
    match chat.as_str() {
        c if c.starts_with("ok") => (
            StatusCode::OK,
            Json(serde_json::json!({"ok": true, "result": {}})),
        ),
        "kicked" => (
            StatusCode::FORBIDDEN,
            Json(
                serde_json::json!({"ok": false, "description": "Forbidden: bot was kicked from the group chat"}),
            ),
        ),
        "busy" => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(
                serde_json::json!({"ok": false, "description": "Too Many Requests", "parameters": {"retry_after": 120}}),
            ),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "description": "Internal Server Error"})),
        ),
    }
}

async fn mock_telegram() -> (String, Mock) {
    let mock = Mock::default();
    let app = axum::Router::new()
        .route("/{bot}/sendMessage", axum::routing::post(send_message))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ok");
    let addr = listener.local_addr().expect("ok");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), mock)
}

fn key() -> String {
    SecretBox::generate_key().expect("ok")
}

async fn notifier(pool: &PgPool, api: &str, secrets: &Arc<SecretBox>) -> Notifier {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Notifier::new(
        pool.clone(),
        NotificationConfig {
            max_attempts: 3,
            base_backoff_secs: 30,
            max_backoff_secs: 600,
            public_url: "https://patch.example.com".into(),
            telegram_api_url: api.into(),
            send_timeout_secs: 5,
            ..NotificationConfig::default()
        },
        secrets.clone(),
    )
    .expect("ok")
}

async fn channel(pool: &PgPool, secrets: &SecretBox, name: &str, chat: &str) -> Uuid {
    let settings = serde_json::json!({ "chat_id": chat });
    channel_of(pool, secrets, name, "telegram", settings).await
}

async fn channel_of(
    pool: &PgPool,
    secrets: &SecretBox,
    name: &str,
    kind: &str,
    settings: serde_json::Value,
) -> Uuid {
    let id = Uuid::new_v4();
    let sealed = secrets.seal(&channel_context(id), TOKEN).expect("ok");
    let mut conn = pool.acquire().await.expect("ok");
    let created_by: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash) VALUES ($1, 'x') \
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(format!("u-{name}"))
    .fetch_one(&mut *conn)
    .await
    .expect("ok");
    channels::create(
        &mut conn,
        &NewChannel {
            id,
            name,
            kind,
            enabled: true,
            settings,
            sealed_secret: Some(sealed),
            secret_hint: Some(invoker_secrets::mask(TOKEN)),
            created_by,
        },
    )
    .await
    .expect("ok");
    id
}

async fn rule(pool: &PgPool, name: &str, channels: &[Uuid], muted: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO alert_rules (name, min_severity, channel_ids, muted_until) \
         VALUES ($1, 'high', $2, CASE WHEN $3 THEN now() + interval '1 day' END) RETURNING id",
    )
    .bind(name)
    .bind(channels)
    .bind(muted)
    .fetch_one(pool)
    .await
    .expect("ok")
}

fn event(key: &str, severity: &str) -> NewEvent {
    NewEvent {
        kind: "vulnerability.new".into(),
        severity: severity.into(),
        dedup_key: key.into(),
        title: format!("web01: {key} <b>affected</b>"),
        summary: "openssl 3.0.7-24.el9 is vulnerable; fixed in 3.0.7-27.el9".into(),
        details: serde_json::json!({}),
        cve_id: Some(key.into()),
        criticality: Some("high".into()),
        ..NewEvent::default()
    }
}

async fn emit(pool: &PgPool, e: &NewEvent) -> Emitted {
    let mut tx = pool.begin().await.expect("ok");
    let r = alerts::emit(&mut tx, e).await.expect("ok");
    tx.commit().await.expect("ok");
    r
}

async fn statuses(pool: &PgPool, channel: Uuid) -> Vec<(String, String, i32)> {
    sqlx::query_as(
        "SELECT purpose, status, attempts FROM notification_deliveries WHERE channel_id = $1 ORDER BY id",
    )
    .bind(channel)
    .fetch_all(pool)
    .await
    .expect("ok")
}

/// Make every waiting retry due now.
async fn fast_forward(pool: &PgPool) {
    sqlx::query(
        "UPDATE notification_deliveries SET next_attempt_at = now() WHERE status = 'failed'",
    )
    .execute(pool)
    .await
    .expect("ok");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn delivers_once_and_deduplicates(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let ch = channel(&pool, &secrets, "secops", "ok-secops").await;
    rule(&pool, "high and up", &[ch], false).await;

    let first = emit(&pool, &event("CVE-2024-3094", "critical")).await;
    assert!(matches!(first, Emitted::New(_)));
    // Below the rule's minimum severity: recorded, not sent.
    emit(&pool, &event("CVE-2024-0001", "medium")).await;

    let s = n.tick().await.expect("ok");
    assert_eq!(s.routed, 2);
    assert_eq!(s.sent, 1);
    let sent = mock.calls_to("ok-secops");
    assert_eq!(sent.len(), 1);
    // The token is only used in the URL path, and markup from data is escaped.
    assert_eq!(mock.calls.lock().expect("ok")[0].0, TOKEN);
    assert!(sent[0].contains("CVE-2024-3094"), "{}", sent[0]);
    assert!(
        sent[0].contains("&lt;b&gt;affected&lt;/b&gt;"),
        "{}",
        sent[0]
    );
    assert!(
        sent[0].contains("https://patch.example.com/"),
        "{}",
        sent[0]
    );

    // The same open problem seen again (an unchanged scan) is not resent.
    let again = emit(&pool, &event("CVE-2024-3094", "critical")).await;
    assert_eq!(again, Emitted::Repeated(first.id()));
    let s = n.tick().await.expect("ok");
    assert_eq!((s.routed, s.sent), (0, 0));
    assert_eq!(mock.calls_to("ok-secops").len(), 1);
    let occurrences: i32 = sqlx::query_scalar("SELECT occurrences FROM alert_events WHERE id = $1")
        .bind(first.id())
        .fetch_one(&pool)
        .await
        .expect("ok");
    assert_eq!(occurrences, 2);
    assert_eq!(
        statuses(&pool, ch).await,
        vec![("notify".into(), "sent".into(), 1)]
    );
    let last_ok: bool = sqlx::query_scalar(
        "SELECT last_success_at IS NOT NULL FROM notification_channels WHERE id = $1",
    )
    .bind(ch)
    .fetch_one(&pool)
    .await
    .expect("ok");
    assert!(last_ok);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn retries_with_backoff_then_dead_letters(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let flaky = channel(&pool, &secrets, "flaky", "flaky").await;
    let kicked = channel(&pool, &secrets, "kicked", "kicked").await;
    let busy = channel(&pool, &secrets, "busy", "busy").await;
    rule(&pool, "all", &[flaky, kicked, busy], false).await;
    emit(&pool, &event("CVE-2024-3094", "critical")).await;

    let s = n.tick().await.expect("ok");
    assert_eq!(s.sent, 0);
    // A refusal (bot removed from the chat) is not retried.
    assert_eq!(
        statuses(&pool, kicked).await,
        vec![("notify".into(), "dead".into(), 1)]
    );
    let err: String =
        sqlx::query_scalar("SELECT last_error FROM notification_channels WHERE id = $1")
            .bind(kicked)
            .fetch_one(&pool)
            .await
            .expect("ok");
    assert!(err.contains("bot was kicked"), "{err}");
    assert!(!err.contains(TOKEN));
    // A server error is retried after the backoff (30 s ±20 %), a rate
    // limit after Telegram's retry_after (120 s).
    let waits: Vec<(String, f64)> = sqlx::query_as(
        "SELECT c.name, extract(epoch FROM d.next_attempt_at - now())::float8 \
         FROM notification_deliveries d JOIN notification_channels c ON c.id = d.channel_id \
         WHERE d.status = 'failed' ORDER BY c.name",
    )
    .fetch_all(&pool)
    .await
    .expect("ok");
    assert_eq!(waits.len(), 2);
    assert_eq!(waits[0].0, "busy");
    assert!(waits[0].1 > 110.0 && waits[0].1 <= 121.0, "{waits:?}");
    assert_eq!(waits[1].0, "flaky");
    assert!(waits[1].1 > 20.0 && waits[1].1 <= 37.0, "{waits:?}");

    // Nothing is due yet.
    let s = n.tick().await.expect("ok");
    assert_eq!((s.sent, s.retried, s.dead), (0, 0, 0));

    // Attempts 2 and 3 fail: the third (max_attempts) dead-letters.
    fast_forward(&pool).await;
    n.tick().await.expect("ok");
    fast_forward(&pool).await;
    let s = n.tick().await.expect("ok");
    assert_eq!(s.dead, 2);
    assert_eq!(
        statuses(&pool, flaky).await,
        vec![("notify".into(), "dead".into(), 3)]
    );
    assert_eq!(mock.calls_to("flaky").len(), 3);
    assert_eq!(mock.calls_to("kicked").len(), 1);

    // A requeued dead letter is tried again (and, once the channel is
    // fixed, sent).
    sqlx::query(
        "UPDATE notification_channels SET settings = '{\"chat_id\": \"ok-fixed\"}' WHERE id = $1",
    )
    .bind(flaky)
    .execute(&pool)
    .await
    .expect("ok");
    let dead: i64 =
        sqlx::query_scalar("SELECT id FROM notification_deliveries WHERE channel_id = $1")
            .bind(flaky)
            .fetch_one(&pool)
            .await
            .expect("ok");
    assert!(alerts::retry_dead(&pool, dead).await.expect("ok"));
    assert!(!alerts::retry_dead(&pool, dead).await.expect("ok"));
    let s = n.tick().await.expect("ok");
    assert_eq!(s.sent, 1);
    assert_eq!(mock.calls_to("ok-fixed").len(), 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn recovery_suppression_and_escalation(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    let oncall = channel(&pool, &secrets, "oncall", "ok-oncall").await;
    let quiet = channel(&pool, &secrets, "quiet", "ok-quiet").await;
    sqlx::query(
        "INSERT INTO alert_rules (name, min_severity, channel_ids, escalate_after_minutes, escalation_channel_ids) \
         VALUES ('escalating', 'high', $1, 30, $2)",
    )
    .bind(vec![team])
    .bind(vec![oncall])
    .execute(&pool)
    .await
    .expect("ok");
    rule(&pool, "muted", &[quiet], true).await;

    let open = emit(&pool, &event("CVE-2024-3094", "critical")).await;
    let other = emit(&pool, &event("CVE-2024-6387", "high")).await;
    n.tick().await.expect("ok");
    assert_eq!(mock.calls_to("ok-team").len(), 2);
    // Muted: recorded as suppressed, never sent.
    assert_eq!(mock.calls_to("ok-quiet").len(), 0);
    let q = statuses(&pool, quiet).await;
    assert!(q.iter().all(|d| d.1 == "suppressed"), "{q:?}");

    // Not yet past the escalation delay.
    assert_eq!(n.tick().await.expect("ok").escalated, 0);
    // 31 minutes later, one acknowledged and one still open.
    sqlx::query("UPDATE alert_events SET created_at = now() - interval '31 minutes'")
        .execute(&pool)
        .await
        .expect("ok");
    let ack_user: Uuid = sqlx::query_scalar("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .expect("ok");
    assert!(
        alerts::acknowledge(&pool, other.id(), ack_user)
            .await
            .expect("ok")
    );
    let s = n.tick().await.expect("ok");
    assert_eq!(s.escalated, 1);
    let escalations = mock.calls_to("ok-oncall");
    assert_eq!(escalations.len(), 1);
    assert!(
        escalations[0].contains("ESCALATED") || escalations[0].contains("Escalat"),
        "{}",
        escalations[0]
    );
    // Escalation happens once.
    assert_eq!(n.tick().await.expect("ok").escalated, 0);

    // The problem goes away: a recovery goes to the channel that was told.
    let mut tx = pool.begin().await.expect("ok");
    let rec = alerts::resolve(
        &mut tx,
        "CVE-2024-3094",
        &NewEvent {
            kind: "vulnerability.resolved".into(),
            title: "web01: CVE-2024-3094 remediated".into(),
            summary: "openssl 3.0.7-27.el9 installed and verified".into(),
            ..NewEvent::default()
        },
    )
    .await
    .expect("ok");
    tx.commit().await.expect("ok");
    assert!(rec.is_some());
    n.tick().await.expect("ok");
    let team_msgs = mock.calls_to("ok-team");
    assert_eq!(team_msgs.len(), 3);
    assert!(team_msgs[2].contains("remediated"), "{}", team_msgs[2]);
    // Not to the muted channel, which was never told about the problem.
    assert_eq!(mock.calls_to("ok-quiet").len(), 0);
    // Resolving again does nothing, and the same CVE reappearing later is a
    // new problem.
    let mut tx = pool.begin().await.expect("ok");
    assert!(
        alerts::resolve(&mut tx, "CVE-2024-3094", &NewEvent::default())
            .await
            .expect("ok")
            .is_none()
    );
    tx.commit().await.expect("ok");
    let back = emit(&pool, &event("CVE-2024-3094", "critical")).await;
    assert!(matches!(back, Emitted::New(id) if id != open.id()));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn undecryptable_credentials_are_dead_lettered_without_leaking(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let sealing = SecretBox::new(Some(&key()), &[]).expect("ok");
    let ch = channel(&pool, &sealing, "lost-key", "ok-x").await;
    rule(&pool, "all", &[ch], false).await;
    emit(&pool, &event("CVE-2024-3094", "critical")).await;
    // The worker runs with a different key (the old one was lost).
    let other = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let s = notifier(&pool, &api, &other)
        .await
        .tick()
        .await
        .expect("ok");
    assert_eq!(s.dead, 1);
    assert!(mock.calls.lock().expect("ok").is_empty());
    let err: String = sqlx::query_scalar("SELECT last_error FROM notification_deliveries")
        .fetch_one(&pool)
        .await
        .expect("ok");
    assert!(err.contains("cannot be decrypted"), "{err}");
}

/// One ticket for each problem: what follows is added to it, and the alert
/// shows a link.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn one_ticket_for_one_problem(pool: PgPool) {
    type Seen = Arc<Mutex<Vec<String>>>;
    async fn jira(
        axum::extract::State(seen): axum::extract::State<Seen>,
        req: axum::extract::Request,
    ) -> axum::Json<serde_json::Value> {
        let line = format!("{} {}", req.method(), req.uri().path());
        let mut seen = seen.lock().expect("lock");
        let n = seen
            .iter()
            .filter(|l| *l == "POST /rest/api/2/issue")
            .count();
        seen.push(line.clone());
        axum::Json(match line.as_str() {
            "POST /rest/api/2/search" => serde_json::json!({"issues": []}),
            "POST /rest/api/2/issue" => serde_json::json!({"key": format!("OPS-{}", n + 1)}),
            _ => {
                serde_json::json!({"key": line.split('/').nth(5), "fields": {"status": {"statusCategory": {"key": "new"}}}})
            }
        })
    }
    let seen = Seen::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", l.local_addr().expect("addr"));
    let app = axum::Router::new().fallback(jira).with_state(seen.clone());
    tokio::spawn(async move { axum::serve(l, app).await });

    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, "https://unused.example", &secrets).await;
    let settings = serde_json::json!({ "url": base, "project": "OPS" });
    let ch = channel_of(&pool, &secrets, "jira", "jira", settings).await;
    rule(&pool, "tickets", &[ch], false).await;

    emit(&pool, &event("CVE-2024-0001", "critical")).await;
    emit(&pool, &event("CVE-2024-0002", "critical")).await;
    assert_eq!(n.tick().await.expect("tick").sent, 2);
    let mut tx = pool.begin().await.expect("tx");
    alerts::resolve(
        &mut tx,
        "CVE-2024-0001",
        &event("CVE-2024-0001", "critical"),
    )
    .await
    .expect("resolve");
    tx.commit().await.expect("commit");
    assert_eq!(n.tick().await.expect("tick").sent, 1);
    let count = |what: &str| {
        seen.lock()
            .expect("lock")
            .iter()
            .filter(|l| *l == what)
            .count()
    };
    assert_eq!(count("POST /rest/api/2/issue"), 2, "two problems");
    assert_eq!(
        count("POST /rest/api/2/issue/OPS-1/comment"),
        1,
        "the end of one"
    );
    // Ended before the ticket system was reachable: no ticket.
    emit(&pool, &event("CVE-2024-0003", "critical")).await;
    let mut tx = pool.begin().await.expect("tx");
    alerts::resolve(
        &mut tx,
        "CVE-2024-0003",
        &event("CVE-2024-0003", "critical"),
    )
    .await
    .expect("resolve");
    tx.commit().await.expect("commit");
    n.tick().await.expect("tick");
    assert_eq!(count("POST /rest/api/2/issue"), 2);

    // Two alerts about one host share a ticket, and a worker waits while
    // another one opens it.
    let host: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES ('m', 'web01', '1') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("host");
    for i in 0..2 {
        let mut e = event(&format!("CVE-2024-001{i}"), "critical");
        e.agent_id = Some(host);
        emit(&pool, &e).await;
    }
    let other = alerts::lock_ticket(&pool, ch, &format!("vulnerability.new:{host}"))
        .await
        .expect("lock");
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(count("POST /rest/api/2/issue"), 2, "waits");
        other.commit().await.expect("release");
    };
    let (sent, ()) = tokio::join!(n.tick(), release);
    assert_eq!(sent.expect("tick").sent, 2);
    assert_eq!(count("POST /rest/api/2/issue"), 3);

    let labels: Vec<Option<String>> =
        sqlx::query_scalar("SELECT ticket_label FROM notification_deliveries ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("labels");
    let labels: Vec<_> = labels.iter().flatten().map(String::as_str).collect();
    assert_eq!(labels, ["OPS-1", "OPS-2", "OPS-1", "OPS-3", "OPS-3"]);
}

/// A maintenance period of `hosts` or `checks` that is open for an hour.
async fn maintenance(pool: &PgPool, hosts: &[Uuid], checks: &[Uuid]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO maintenance_periods (name, starts_at, ends_at, agent_ids, check_ids, created_by_name) \
         VALUES ('work', now() - interval '1 hour', now() + interval '1 hour', $1, $2, 'x') RETURNING id",
    )
    .bind(hosts)
    .bind(checks)
    .fetch_one(pool)
    .await
    .expect("period")
}

async fn exec(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.expect(sql);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn maintenance_holds_alerts_back_until_it_is_over(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    let oncall = channel(&pool, &secrets, "oncall", "ok-oncall").await;
    sqlx::query(
        "INSERT INTO alert_rules (name, min_severity, channel_ids, escalate_after_minutes, escalation_channel_ids) \
         VALUES ('all', 'info', $1, 30, $2)",
    )
    .bind(vec![team])
    .bind(vec![oncall])
    .execute(&pool)
    .await
    .expect("rule");
    let host = async |name: &str| -> Uuid {
        sqlx::query_scalar("INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5($1), $1, '1') RETURNING id")
            .bind(name)
            .fetch_one(&pool)
            .await
            .expect("host")
    };
    let (worked, other) = (host("worked").await, host("other").await);
    let check = Uuid::new_v4();
    let of = |kind: &str, key: &str, agent_id: Option<Uuid>| NewEvent {
        kind: kind.into(),
        cve_id: None,
        agent_id,
        title: key.into(),
        ..event(key, "high")
    };
    // This one was told before the work began.
    emit(&pool, &of("host.disk_full", "early", Some(worked))).await;
    n.tick().await.expect("tick");
    assert_eq!(mock.calls_to("ok-team").len(), 1);

    maintenance(&pool, &[worked], &[check]).await;
    let on_check = NewEvent {
        details: serde_json::json!({ "check_id": check }),
        ..of("external.unavailable", "shop", None)
    };
    let short = of("host.offline", "short", Some(worked));
    for e in [
        &short,
        &of("host.service_failed", "stays", Some(worked)),
        &on_check,
        &NewEvent {
            informational: true,
            ..of("host.rebooted", "rebooted", Some(worked))
        },
        // Not held: another host, another check, and what is about security.
        &of("host.offline", "elsewhere", Some(other)),
        &NewEvent {
            details: serde_json::json!({ "check_id": Uuid::new_v4() }),
            ..of("external.unavailable", "blog", None)
        },
        &of("host.accounts_changed", "accounts", Some(worked)),
        &of("vulnerability.kev", "kev", Some(worked)),
    ] {
        emit(&pool, e).await;
    }
    n.tick().await.expect("tick");
    let told = mock.calls_to("ok-team")[1..].join("\n");
    for t in ["elsewhere", "blog", "accounts", "kev"] {
        assert!(told.contains(t), "{t} is missing: {told}");
    }
    for t in ["short", "stays", "shop", "rebooted"] {
        assert!(!told.contains(t), "{t} was sent: {told}");
    }
    // Nobody is woken up about the host, not even about what was told before.
    exec(
        &pool,
        "UPDATE alert_events SET created_at = now() - interval '31 minutes'",
    )
    .await;
    n.tick().await.expect("tick");
    let woken = mock.calls_to("ok-oncall").join("\n");
    assert!(woken.contains("elsewhere"), "{woken}");
    assert!(
        !woken.contains("early") && !woken.contains("stays"),
        "{woken}"
    );

    // One problem ends during the work: neither it nor its end is told.
    let mut tx = pool.begin().await.expect("tx");
    alerts::resolve(
        &mut tx,
        "short",
        &NewEvent {
            title: "short is back".into(),
            ..short
        },
    )
    .await
    .expect("resolve");
    tx.commit().await.expect("commit");
    let before = mock.calls_to("ok-team").len();
    assert_eq!(n.tick().await.expect("tick").released, 0);
    assert_eq!(mock.calls_to("ok-team").len(), before);

    // The work is over: what is still broken is told once.
    exec(&pool, "UPDATE maintenance_periods SET ends_at = now()").await;
    assert_eq!(n.tick().await.expect("tick").released, 2);
    n.tick().await.expect("tick");
    let mut after: Vec<bool> = mock.calls_to("ok-team")[before..]
        .iter()
        .map(|t| t.contains("shop") || t.contains("stays"))
        .collect();
    after.sort_unstable();
    assert_eq!(after, [true, true]);
    // The delay before somebody else is told starts now.
    let woken = mock.calls_to("ok-oncall").join("\n");
    assert!(
        woken.contains("early") && !woken.contains("stays"),
        "{woken}"
    );
    exec(
        &pool,
        "UPDATE alert_events SET released_at = released_at - interval '31 minutes'",
    )
    .await;
    n.tick().await.expect("tick");
    assert!(mock.calls_to("ok-oncall").join("\n").contains("stays"));
}

/// Rules and channels may change during a long period.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn held_alerts_go_where_the_rules_send_them_at_the_end(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let old = channel(&pool, &secrets, "old", "ok-old").await;
    let new = channel(&pool, &secrets, "new", "ok-new").await;
    rule(&pool, "old", &[old], false).await;
    let check = Uuid::new_v4();
    maintenance(&pool, &[], &[check]).await;
    let e = NewEvent {
        kind: "external.unavailable".into(),
        details: serde_json::json!({ "check_id": check }),
        ..event("shop", "high")
    };
    emit(&pool, &e).await;
    n.tick().await.expect("tick");
    assert_eq!(statuses(&pool, old).await[0].1, "held");

    exec(&pool, "UPDATE alert_rules SET enabled = false").await;
    rule(&pool, "new", &[new], false).await;
    exec(&pool, "DELETE FROM maintenance_periods").await;
    n.tick().await.expect("tick");
    assert!(mock.calls_to("ok-old").is_empty(), "its rule is off");
    assert_eq!(mock.calls_to("ok-new").len(), 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn maintenance_of_one_customer_holds_nothing_of_another(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    rule(&pool, "high", &[team], false).await;
    exec(
        &pool,
        "WITH t AS (INSERT INTO tenants (name) VALUES ('Other') RETURNING id) \
         INSERT INTO maintenance_periods (tenant_id, name, starts_at, ends_at, everything, created_by_name) \
         SELECT id, 'x', now() - interval '1 hour', now() + interval '1 hour', true, 'x' FROM t",
    )
    .await;
    let e = NewEvent {
        kind: "external.unavailable".into(),
        ..event("mine", "high")
    };
    emit(&pool, &e).await;
    n.tick().await.expect("tick");
    assert_eq!(mock.calls_to("ok-team").len(), 1);
}

/// A host, an SNMP device and a website, each answered a minute ago.
async fn things(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let host = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, last_seen_at) \
         VALUES ('web', 'web', '1', now() - interval '1 minute') RETURNING id",
    );
    let switch = sqlx::query_scalar(
        "INSERT INTO snmp_devices (name, access, secret, severity, interval_secs, updater_name, state, answered_at) \
         VALUES ('switch', '{}', 'x', 'high', 60, 'x', 'ok', now() - interval '1 minute') RETURNING id",
    );
    let shop = sqlx::query_scalar(
        "INSERT INTO external_checks (name, target, severity, interval_secs, updater_name, state, checked_at) \
         VALUES ('shop', '{\"kind\": \"website\"}', 'high', 60, 'x', 'ok', now() - interval '1 minute') RETURNING id",
    );
    (
        host.fetch_one(pool).await.expect("host"),
        switch.fetch_one(pool).await.expect("switch"),
        shop.fetch_one(pool).await.expect("shop"),
    )
}

/// An outage of the host, the device or the website of [`things`].
fn outage(kind: &str, id: Uuid) -> NewEvent {
    NewEvent {
        kind: kind.into(),
        cve_id: None,
        agent_id: (kind == "host.offline").then_some(id),
        title: format!("{kind} title"),
        details: serde_json::json!({ "check_id": id, "device_id": id }),
        ..event(&format!("{kind}:{id}"), "high")
    }
}

async fn end(pool: &PgPool, e: &NewEvent) {
    let mut tx = pool.begin().await.expect("tx");
    let news = NewEvent {
        title: format!("{} is over", e.kind),
        ..e.clone()
    };
    alerts::resolve(&mut tx, &e.dedup_key, &news)
        .await
        .expect("resolve");
    tx.commit().await.expect("commit");
}

/// The names in front of open alerts, by the kind of the alert.
async fn behind(pool: &PgPool) -> Vec<(String, bool, Option<String>)> {
    let filter = alerts::EventFilter {
        state: Some("unresolved"),
        ..alerts::EventFilter::default()
    };
    let page = invoker_database::PageRequest {
        limit: 50,
        offset: 0,
    };
    let mut all: Vec<_> = alerts::list_events(pool, Uuid::nil(), &filter, page)
        .await
        .expect("list")
        .items
        .into_iter()
        .map(|e| (e.kind, e.held, e.behind))
        .collect();
    all.sort();
    all
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn alerts_wait_behind_the_outage_that_explains_them(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    rule(&pool, "all", &[team], false).await;
    let (host, switch, shop) = things(&pool).await;
    // The shop is behind the host, the host is in a group behind the switch.
    sqlx::query(
        "WITH g AS (INSERT INTO host_groups (name) VALUES ('rack') RETURNING id), \
           m AS (INSERT INTO host_group_members (group_id, agent_id) SELECT id, $1 FROM g), \
           d AS (INSERT INTO alert_dependencies (front_device_id, group_ids) SELECT $2, ARRAY[id] FROM g) \
         INSERT INTO alert_dependencies (front_agent_id, check_ids) VALUES ($1, ARRAY[$3])",
    )
    .bind(host)
    .bind(switch)
    .bind(shop)
    .execute(&pool)
    .await
    .expect("dependencies");
    let told = || mock.calls_to("ok-team").join("\n");

    // The outages are found in the wrong order. A full disk is no outage.
    let (site, web, device) = (
        outage("external.unavailable", shop),
        outage("host.offline", host),
        outage("network.device_down", switch),
    );
    emit(&pool, &site).await;
    emit(
        &pool,
        &NewEvent {
            title: "disk full".into(),
            ..outage("host.disk_full", host)
        },
    )
    .await;
    n.tick().await.expect("tick");
    assert!(told().contains("disk full"), "{}", told());
    assert_eq!(mock.calls_to("ok-team").len(), 1);
    emit(&pool, &web).await;
    n.tick().await.expect("tick");
    emit(&pool, &device).await;
    n.tick().await.expect("tick");
    assert!(told().contains("network.device_down title"), "{}", told());
    assert_eq!(mock.calls_to("ok-team").len(), 2, "{}", told());
    let expected =
        |k: &str, front: Option<&str>| (k.to_owned(), front.is_some(), front.map(str::to_owned));
    assert_eq!(
        behind(&pool).await,
        [
            expected("external.unavailable", Some("web")),
            expected("host.disk_full", None),
            expected("host.offline", Some("switch")),
            expected("network.device_down", None),
        ]
    );
    // A stopped agent does not matter to what is behind its host.
    exec(&pool, "UPDATE alert_events SET state = 'resolved' WHERE kind = 'host.offline'; UPDATE agents SET last_seen_at = now() - interval '1 hour'").await;
    assert_eq!(
        behind(&pool).await[0],
        expected("external.unavailable", Some("switch"))
    );
    exec(
        &pool,
        "UPDATE alert_events SET state = 'open' WHERE kind = 'host.offline'",
    )
    .await;
    // Not even after hours, as long as the switch is down.
    exec(
        &pool,
        "UPDATE alert_events SET created_at = created_at - interval '3 hours'",
    )
    .await;
    assert_eq!(n.tick().await.expect("tick").released, 0);

    // The switch is back, and the host with it. The shop is not, which is
    // told once it had time to come back.
    end(&pool, &device).await;
    end(&pool, &web).await;
    exec(&pool, "UPDATE agents SET last_seen_at = now()").await;
    n.tick().await.expect("tick");
    assert_eq!(mock.calls_to("ok-team").len(), 3, "{}", told());
    assert!(told().contains("network.device_down is over"), "{}", told());
    exec(
        &pool,
        "UPDATE alert_events SET resolved_at = resolved_at - interval '6 minutes'",
    )
    .await;
    assert_eq!(
        n.tick().await.expect("tick").released,
        0,
        "not checked since"
    );
    exec(
        &pool,
        "UPDATE external_checks SET checked_at = now(), state = 'failing'",
    )
    .await;
    assert_eq!(n.tick().await.expect("tick").released, 1);
    assert_eq!(mock.calls_to("ok-team").len(), 4, "{}", told());
    assert!(told().contains("external.unavailable title"), "{}", told());
    assert!(!told().contains("host.offline"), "{}", told());
}

/// What was told before the switch failed is not explained by it.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_outage_that_was_told_goes_on_escalating(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    let oncall = channel(&pool, &secrets, "oncall", "ok-oncall").await;
    sqlx::query(
        "INSERT INTO alert_rules (name, min_severity, channel_ids, escalate_after_minutes, escalation_channel_ids) \
         VALUES ('all', 'info', $1, 30, $2)",
    )
    .bind(vec![team])
    .bind(vec![oncall])
    .execute(&pool)
    .await
    .expect("rule");
    let (host, switch, _) = things(&pool).await;
    emit(&pool, &outage("host.offline", host)).await;
    n.tick().await.expect("tick");
    sqlx::query(
        "INSERT INTO alert_dependencies (front_device_id, agent_ids) VALUES ($1, ARRAY[$2])",
    )
    .bind(switch)
    .bind(host)
    .execute(&pool)
    .await
    .expect("dependency");
    exec(
        &pool,
        "UPDATE alert_events SET created_at = now() - interval '31 minutes'",
    )
    .await;
    emit(&pool, &outage("network.device_down", switch)).await;
    n.tick().await.expect("tick");
    assert!(
        mock.calls_to("ok-oncall")
            .join("\n")
            .contains("host.offline")
    );
    assert!(behind(&pool).await.iter().all(|b| !b.1 && b.2.is_none()));

    // Also when the problem grows and a new alert takes its place.
    let old: i64 = sqlx::query_scalar("SELECT id FROM alert_events WHERE kind = 'host.offline'")
        .fetch_one(&pool)
        .await
        .expect("alert");
    let mut grown = outage("host.offline", host);
    grown.dedup_key = "grown".to_owned();
    emit(&pool, &grown).await;
    let mut conn = pool.acquire().await.expect("connection");
    alerts::supersede(&mut conn, old, old + 2)
        .await
        .expect("supersede");
    assert!(behind(&pool).await.iter().all(|b| !b.1 && b.2.is_none()));
}

/// A switch, a website behind it, and a host behind the website.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_chain_goes_through_what_gave_no_answer(pool: PgPool) {
    let (host, switch, shop) = things(&pool).await;
    sqlx::query(
        "INSERT INTO alert_dependencies (front_device_id, front_check_id, agent_ids, check_ids) \
         VALUES ($1, NULL, '{}', ARRAY[$2]), (NULL, $2, ARRAY[$3], '{}')",
    )
    .bind(switch)
    .bind(shop)
    .bind(host)
    .execute(&pool)
    .await
    .expect("dependencies");
    emit(&pool, &outage("host.offline", host)).await;
    emit(&pool, &outage("network.device_down", switch)).await;
    let waits = async || behind(&pool).await[0].clone();
    let by = |name: &str, held| ("host.offline".to_owned(), held, Some(name.to_owned()));
    exec(
        &pool,
        "UPDATE alert_events SET created_at = now() - interval '20 minutes'",
    )
    .await;

    // The website is checked every half hour and answered before the outage.
    exec(
        &pool,
        "UPDATE external_checks SET checked_at = now() - interval '25 minutes'",
    )
    .await;
    assert_eq!(waits().await, by("switch", true));
    // It answered during the outage, so the switch does not explain the host.
    exec(
        &pool,
        "UPDATE external_checks SET checked_at = now() - interval '10 minutes'",
    )
    .await;
    assert_eq!(waits().await, ("host.offline".to_owned(), false, None));
    exec(&pool, "UPDATE external_checks SET enabled = FALSE").await;
    assert_eq!(waits().await, by("switch", true));

    // What is at the end of the chain gets time to come back as well.
    exec(
        &pool,
        "UPDATE alert_events SET state = 'resolved', resolved_at = now() WHERE kind LIKE 'network.%'",
    )
    .await;
    assert_eq!(waits().await, by("switch", false));
    exec(
        &pool,
        "UPDATE alert_events SET resolved_at = resolved_at - interval '6 minutes' WHERE kind LIKE 'network.%'",
    )
    .await;
    assert_eq!(waits().await, ("host.offline".to_owned(), false, None));
}

/// Without an outage in front, an alert waits only until that is certain.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_alert_waits_until_what_is_in_front_answers(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    rule(&pool, "all", &[team], false).await;
    let (host, switch, shop) = things(&pool).await;
    sqlx::query("INSERT INTO alert_dependencies (front_device_id, agent_ids, check_ids) VALUES ($1, ARRAY[$2], ARRAY[$3])")
        .bind(switch)
        .bind(host)
        .bind(shop)
        .execute(&pool)
        .await
        .expect("dependency");
    let sent = || mock.calls_to("ok-team").len();
    emit(&pool, &outage("host.offline", host)).await;
    n.tick().await.expect("tick");
    assert_eq!(sent(), 0);
    // It is the only problem known, so the dashboard has to show it.
    assert_eq!(
        behind(&pool).await,
        [("host.offline".to_owned(), false, Some("switch".to_owned()))]
    );
    exec(&pool, "UPDATE snmp_devices SET answered_at = now()").await;
    n.tick().await.expect("tick");
    assert_eq!(sent(), 1, "the switch works");

    // It gives no answer and no outage: after 15 minutes the alert is sent.
    emit(&pool, &outage("external.unavailable", shop)).await;
    n.tick().await.expect("tick");
    assert_eq!(sent(), 1);
    exec(
        &pool,
        "UPDATE alert_events SET created_at = now() - interval '16 minutes' WHERE kind LIKE 'external.%'; \
         UPDATE snmp_devices SET answered_at = NULL",
    )
    .await;
    n.tick().await.expect("tick");
    assert_eq!(sent(), 2);
}

/// Things that are only behind each other must not hide one another, but
/// what is in front of all of them does.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_circle_hides_nothing(pool: PgPool) {
    let (api, mock) = mock_telegram().await;
    let secrets = Arc::new(SecretBox::new(Some(&key()), &[]).expect("ok"));
    let n = notifier(&pool, &api, &secrets).await;
    let team = channel(&pool, &secrets, "team", "ok-team").await;
    rule(&pool, "all", &[team], false).await;
    let (host, switch, shop) = things(&pool).await;
    sqlx::query(
        "INSERT INTO alert_dependencies (front_agent_id, front_check_id, agent_ids, check_ids) \
         VALUES ($1, NULL, '{}', ARRAY[$2]), (NULL, $2, ARRAY[$1], '{}')",
    )
    .bind(host)
    .bind(shop)
    .execute(&pool)
    .await
    .expect("dependencies");
    emit(&pool, &outage("host.offline", host)).await;
    emit(&pool, &outage("external.unavailable", shop)).await;
    n.tick().await.expect("tick");
    assert_eq!(mock.calls_to("ok-team").len(), 2);

    sqlx::query(
        "INSERT INTO alert_dependencies (front_device_id, agent_ids) VALUES ($1, ARRAY[$2])",
    )
    .bind(switch)
    .bind(host)
    .execute(&pool)
    .await
    .expect("dependency");
    emit(&pool, &outage("network.device_down", switch)).await;
    let held = |all: Vec<(String, bool, Option<String>)>| -> Vec<bool> {
        all.into_iter().map(|b| b.1).collect()
    };
    assert_eq!(
        held(behind(&pool).await),
        [false, false, false],
        "told before the switch failed"
    );
    exec(&pool, "DELETE FROM notification_deliveries").await;
    assert_eq!(held(behind(&pool).await), [true, true, false]);
}
