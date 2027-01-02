//! An agent that stops and starts again, from its heartbeat to the messages,
//! and what alerting says about itself. Silence is simulated by moving the
//! last heartbeat into the past.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use invoker_config::{AppConfig, NotificationConfig};
use invoker_database::repo::alert_trace;
use invoker_database::repo::alerts::{self, KINDS, NewEvent};
use invoker_database::repo::{agents, channels};
use invoker_secrets::SecretBox;
use invoker_worker::notify::{Notifier, channel_context};
use invoker_worker::resources::{Book, scan_with};
use invoker_worker::watchdog::Watchdog;
use sqlx::PgPool;
use uuid::Uuid;

type Calls = Arc<Mutex<Vec<(String, String)>>>;

/// A Telegram that notes (chat, text). The chat `gone` refuses.
async fn telegram() -> (String, Calls) {
    async fn take(
        State(calls): State<Calls>,
        Json(b): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let of = |k: &str| b[k].as_str().unwrap_or_default().to_owned();
        if of("chat_id") == "gone" {
            let no = serde_json::json!({"ok": false, "description": "Forbidden: bot was kicked"});
            return (StatusCode::FORBIDDEN, Json(no));
        }
        calls
            .lock()
            .expect("calls")
            .push((of("chat_id"), of("text")));
        let ok = serde_json::json!({"ok": true, "result": {"message_id": 77}});
        (StatusCode::OK, Json(ok))
    }
    let calls = Calls::default();
    let app = axum::Router::new()
        .route("/{bot}/sendMessage", axum::routing::post(take))
        .route("/alive", axum::routing::get(alive))
        .with_state(calls.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), calls)
}

async fn alive(State(calls): State<Calls>) {
    calls
        .lock()
        .expect("calls")
        .push(("watchdog".into(), String::new()));
}

struct Site {
    pool: PgPool,
    notifier: Notifier,
    secrets: Arc<SecretBox>,
    calls: Calls,
    api: String,
    cfg: AppConfig,
}

impl Site {
    async fn new(pool: PgPool) -> Self {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (api, calls) = telegram().await;
        let key = SecretBox::generate_key().expect("key");
        let secrets = Arc::new(SecretBox::new(Some(&key), &[]).expect("secrets"));
        let cfg = NotificationConfig {
            telegram_api_url: api.clone(),
            ..NotificationConfig::default()
        };
        let notifier = Notifier::new(pool.clone(), cfg, secrets.clone()).expect("notifier");
        let site = Self {
            pool,
            notifier,
            secrets,
            calls,
            api,
            cfg: AppConfig::default(),
        };
        // A server has been there for hosts since yesterday.
        alerts::note_reachable(&site.pool).await.expect("note");
        site.run("UPDATE alert_scan_state SET scanned_until = now() - interval '1 day' WHERE name = 'agents.reachable_since'")
            .await;
        site
    }

    async fn run(&self, sql: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&self.pool)
            .await
            .expect("sql");
    }

    async fn channel(&self, chat: &str) -> Uuid {
        let id = Uuid::new_v4();
        let sealed = self
            .secrets
            .seal(
                &channel_context(id),
                "123456789:AAH-test_token_0123456789abcdef",
            )
            .expect("sealed");
        let by = sqlx::query_scalar(
            "INSERT INTO users (username, password_hash) VALUES ($1, 'x') RETURNING id",
        )
        .bind(chat)
        .fetch_one(&self.pool)
        .await
        .expect("user");
        let c = channels::NewChannel {
            id,
            name: chat,
            kind: "telegram",
            enabled: true,
            settings: serde_json::json!({ "chat_id": chat }),
            sealed_secret: Some(sealed),
            secret_hint: None,
            created_by: by,
        };
        let mut conn = self.pool.acquire().await.expect("connection");
        channels::create(&mut conn, &c).await.expect("channel");
        id
    }

    async fn rule(&self, channel: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO alert_rules (name, min_severity, channel_ids) VALUES ($1::text, 'info', ARRAY[$1]) RETURNING id",
        )
        .bind(channel)
        .fetch_one(&self.pool)
        .await
        .expect("rule")
    }

    async fn heartbeat(&self, id: Uuid) {
        agents::record_heartbeat(
            &self.pool,
            id,
            "1",
            false,
            &serde_json::json!({}),
            true,
            true,
        )
        .await
        .expect("heartbeat");
    }

    async fn silent_for(&self, secs: u32) {
        self.run(&format!(
            "UPDATE agents SET last_seen_at = now() - interval '{secs} seconds'"
        ))
        .await;
    }

    async fn scan(&self) {
        let book = Book::load(&self.pool, &self.cfg).await.expect("limits");
        scan_with(&self.pool, &book).await.expect("scan");
    }

    /// Online, as the dashboard shows it in the host and in the counts.
    async fn online(&self, id: Uuid) -> bool {
        let secs = self.cfg.agent.silent_secs();
        let host = agents::get(&self.pool, id, secs).await.expect("host");
        let sum = agents::summary(&self.pool, secs, None).await.expect("sum");
        assert_eq!(
            (sum.online, sum.offline),
            if host.host.online { (1, 0) } else { (0, 1) }
        );
        host.host.online
    }

    /// Send what is due, then the texts that `chat` got so far.
    async fn told(&self, chat: &str) -> Vec<String> {
        self.notifier.tick().await.expect("tick");
        let calls = self.calls.lock().expect("calls");
        let mine = calls.iter().filter(|c| c.0 == chat);
        mine.map(|c| c.1.clone()).collect()
    }

    async fn count(&self, what: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM alert_events WHERE {what}");
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&self.pool)
            .await
            .expect("count")
    }
}

async fn host(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, enrolled_at) \
         VALUES ('m', 'web01', '1', now() - interval '2 days') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("host")
}

const OUTAGE: &str = "kind = 'host.offline' AND recovery_of IS NULL";

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_agent_that_stops_and_starts_again(pool: PgPool) {
    let s = Site::new(pool).await;
    let web = host(&s.pool).await;
    s.rule(s.channel("ops").await).await;

    s.heartbeat(web).await;
    s.scan().await;
    assert!(s.online(web).await);

    // Two heartbeats are missing: that happens.
    s.silent_for(170).await;
    s.scan().await;
    assert!(s.online(web).await);
    assert_eq!(s.count("TRUE").await, 0);

    // After the limit: offline, and one alert however often and by however
    // many workers it is looked at.
    s.silent_for(185).await;
    assert!(!s.online(web).await);
    tokio::join!(s.scan(), s.scan());
    s.silent_for(600).await;
    s.scan().await;
    assert_eq!(s.count(OUTAGE).await, 1);
    let told = s.told("ops").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("web01 is offline"), "{told:?}");
    assert_eq!(s.told("ops").await.len(), 1, "sent once");

    // The agent is started: online at once, and one message that it is back.
    s.heartbeat(web).await;
    assert!(s.online(web).await);
    tokio::join!(s.scan(), s.scan());
    s.scan().await;
    let told = s.told("ops").await;
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(told[1].contains("web01: back online"), "{told:?}");

    // The next outage is a new one.
    s.silent_for(185).await;
    s.scan().await;
    assert_eq!(s.count(OUTAGE).await, 2);
    assert_eq!(s.count(&format!("{OUTAGE} AND state = 'open'")).await, 1);
    assert_eq!(s.told("ops").await.len(), 3);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn planned_work_and_a_server_that_was_away_raise_no_alarm(pool: PgPool) {
    let s = Site::new(pool).await;
    let web = host(&s.pool).await;
    s.rule(s.channel("ops").await).await;

    // Maintenance: shown, but nobody is told, neither of the end.
    s.run(
        "INSERT INTO maintenance_periods (name, starts_at, ends_at, everything, created_by_name) \
           VALUES ('x', now() - interval '1 hour', now() + interval '1 hour', true, 'x')",
    )
    .await;
    s.silent_for(600).await;
    s.scan().await;
    assert!(!s.online(web).await);
    assert_eq!(s.count(OUTAGE).await, 1);
    assert!(s.told("ops").await.is_empty());
    s.heartbeat(web).await;
    s.scan().await;
    assert!(s.told("ops").await.is_empty());
    s.run("DELETE FROM maintenance_periods").await;

    // The server came back a minute ago, so the host had no chance to report.
    s.run("UPDATE alert_scan_state SET scanned_until = now() - interval '1 minute' WHERE name = 'agents.reachable_since'")
        .await;
    s.silent_for(3600).await;
    s.scan().await;
    assert_eq!(s.count(&format!("{OUTAGE} AND state = 'open'")).await, 0);

    // A clock of the host that is wrong changes nothing: the time of the
    // server counts.
    s.heartbeat(web).await;
    assert!(s.online(web).await);
}

/// An error in one part of a scan must not hide a host that is away.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn one_broken_part_does_not_stop_the_others(pool: PgPool) {
    let s = Site::new(pool).await;
    host(&s.pool).await;
    s.silent_for(600).await;
    s.run("ALTER TABLE host_availability_daily RENAME TO x1; ALTER TABLE host_metrics_latest RENAME TO x2")
        .await;
    let book = Book::load(&s.pool, &s.cfg).await.expect("limits");
    let error = scan_with(&s.pool, &book).await.expect_err("broken");
    let error = error.to_string();
    for part in ["availability", "resources"] {
        assert!(error.contains(part), "{error}");
    }
    assert!(!error.contains("silent hosts"), "{error}");
    assert_eq!(s.count(OUTAGE).await, 1);
    // It is not noted as a scan that went well.
    let stuck = alert_trace::stuck(&s.pool, true).await.expect("stuck");
    assert!(stuck.iter().any(|p| p == alert_trace::HOST_SCAN));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_rule_that_comes_later_sends_what_is_still_open(pool: PgPool) {
    let s = Site::new(pool).await;
    let web = host(&s.pool).await;
    let ops = s.channel("ops").await;
    s.silent_for(600).await;
    s.scan().await;
    assert!(s.told("ops").await.is_empty(), "there is no rule");
    let id: i64 = sqlx::query_scalar("SELECT id FROM alert_events")
        .fetch_one(&s.pool)
        .await
        .expect("alert");
    let stage = async || alert_trace::trace(&s.pool, id).await.expect("trace").stage;
    assert_eq!(stage().await, "unmatched");
    let health = alert_trace::health(&s.pool, true).await.expect("health");
    assert!(health.problems.contains(&"no_rule"), "{health:?}");

    let rule = s.rule(ops).await;
    let again = async || {
        let mut c = s.pool.acquire().await.expect("connection");
        alerts::route_untold(&mut c, alerts::Way::Rule(rule))
            .await
            .expect("again")
    };
    assert_eq!(again().await, 1);
    assert_eq!(s.told("ops").await.len(), 1);
    assert_eq!(stage().await, "delivered");
    let t = alert_trace::trace(&s.pool, id).await.expect("trace");
    assert_eq!(
        t.deliveries[0].response.as_deref(),
        Some("Telegram message 77")
    );
    assert!(t.rules[0].unmet.is_empty(), "{t:?}");
    // Saving the rule again tells nobody twice.
    assert_eq!(again().await, 0);
    assert_eq!(s.told("ops").await.len(), 1);

    // What a rule asks for and the alert is not.
    s.run("UPDATE alert_rules SET min_severity = 'critical', event_kinds = '{patch.failed}', kev_only = TRUE")
        .await;
    let t = alert_trace::trace(&s.pool, id).await.expect("trace");
    assert_eq!(t.rules[0].unmet, ["kind", "severity", "kev"]);
    s.heartbeat(web).await;
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn every_kind_of_alert_gets_to_the_channel(pool: PgPool) {
    let s = Site::new(pool).await;
    s.rule(s.channel("ops").await).await;
    let mut tx = s.pool.begin().await.expect("tx");
    for (kind, _) in KINDS {
        let e = NewEvent {
            kind: (*kind).into(),
            severity: "info".into(),
            dedup_key: format!("{kind}:x"),
            title: format!("about {kind}."),
            ..NewEvent::default()
        };
        alerts::emit(&mut tx, &e).await.expect("emit");
    }
    tx.commit().await.expect("commit");
    for _ in 0..3 {
        s.notifier.tick().await.expect("tick");
    }
    let told = s.told("ops").await.join("\n");
    for (kind, _) in KINDS {
        assert!(
            told.contains(&format!("about {kind}.")),
            "{kind} was not sent"
        );
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_channel_that_fails_is_told_through_another(pool: PgPool) {
    let s = Site::new(pool).await;
    let (gone, ops) = (s.channel("gone").await, s.channel("ops").await);
    host(&s.pool).await;
    s.rule(gone).await;
    s.silent_for(600).await;
    s.scan().await;
    s.notifier.tick().await.expect("tick");
    let all = async || {
        invoker_worker::alerting::scan(&s.pool, 0.5, &[])
            .await
            .expect("scan");
    };
    s.rule(ops).await;
    all().await;
    all().await;
    let told = s.told("ops").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].contains("Messages to gone are not delivered"),
        "{told:?}"
    );
    assert!(told[0].contains("bot was kicked"), "{told:?}");
    // One channel works, so alerts as a whole do.
    s.scan().await;
    assert_eq!(
        alert_trace::blocked(&s.pool, true).await.expect("state"),
        None
    );

    // Queued again, but not tried yet: nobody knows whether it works.
    s.run("UPDATE notification_deliveries SET status = 'pending' WHERE status = 'dead'")
        .await;
    all().await;
    assert_eq!(s.told("ops").await.len(), 1);

    // A test that arrives ends it.
    channels::record_test(&s.pool, gone, None)
        .await
        .expect("test");
    all().await;
    let told = s.told("ops").await;
    assert!(told[1].contains("delivered again"), "{told:?}");
}

/// It works again after a message that it gave up on, and then one message has
/// to wait for a second try. That is a hiccup, not a channel that fails.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_old_lost_message_does_not_make_a_hiccup_an_alarm(pool: PgPool) {
    let s = Site::new(pool).await;
    let gone = s.channel("gone").await;
    host(&s.pool).await;
    s.rule(gone).await;
    s.silent_for(600).await;
    s.scan().await;
    s.notifier.tick().await.expect("tick");
    let failing = async || {
        alert_trace::failing_channels(&s.pool)
            .await
            .expect("channels")
            .len()
    };
    assert_eq!(failing().await, 1);
    // The message stays in the history as lost. A day later the channel works.
    s.run("UPDATE notification_channels SET last_success_at = now()")
        .await;
    assert_eq!(failing().await, 0);
    s.run(
        "INSERT INTO alert_events (kind, severity, dedup_key, title, summary) \
         VALUES ('host.offline', 'high', 'other', 'x', 'x'); \
         INSERT INTO notification_deliveries (event_id, channel_id) \
         SELECT e.id, c.id FROM alert_events e, notification_channels c WHERE e.dedup_key = 'other'",
    )
    .await;
    let id: i64 = sqlx::query_scalar("SELECT max(id) FROM notification_deliveries")
        .fetch_one(&s.pool)
        .await
        .expect("delivery");
    let soon = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
    alerts::mark_failed(&s.pool, id, gone, "timeout", Some(soon))
        .await
        .expect("failed");
    assert_eq!(failing().await, 0);
    // It gives up on this one as well: now it does fail.
    alerts::mark_failed(&s.pool, id, gone, "timeout", None)
        .await
        .expect("dead");
    assert_eq!(failing().await, 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_watchdog_is_called_only_while_alerts_get_out(pool: PgPool) {
    let s = Site::new(pool).await;
    assert!(Watchdog::new("", true).expect("none").is_none());
    let w = Watchdog::new(&format!("{}/alive", s.api), true)
        .expect("client")
        .expect("watchdog");
    let called = || s.calls.lock().expect("calls").len();
    // Nothing has run yet.
    assert!(!w.tick(&s.pool).await.expect("tick"));
    s.scan().await;
    s.notifier.tick().await.expect("tick");
    invoker_worker::alerting::scan(&s.pool, 0.5, &[])
        .await
        .expect("scan");
    assert!(w.tick(&s.pool).await.expect("tick"));
    assert_eq!(called(), 1);
    // The part that looks for silent hosts stopped.
    s.run("UPDATE alert_scan_state SET scanned_until = now() - interval '6 minutes' WHERE name = 'done.host_scan'")
        .await;
    assert!(!w.tick(&s.pool).await.expect("tick"));
    assert_eq!(called(), 1);
    // Back again, but hosts reach no server, so none would be found silent.
    s.scan().await;
    s.run("UPDATE alert_scan_state SET scanned_until = now() WHERE name = 'done.host_scan'")
        .await;
    assert!(w.tick(&s.pool).await.expect("tick"));
    s.run("UPDATE alert_scan_state SET scanned_until = now() - interval '5 minutes' WHERE name = 'agents.reachable_until'")
        .await;
    host(&s.pool).await;
    assert!(!w.tick(&s.pool).await.expect("tick"));
}

/// A channel that only reports use does not count as a way for alerts, and a
/// server on which messages are turned off is not broken.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_only_channel_of_the_rules_fails(pool: PgPool) {
    let s = Site::new(pool).await;
    let gone = s.channel("gone").await;
    s.channel("reports").await;
    host(&s.pool).await;
    s.rule(gone).await;
    s.silent_for(600).await;
    invoker_worker::alerting::scan(&s.pool, 0.5, &[])
        .await
        .expect("scan");
    s.scan().await;
    s.notifier.tick().await.expect("tick");
    let why = alert_trace::blocked(&s.pool, true).await.expect("state");
    assert!(why.is_some_and(|w| w.contains("every channel")));

    s.run("DELETE FROM alert_scan_state WHERE name = 'done.dispatch'")
        .await;
    assert_eq!(
        alert_trace::blocked(&s.pool, false).await.expect("state"),
        None
    );
    let health = alert_trace::health(&s.pool, false).await.expect("health");
    assert_eq!(health.problems, ["delivery_off"]);
}

/// The deliveries of a channel go with it, but not that somebody was told.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_deleted_channel_does_not_make_old_alerts_new(pool: PgPool) {
    let s = Site::new(pool).await;
    let (old, new) = (s.channel("old").await, s.channel("new").await);
    host(&s.pool).await;
    s.rule(old).await;
    s.silent_for(600).await;
    s.scan().await;
    s.notifier.tick().await.expect("tick");
    assert_eq!(s.told("old").await.len(), 1);
    s.run("DELETE FROM alert_rules").await;
    let mut conn = s.pool.acquire().await.expect("conn");
    channels::delete(&mut conn, old).await.expect("delete");
    let rule = s.rule(new).await;
    let n = alerts::route_untold(&mut conn, alerts::Way::Rule(rule))
        .await
        .expect("route");
    assert_eq!(n, 0);
    let health = alert_trace::health(&s.pool, true).await.expect("health");
    assert_eq!(health.unmatched, 0);
}
