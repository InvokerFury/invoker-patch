//! Alerts of a Wazuh integration become security events, once, linked to
//! their host.

use axum::Json;
use axum::routing::{get, post};
use invoker_database::repo::integrations as repo;
use invoker_egress::Reach;
use invoker_secrets::SecretBox;
use invoker_worker::integrations::{context, run_one};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

async fn wazuh() -> String {
    let now = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    let at = now
        .format(&time::format_description::well_known::Rfc3339)
        .expect("time");
    let old = (now - time::Duration::days(9))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("time");
    let search = move |Json(q): Json<Value>| async move {
        let hits = if q.get("search_after").is_some() {
            json!([])
        } else {
            json!([
                {"_id": "a", "sort": [1, "a"], "_source": {"timestamp": at, "id": "1.1", "full_log": "password=hunter2",
                    "rule": {"level": 10, "id": "5712", "description": "sshd: brute force", "groups": ["sshd"], "mitre": {"id": ["T1110"]}},
                    "agent": {"id": "001", "name": "web-1"}, "data": {"srcip": "203.0.113.9", "dstuser": "root"}}},
                // Of the manager itself, which is no agent.
                {"_id": "b", "sort": [2, "b"], "_source": {"timestamp": at, "id": "1.2",
                    "rule": {"level": 7, "description": "firewall"}, "agent": {"id": "000", "name": "wazuh"}}},
                {"_id": "c", "sort": [3, "c"], "_source": {"timestamp": old, "id": "1.3",
                    "rule": {"level": 7, "description": "too old"}, "agent": {"id": "001", "name": "web-1"}}},
            ])
        };
        Json(json!({"hits": {"hits": hits}}))
    };
    let agents = json!({"error": 0, "data": {"total_affected_items": 1, "affected_items": [
        {"id": "001", "name": "web-1", "ip": "10.0.0.5", "status": "active"}]}});
    let app = axum::Router::new()
        .route(
            "/security/user/authenticate",
            post(|| async { Json(json!({"data": {"token": "a.b.c"}})) }),
        )
        .route(
            "/",
            get(|| async { Json(json!({"data": {"api_version": "4.9.0"}})) }),
        )
        .route("/agents", get(move || async move { Json(agents) }))
        .fallback(post(search));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(l, app).await.expect("serve") });
    format!("http://{addr}")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn alerts_of_wazuh_are_searchable(pool: PgPool) {
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('w'), 'web-1', '0.7.0') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("agent");
    // Somebody took the name for a webhook.
    sqlx::query(
        "INSERT INTO security_sources (name, kind, format) VALUES ('wazuh', 'webhook', 'json')",
    )
    .execute(&pool)
    .await
    .expect("source");
    let url = wazuh().await;
    let secrets = SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box");
    let id = Uuid::new_v4();
    let settings = json!({"kind": "wazuh", "api_url": url, "api_username": "u", "indexer_url": url, "indexer_username": "u",
        "alerts_index": "wazuh-alerts-4.x-*", "min_rule_level": 7, "initial_lookback_hours": 720, "poll_interval_secs": 300});
    let secret = json!({"api_password": "a", "indexer_password": "b"}).to_string();
    let mut tx = pool.begin().await.expect("tx");
    repo::create(
        &mut tx,
        &repo::NewIntegration {
            id,
            kind: "wazuh",
            name: "Wazuh",
            enabled: true,
            settings,
            sealed_secret: Some(secrets.seal(&context(id), &secret).expect("seal")),
            secret_hint: None,
            created_by: None,
        },
    )
    .await
    .expect("create");
    tx.commit().await.expect("commit");
    for _ in 0..2 {
        run_one(&pool, &secrets, id, Reach::Anywhere).await;
        let i = repo::get(&pool, id).await.expect("get");
        assert_eq!(i.status, "ok", "{:?}", i.last_error);
    }
    type Row = (String, Option<Uuid>, Option<String>, String, String);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT title, agent_id, host(source_ip), severity, raw FROM security_events ORDER BY title",
    )
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!((rows[0].0.as_str(), rows[0].1), ("firewall", None));
    assert_eq!(
        (rows[1].1, rows[1].2.as_deref(), rows[1].3.as_str()),
        (Some(agent), Some("203.0.113.9"), "high")
    );
    assert!(!rows[1].4.contains("hunter2"));
    let (stored, duplicates): (i64, i64) =
        sqlx::query_as("SELECT stored, duplicates FROM security_sources WHERE integration_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("source");
    assert_eq!((stored, duplicates), (2, 2));

    // Partitions that nobody created do not stop the poll.
    sqlx::query("SELECT security_events_drop_partitions(-4)")
        .execute(&pool)
        .await
        .expect("drop");
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    assert_eq!(count(&pool).await, 2);
    // Neither do events that cannot be stored: the rest is, and they are read again.
    sqlx::query("DELETE FROM security_events")
        .execute(&pool)
        .await
        .expect("delete");
    sqlx::query("ALTER TABLE security_events ADD CONSTRAINT broken CHECK (title <> 'firewall')")
        .execute(&pool)
        .await
        .expect("break");
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    let i = repo::get(&pool, id).await.expect("get");
    assert_eq!((i.status.as_str(), count(&pool).await), ("ok", 0));
    let error: Option<String> =
        sqlx::query_scalar("SELECT last_error FROM security_sources WHERE integration_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("source");
    assert!(error.is_some_and(|e| e.contains("read again")));
    sqlx::query("ALTER TABLE security_events DROP CONSTRAINT broken")
        .execute(&pool)
        .await
        .expect("repair");
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    assert_eq!(count(&pool).await, 2);

    // Without the integration its events stay, and its name is free.
    let mut tx = pool.begin().await.expect("tx");
    repo::delete(&mut tx, id).await.expect("delete");
    tx.commit().await.expect("commit");
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_sources WHERE kind = 'integration' AND deleted_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("sources");
    assert_eq!((open, count(&pool).await), (0, 2));
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events")
        .fetch_one(pool)
        .await
        .expect("count")
}
