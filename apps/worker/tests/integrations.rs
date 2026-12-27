//! Integration polling against a mock Zabbix and a real database: hosts are
//! stored and linked, problems imported and resolved, and a failed poll
//! keeps the stored data and backs off.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use invoker_database::repo::integrations as repo;
use invoker_egress::Reach;
use invoker_secrets::SecretBox;
use invoker_worker::integrations::{context, run_one};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const TOKEN: &str = "0424bd59b807674191e7d77572075f33";

/// 0 = one open problem, 1 = no problems, 2 = server error.
type Mode = Arc<AtomicU8>;

async fn rpc(State(mode): State<Mode>, Json(req): Json<Value>) -> Response {
    let m = mode.load(Ordering::SeqCst);
    if m == 2 {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let result = match req["method"].as_str() {
        Some("host.get") => json!([
            {"hostid": "10084", "host": "web-01", "name": "web-01", "status": "0",
             "interfaces": [{"ip": "10.0.0.5", "available": "2"}]},
            {"hostid": "10085", "host": "switch-7", "name": "Core switch", "status": "0", "interfaces": []}
        ]),
        Some("trigger.get") if m == 0 => json!([
            {"triggerid": "23296", "description": "Zabbix agent is not available", "priority": "3",
             "lastchange": "1700000000", "hosts": [{"hostid": "10084"}],
             "lastEvent": {"eventid": "991", "clock": "1700000000", "acknowledged": "0"}}
        ]),
        Some("trigger.get") => json!([]),
        _ => json!(null),
    };
    Json(json!({"jsonrpc": "2.0", "result": result, "id": 1})).into_response()
}

async fn mock(mode: Mode) -> String {
    let app = axum::Router::new()
        .route("/api_jsonrpc.php", post(rpc))
        .with_state(mode);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(l, app).await.expect("serve") });
    format!("http://{addr}")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn poll_store_resolve_and_survive_failures(pool: PgPool) {
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('w'), 'web-01', '0.1.0') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("agent");
    let mode: Mode = Arc::new(AtomicU8::new(0));
    let url = mock(mode.clone()).await;
    let secrets = SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box");
    let id = Uuid::new_v4();
    let mut tx = pool.begin().await.expect("tx");
    repo::create(
        &mut tx,
        &repo::NewIntegration {
            id,
            kind: "zabbix",
            name: "Zabbix",
            enabled: true,
            settings: json!({"kind": "zabbix", "url": url, "min_severity": 2, "poll_interval_secs": 300}),
            sealed_secret: Some(secrets.seal(&context(id), TOKEN).expect("seal")),
            secret_hint: None,
            created_by: None,
        },
    )
    .await
    .expect("create");
    tx.commit().await.expect("commit");

    assert_eq!(
        repo::claim_due(&pool, 900).await.expect("claim"),
        Some((id, invoker_database::scope::DEFAULT_TENANT))
    );
    assert_eq!(
        repo::claim_due(&pool, 900).await.expect("claim"),
        None,
        "leased"
    );
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    let i = repo::get(&pool, id).await.expect("get");
    assert_eq!(i.status, "ok", "{:?}", i.last_error);
    assert_eq!((i.hosts, i.linked_hosts, i.open_events), (2, 1, 1));
    let (links, events) = repo::host_context(&pool, agent, 10).await.expect("ctx");
    assert_eq!(links[0].availability, "unavailable");
    assert_eq!(events[0].severity, "medium");
    assert!(events[0].resolved_at.is_none());

    // The problem clears in Zabbix: resolved here on the next poll.
    mode.store(1, Ordering::SeqCst);
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    let (_, events) = repo::host_context(&pool, agent, 10).await.expect("ctx");
    assert!(events[0].resolved_at.is_some());

    // Zabbix fails: status failed, data kept, retry backs off.
    mode.store(2, Ordering::SeqCst);
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    let i = repo::get(&pool, id).await.expect("get");
    assert_eq!(i.status, "failed");
    assert_eq!(i.consecutive_failures, 1);
    assert!(
        i.last_error.as_deref().is_some_and(|e| e.contains("502")),
        "{:?}",
        i.last_error
    );
    assert_eq!(i.hosts, 2, "stored hosts kept");
    assert!(i.next_run_at > time::OffsetDateTime::now_utc());

    // A credential sealed for another integration is refused (context-bound).
    let other = Uuid::new_v4();
    sqlx::query("UPDATE integrations SET secret = $2 WHERE id = $1")
        .bind(id)
        .bind(secrets.seal(&context(other), TOKEN).expect("seal"))
        .execute(&pool)
        .await
        .expect("swap");
    mode.store(0, Ordering::SeqCst);
    run_one(&pool, &secrets, id, Reach::Anywhere).await;
    let i = repo::get(&pool, id).await.expect("get");
    assert_eq!(i.status, "failed");
    assert!(
        i.last_error
            .as_deref()
            .is_some_and(|e| e.contains("decrypt")),
        "{:?}",
        i.last_error
    );
}
