//! Live updates: a database change reaches an open event stream, limited to
//! what the caller may read, and streams end when the server stops.

mod common;

use std::time::Duration;

use axum::body::{Body, BodyDataStream};
use axum::http::{Request, StatusCode, header};
use common::{Harness, json_req, login};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::watch;
use tower::ServiceExt;

async fn open(h: &Harness, cookie: &str) -> (StatusCode, BodyDataStream) {
    let req = Request::get("/api/v1/events")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("request");
    let resp = h.app.clone().oneshot(req).await.expect("response");
    if resp.status() == StatusCode::OK {
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/event-stream");
        assert_eq!(resp.headers()["x-accel-buffering"], "no");
    }
    (resp.status(), resp.into_body().into_data_stream())
}

/// The next event as `name data`, `end`, or `None` when nothing arrives.
async fn next(s: &mut BodyDataStream, wait_ms: u64) -> Option<String> {
    let polled =
        std::future::poll_fn(|cx| futures_util::Stream::poll_next(std::pin::Pin::new(&mut *s), cx));
    let chunk = tokio::time::timeout(Duration::from_millis(wait_ms), polled)
        .await
        .ok()?;
    let Some(chunk) = chunk else {
        return Some("end".into());
    };
    let text = String::from_utf8(chunk.expect("chunk").to_vec()).expect("utf-8");
    Some(
        text.lines()
            .filter_map(|l| l.split_once(": ").map(|(_, v)| v))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn changes_reach_open_streams(pool: PgPool) {
    let h = Harness::new(&pool).await;
    // Nothing listens yet: the browser is told to stay on its timer.
    assert_eq!(open(&h, &h.cookie).await.0, StatusCode::NO_CONTENT);

    let (stop, stopped) = watch::channel(false);
    let hub = tokio::spawn(h.state.live.clone().run(pool.clone(), stopped));
    let mut listening = h.state.live.listening();
    tokio::time::timeout(Duration::from_secs(10), listening.wait_for(|l| *l))
        .await
        .expect("listening in time")
        .expect("hub");

    // A user who may only see CVE intelligence.
    let (s, role) = h
        .admin(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "intel_only", "permissions": ["cves.read"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let (s, _) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "reader", "password": "Initial-Passw0rd-123", "role_ids": [role["id"]]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (cookie, csrf) = login(&h.app, "reader", "Initial-Passw0rd-123").await;
    let (s, _) = json_req(
        &h.app,
        "POST",
        "/api/v1/auth/password",
        Some(json!({"current_password": "Initial-Passw0rd-123", "new_password": "Second-Passw0rd-456"})),
        Some((&cookie, &csrf)),
    )
    .await;
    assert!(s.is_success(), "{s}");
    let (reader, _) = login(&h.app, "reader", "Second-Passw0rd-456").await;

    let (s, mut admin) = open(&h, &h.cookie).await;
    assert_eq!(s, StatusCode::OK);
    let (s, mut limited) = open(&h, &reader).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.state.live.open_streams(), 2);
    assert_eq!(
        next(&mut admin, 2000).await.as_deref(),
        Some("ready hosts,vulnerabilities,patch_jobs,alerts,intel,integrations,runbooks")
    );
    assert_eq!(
        next(&mut limited, 2000).await.as_deref(),
        Some("ready intel")
    );

    // Changes close together arrive as one event.
    let host: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('web01'), 'web01', '0.1.0') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("agent");
    sqlx::query("INSERT INTO cve_sources (provider, display_name, interval_secs) VALUES ('test', 'Test', 60)")
        .execute(&pool)
        .await
        .expect("source");
    assert_eq!(
        next(&mut admin, 3000).await.as_deref(),
        Some("change hosts,intel")
    );
    assert_eq!(
        next(&mut limited, 1000).await.as_deref(),
        Some("change intel")
    );

    // Heartbeats and writes that change nothing stay quiet.
    for sql in [
        "UPDATE agents SET last_seen_at = now(), agent_version = '9.9.9' WHERE id = $1",
        "UPDATE agents SET status = status WHERE id = $1",
    ] {
        sqlx::query(sql)
            .bind(host)
            .execute(&pool)
            .await
            .expect("update");
    }
    assert_eq!(next(&mut admin, 1200).await, None);
    sqlx::query("UPDATE agents SET assessed_at = now() WHERE id = $1")
        .bind(host)
        .execute(&pool)
        .await
        .expect("assessed");
    assert_eq!(
        next(&mut admin, 3000).await.as_deref(),
        Some("change vulnerabilities")
    );
    assert_eq!(next(&mut limited, 300).await, None, "not permitted");

    // Stopping the server ends the streams instead of waiting for them.
    stop.send(true).expect("stop");
    tokio::time::timeout(Duration::from_secs(5), hub)
        .await
        .expect("hub stops")
        .expect("hub");
    assert_eq!(next(&mut admin, 2000).await.as_deref(), Some("end"));
    assert_eq!(open(&h, &h.cookie).await.0, StatusCode::NO_CONTENT);
}
