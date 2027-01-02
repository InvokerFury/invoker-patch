//! A mock Wazuh server API and indexer: JWT login with basic auth, paged
//! agents, paged alert search from the cursor, and auth failures.

use invoker_egress::Reach;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use invoker_integrations::http::Client;
use invoker_integrations::wazuh::WazuhSettings;
use invoker_integrations::{IntegrationError, IntegrationSettings, poll};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const JWT: &str = "test-session-token-not-a-real-credential-0123456789";
// base64("invoker-ro:api-pass") and base64("idx-ro:idx-pass")
const API_BASIC: &str = "Basic aW52b2tlci1ybzphcGktcGFzcw==";
const IDX_BASIC: &str = "Basic aWR4LXJvOmlkeC1wYXNz";

#[derive(Clone, Default)]
struct Seen {
    searches: Arc<Mutex<Vec<Value>>>,
}

fn auth(h: &HeaderMap) -> String {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn login(
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    assert_eq!(q.get("raw").map(String::as_str), Some("true"));
    if auth(&headers) != API_BASIC {
        return (StatusCode::UNAUTHORIZED, "Invalid credentials").into_response();
    }
    JWT.into_response()
}

async fn agents(
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if auth(&headers) != format!("Bearer {JWT}") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let offset: usize = q["offset"].parse().expect("offset");
    let limit: usize = q["limit"].parse().expect("limit");
    assert!(q["select"].contains("os.name"));
    // 501 agents plus the manager: forces a second page.
    let all: Vec<Value> = std::iter::once(json!({"id": "000", "name": "manager", "ip": "127.0.0.1", "status": "active"}))
        .chain((1..=501).map(|n| json!({"id": format!("{n:03}"), "name": format!("host-{n}"),
                                        "ip": format!("10.1.{}.{}", n / 250, n % 250), "status": if n == 2 {"disconnected"} else {"active"}})))
        .collect();
    let page: Vec<Value> = all.iter().skip(offset).take(limit).cloned().collect();
    Json(json!({"data": {"affected_items": page, "total_affected_items": all.len()}, "error": 0}))
        .into_response()
}

/// Inside the initial 24-hour lookback whenever the test runs, and the same
/// value for the whole run.
fn alert_time() -> &'static str {
    static T: LazyLock<String> = LazyLock::new(|| {
        (OffsetDateTime::now_utc() - time::Duration::hours(1))
            .replace_nanosecond(0)
            .expect("nanosecond")
            .format(&Rfc3339)
            .expect("format")
    });
    &T
}

async fn search(State(seen): State<Seen>, headers: HeaderMap, Json(q): Json<Value>) -> Response {
    if auth(&headers) != IDX_BASIC {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    seen.searches.lock().expect("lock").push(q.clone());
    if q["query"]["bool"]["filter"][1]["range"]["rule.level"]["gte"] == 15 {
        // A full page with one alert that cannot be read, then one more.
        let hit = |n: usize| {
            json!({"_id": format!("b{n}"), "sort": [n, format!("b{n}")], "_source": {
                "timestamp": if n == 5 { "never" } else { alert_time() },
                "rule": {"level": 15, "id": "1", "description": "x"},
                "agent": {"id": "001", "name": "host-1"}}})
        };
        let hits: Vec<Value> = match q.get("search_after") {
            None => (0..1000).map(hit).collect(),
            Some(_) => vec![hit(1000)],
        };
        return Json(json!({"hits": {"hits": hits}})).into_response();
    }
    let hits = if q.get("search_after").is_none() {
        json!([{"_id": "a1", "sort": [1, "a1"], "_source": {
            "timestamp": alert_time().replace('Z', ".000+0000"),
            "rule": {"level": 10, "id": "5712", "description": "sshd: brute force attack"},
            "agent": {"id": "001", "name": "host-1"}}}])
    } else {
        json!([])
    };
    Json(json!({"hits": {"hits": hits}})).into_response()
}

async fn server() -> (String, String, Seen) {
    let seen = Seen::default();
    let api = axum::Router::new()
        .route("/security/user/authenticate", post(login))
        .route("/agents", get(agents));
    let idx = axum::Router::new()
        .route("/wazuh-alerts-4.x-*/_search", post(search))
        .with_state(seen.clone());
    let a = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let i = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let (aa, ia) = (a.local_addr().expect("a"), i.local_addr().expect("i"));
    tokio::spawn(async move { axum::serve(a, api).await.expect("api") });
    tokio::spawn(async move { axum::serve(i, idx).await.expect("idx") });
    (format!("http://{aa}"), format!("http://{ia}"), seen)
}

fn settings(api: &str, idx: &str) -> IntegrationSettings {
    IntegrationSettings::Wazuh(WazuhSettings {
        api_url: api.into(),
        api_username: "invoker-ro".into(),
        indexer_url: Some(idx.into()),
        indexer_username: Some("idx-ro".into()),
        alerts_index: "wazuh-alerts-4.x-*".into(),
        min_rule_level: 7,
        initial_lookback_hours: 24,
        ca_pem: None,
        poll_interval_secs: 300,
    })
}

#[tokio::test]
async fn agents_and_alerts() {
    let (api, idx, seen) = server().await;
    let s = settings(&api, &idx);
    let client = Client::new(None, Duration::from_secs(10), Reach::Anywhere).expect("client");
    let secret = r#"{"api_password": "api-pass", "indexer_password": "idx-pass"}"#;
    let snap = poll(&client, &s, Some(secret), &json!({}))
        .await
        .expect("poll");
    assert_eq!(snap.hosts.len(), 501, "manager skipped, both pages read");
    assert_eq!(snap.hosts[1].availability, "unavailable");
    assert!(!snap.events_complete);
    assert_eq!(snap.events.len(), 1);
    assert_eq!(snap.events[0].external_host_id, "001");
    assert_eq!(snap.events[0].severity, "high");
    let cursor = snap.cursor.expect("cursor");
    assert_eq!(cursor["last_timestamp"], alert_time());

    // Next poll starts at the cursor.
    poll(&client, &s, Some(secret), &cursor)
        .await
        .expect("poll");
    let searches = seen.searches.lock().expect("lock").clone();
    let last = searches.last().expect("search");
    assert_eq!(
        last["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"],
        alert_time()
    );
    assert_eq!(
        last["query"]["bool"]["filter"][1]["range"]["rule.level"]["gte"],
        7
    );

    let bad = r#"{"api_password": "wrong", "indexer_password": "idx-pass"}"#;
    let err = poll(&client, &s, Some(bad), &json!({}))
        .await
        .expect_err("auth");
    assert!(matches!(err, IntegrationError::Auth(_)), "{err}");
    let bad_idx = r#"{"api_password": "api-pass", "indexer_password": "nope"}"#;
    let err = poll(&client, &s, Some(bad_idx), &json!({}))
        .await
        .expect_err("idx auth");
    assert!(matches!(err, IntegrationError::Auth(_)), "{err}");
}

#[tokio::test]
async fn an_unreadable_alert_does_not_end_the_paging() {
    let (api, idx, _) = server().await;
    let mut s = settings(&api, &idx);
    if let IntegrationSettings::Wazuh(w) = &mut s {
        w.min_rule_level = 15;
    }
    let client = Client::new(None, Duration::from_secs(10), Reach::Anywhere).expect("client");
    let secret = r#"{"api_password": "api-pass", "indexer_password": "idx-pass"}"#;
    let snap = poll(&client, &s, Some(secret), &json!({}))
        .await
        .expect("poll");
    assert_eq!(
        snap.events.len(),
        1000,
        "999 of the first page and the last"
    );
}
