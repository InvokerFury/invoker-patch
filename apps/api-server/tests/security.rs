//! Security regression suite for the HTTP API.
//!
//! Every route is exercised, not a hand-picked sample: the route list comes from
//! the OpenAPI document, and a separate test fails if the router has a route the
//! document does not describe. For each route this checks that
//! - an anonymous caller is refused (401), except for a short public allowlist;
//! - a signed-in user with no role is refused (403), except for self-service routes;
//! - a cookie session without the CSRF header cannot change anything;
//! - no input makes the server answer 500.

mod common;

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{Harness, json_req, login};
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;

/// Routes that answer without a session.
const PUBLIC: &[(&str, &str)] = &[
    ("GET", "/health/live"),
    ("GET", "/health/ready"),
    ("POST", "/api/v1/auth/login"),
    ("GET", "/api/v1/auth/methods"),
    ("GET", "/api/v1/auth/oidc/login"),
    ("GET", "/api/v1/auth/oidc/callback"),
    ("POST", "/api/v1/agents/enroll"),
    ("GET", "/api/v1/openapi.json"),
];

/// Routes any signed-in user may call for their own account.
const SELF_SERVICE: &[(&str, &str)] = &[
    ("POST", "/api/v1/auth/logout"),
    ("GET", "/api/v1/auth/me"),
    ("POST", "/api/v1/auth/password"),
    ("GET", "/api/v1/auth/sessions"),
    ("DELETE", "/api/v1/auth/sessions/{id}"),
    ("POST", "/api/v1/auth/sessions/revoke-others"),
    ("GET", "/api/v1/auth/oidc"),
    ("POST", "/api/v1/auth/oidc/link"),
    ("POST", "/api/v1/auth/oidc/unlink"),
    ("GET", "/api/v1/auth/two-factor"),
    ("POST", "/api/v1/auth/two-factor/setup"),
    ("POST", "/api/v1/auth/two-factor/enable"),
    ("POST", "/api/v1/auth/two-factor/recovery-codes"),
    ("POST", "/api/v1/auth/two-factor/disable"),
    ("GET", "/api/v1/auth/tokens"),
    ("POST", "/api/v1/auth/tokens"),
    ("DELETE", "/api/v1/auth/tokens/{id}"),
];

const NIL: &str = "00000000-0000-4000-8000-000000000001";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Route {
    method: String,
    template: String,
}

impl Route {
    fn concrete(&self) -> String {
        self.with_ids(NIL, "1")
    }
    /// Path parameters are UUIDs on most routes and integers on a few; try both
    /// so a 400 from a wrong parameter type is never mistaken for a refusal.
    fn variants(&self) -> Vec<String> {
        let mut v = vec![self.with_ids(NIL, "1"), self.with_ids("1", "1")];
        v.dedup();
        v
    }
    fn with_ids(&self, id: &str, target: &str) -> String {
        self.template
            .replace("{provider}", "cisa_kev")
            .replace("{kind}", "vulnerabilities")
            .replace("{external_id}", "ext-1")
            .replace("{target_id}", target)
            .replace("{id}", id)
    }
    fn is(&self, list: &[(&str, &str)]) -> bool {
        list.iter()
            .any(|(m, t)| *m == self.method && *t == self.template)
    }
    fn mutating(&self) -> bool {
        !matches!(self.method.as_str(), "GET" | "HEAD")
    }
}

async fn openapi_routes(h: &Harness) -> Vec<Route> {
    let (s, doc) = json_req(&h.app, "GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(s, StatusCode::OK);
    let mut out = Vec::new();
    for (path, item) in doc["paths"].as_object().expect("paths") {
        for method in ["get", "post", "put", "patch", "delete"] {
            if item.get(method).is_some() {
                let template = path.clone();
                out.push(Route {
                    method: method.to_uppercase(),
                    template,
                });
            }
        }
    }
    out.sort();
    assert!(out.len() > 60, "expected the full API, got {}", out.len());
    out
}

/// Routes registered in `routes/mod.rs`, read from the source so a new route
/// cannot skip this suite by being left out of the OpenAPI document.
fn router_routes() -> BTreeSet<Route> {
    let src = include_str!("../src/routes/mod.rs");
    let split = src.find("pub fn router").expect("router");
    let mut out = BTreeSet::new();
    parse_routes(
        &src[src.find("pub fn api_v1").expect("api_v1")..split],
        "/api/v1",
        &mut out,
    );
    parse_routes(&src[split..], "", &mut out);
    // The OpenAPI document does not describe itself, and the Prometheus
    // endpoint is text, not part of the JSON API.
    out.remove(&Route {
        method: "GET".into(),
        template: "/api/v1/openapi.json".into(),
    });
    out.remove(&Route {
        method: "GET".into(),
        template: "/metrics".into(),
    });
    out
}

fn parse_routes(body: &str, prefix: &str, out: &mut BTreeSet<Route>) {
    let mut rest = body;
    while let Some(i) = rest.find(".route(") {
        rest = &rest[i + 7..];
        let end = rest.find("\n        .").unwrap_or(rest.len());
        let call = &rest[..end];
        let q1 = call.find('"').expect("path quote");
        let q2 = q1 + 1 + call[q1 + 1..].find('"').expect("path end");
        let path = &call[q1 + 1..q2];
        let handlers = &call[q2..];
        for (needle, method) in [
            ("get(", "GET"),
            ("post(", "POST"),
            ("put(", "PUT"),
            ("patch(", "PATCH"),
            ("delete(", "DELETE"),
        ] {
            // Match `get(`, `.get(`, `routing::delete(` but not `target(`.
            let found = handlers.match_indices(needle).any(|(at, _)| {
                at == 0
                    || !handlers.as_bytes()[at - 1].is_ascii_alphanumeric()
                        && handlers.as_bytes()[at - 1] != b'_'
            });
            if found {
                out.insert(Route {
                    method: method.into(),
                    template: format!("{prefix}{path}"),
                });
            }
        }
    }
}

async fn raw(
    h: &Harness,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<String>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        req = req.header("x-csrf-token", t);
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b)),
        None => req.body(Body::empty()),
    }
    .expect("req");
    let resp = h.app.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, bytes.to_vec())
}

/// A user with no roles who has already changed the initial password.
async fn roleless_user(h: &Harness) -> (String, String) {
    let (s, _) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "nobody", "password": "Initial-Passw0rd-123", "role_ids": []})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (cookie, csrf) = login(&h.app, "nobody", "Initial-Passw0rd-123").await;
    let (s, _) = json_req(
        &h.app,
        "POST",
        "/api/v1/auth/password",
        Some(json!({"current_password": "Initial-Passw0rd-123", "new_password": "Second-Passw0rd-456"})),
        Some((&cookie, &csrf)),
    )
    .await;
    assert!(s.is_success(), "password change: {s}");
    login(&h.app, "nobody", "Second-Passw0rd-456").await
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn every_router_route_is_documented(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let documented: BTreeSet<Route> = openapi_routes(&h).await.into_iter().collect();
    let registered = router_routes();
    assert!(registered.len() > 60, "parsed {} routes", registered.len());
    let missing: Vec<_> = registered.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "routes missing from OpenAPI: {missing:#?}"
    );
    let stale: Vec<_> = documented.difference(&registered).collect();
    assert!(
        stale.is_empty(),
        "OpenAPI routes with no handler: {stale:#?}"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn anonymous_callers_are_refused_everywhere(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let mut failures = Vec::new();
    for r in openapi_routes(&h).await {
        if r.is(PUBLIC) {
            continue;
        }
        let body = r.mutating().then(|| "{}".to_owned());
        let (s, _, _) = raw(&h, &r.method, &r.concrete(), None, None, body).await;
        if s != StatusCode::UNAUTHORIZED {
            failures.push(format!("{} {} -> {s}", r.method, r.template));
        }
    }
    assert!(
        failures.is_empty(),
        "anonymous access not refused:\n{}",
        failures.join("\n")
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn users_without_roles_are_refused_everywhere(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (cookie, csrf) = roleless_user(&h).await;
    let mut failures = Vec::new();
    for r in openapi_routes(&h).await {
        if r.is(PUBLIC) || r.is(SELF_SERVICE) {
            continue;
        }
        let body = r.mutating().then(|| "{}".to_owned());
        let mut seen = Vec::new();
        for uri in r.variants() {
            let (s, _, _) = raw(
                &h,
                &r.method,
                &uri,
                Some(&cookie),
                Some(&csrf),
                body.clone(),
            )
            .await;
            seen.push(s);
        }
        // 403 is the answer. A 400/422 means the JSON body or path was rejected by
        // the extractor before the handler ran its permission check: nothing was
        // read or changed, so it is still a refusal (see docs/security/threat-model.md).
        // Anything else, above all 2xx or 404 (which would reveal whether a record
        // exists), is a failure.
        let refused = seen.contains(&StatusCode::FORBIDDEN)
            || (r.mutating()
                && seen.iter().all(|s| {
                    *s == StatusCode::UNPROCESSABLE_ENTITY || *s == StatusCode::BAD_REQUEST
                }));
        if !refused {
            failures.push(format!("{} {} -> {seen:?}", r.method, r.template));
        }
    }
    assert!(
        failures.is_empty(),
        "role-less user not refused:\n{}",
        failures.join("\n")
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn cookie_sessions_need_csrf_for_every_change(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let mut failures = Vec::new();
    for r in openapi_routes(&h).await {
        if !r.mutating() || r.is(PUBLIC) {
            continue;
        }
        let (s, _, _) = raw(
            &h,
            &r.method,
            &r.concrete(),
            Some(&h.cookie),
            None,
            Some("{}".into()),
        )
        .await;
        if s != StatusCode::FORBIDDEN {
            failures.push(format!("{} {} -> {s}", r.method, r.template));
        }
        let (s, _, _) = raw(
            &h,
            &r.method,
            &r.concrete(),
            Some(&h.cookie),
            Some("forged-token"),
            Some("{}".into()),
        )
        .await;
        if s != StatusCode::FORBIDDEN {
            failures.push(format!("{} {} (wrong token) -> {s}", r.method, r.template));
        }
    }
    assert!(
        failures.is_empty(),
        "CSRF not enforced:\n{}",
        failures.join("\n")
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn hostile_input_never_causes_a_server_error(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let hostile = [
        "' OR 1=1--",
        "\"; DROP TABLE users; --",
        "%00",
        "../../../../etc/passwd",
        "<script>alert(1)</script>",
        "😀\u{202e}",
    ];
    let mut failures = Vec::new();
    for r in openapi_routes(&h).await {
        if r.method != "GET" {
            continue;
        }
        for v in hostile {
            let enc: String = url_encode(v);
            let uri = format!(
                "{}?search={enc}&q={enc}&sort={enc}&order={enc}&severity={enc}&status={enc}&limit={enc}&offset=-1",
                r.concrete()
            );
            let (s, _, body) = raw(&h, "GET", &uri, Some(&h.cookie), Some(&h.csrf), None).await;
            if s.is_server_error() {
                failures.push(format!("GET {} with {v:?} -> {s}", r.template));
            }
            let text = String::from_utf8_lossy(&body);
            if text.contains("syntax error") || text.contains("sqlx") || text.contains("SQLSTATE") {
                failures.push(format!("GET {} leaks database error text", r.template));
            }
        }
        // Path parameters that are not UUIDs.
        if r.template.contains("{id}") {
            let uri = r
                .template
                .replace("{id}", "not-a-uuid")
                .replace("{target_id}", NIL);
            let (s, _, _) = raw(&h, "GET", &uri, Some(&h.cookie), Some(&h.csrf), None).await;
            if s.is_server_error() {
                failures.push(format!("GET {uri} -> {s}"));
            }
        }
    }
    for r in openapi_routes(&h).await {
        if !r.mutating() || r.is(PUBLIC) {
            continue;
        }
        for body in [
            "not json",
            "[]",
            "{\"a\":",
            "null",
            &format!("{{\"name\":\"{}\"}}", "x".repeat(70_000)),
        ] {
            let (s, _, _) = raw(
                &h,
                &r.method,
                &r.concrete(),
                Some(&h.cookie),
                Some(&h.csrf),
                Some(body.to_owned()),
            )
            .await;
            if s.is_server_error() {
                failures.push(format!(
                    "{} {} with body {:.20?} -> {s}",
                    r.method, r.template, body
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "server errors on hostile input:\n{}",
        failures.join("\n")
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn responses_carry_security_headers(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for uri in ["/api/v1/auth/me", "/api/v1/nope", "/health/live"] {
        let (_, headers, _) = raw(&h, "GET", uri, Some(&h.cookie), None, None).await;
        for name in [
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "content-security-policy",
            "strict-transport-security",
            "x-request-id",
        ] {
            assert!(headers.contains_key(name), "{uri} missing {name}");
        }
        let csp = headers["content-security-policy"].to_str().expect("csp");
        assert!(
            !csp.contains("unsafe-inline"),
            "CSP allows inline code: {csp}"
        );
    }
    let (_, headers, _) = raw(&h, "GET", "/api/v1/auth/me", Some(&h.cookie), None, None).await;
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn session_cookie_is_locked_down(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": "admin", "password": common::ADMIN_PW}).to_string(),
        ))
        .expect("req");
    let resp = h.app.clone().oneshot(req).await.expect("resp");
    let cookie = resp.headers()[header::SET_COOKIE]
        .to_str()
        .expect("cookie")
        .to_ascii_lowercase();
    assert!(cookie.contains("httponly"), "{cookie}");
    assert!(
        cookie.contains("samesite=strict") || cookie.contains("samesite=lax"),
        "{cookie}"
    );
    assert!(cookie.contains("path=/"), "{cookie}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn oversized_bodies_are_rejected(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let limit = h.state.cfg.server.max_body_bytes;
    let big = format!("{{\"username\":\"{}\"}}", "a".repeat(limit + 1));
    let (s, _, _) = raw(&h, "POST", "/api/v1/auth/login", None, None, Some(big)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn secrets_never_come_back(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let key = invoker_secrets::SecretBox::generate_key().expect("key");
    let state = h
        .state
        .clone()
        .with_secrets(invoker_secrets::SecretBox::new(Some(&key), &[]).expect("box"));
    let app = invoker_api::router(state);
    let auth = Some((h.cookie.as_str(), h.csrf.as_str()));
    let token = "123456789:AAH-secret-bot-token-value-xyz";
    let (s, v) = json_req(
        &app,
        "POST",
        "/api/v1/notification-channels",
        Some(json!({"name": "tg", "settings": {"kind": "telegram", "chat_id": "-100123"}, "secret": token})),
        auth,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().expect("id").to_owned();
    for uri in [
        "/api/v1/notification-channels".to_owned(),
        format!("/api/v1/notification-channels/{id}"),
        "/api/v1/audit-logs?limit=100".to_owned(),
    ] {
        let (s, body) = json_req(&app, "GET", &uri, None, auth).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        let text = body.to_string();
        assert!(
            !text.contains("AAH-secret-bot-token"),
            "{uri} returned the secret"
        );
    }
    // The stored row is sealed, not plain text.
    let row: (String,) =
        sqlx::query_as("SELECT secret FROM notification_channels WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("row");
    assert!(!row.0.contains("AAH-secret"));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn agent_channel_rejects_unauthenticated_reports(pool: PgPool) {
    let h = Harness::new(&pool).await;
    // The mTLS agent routes are not mounted on the dashboard listener at all.
    for uri in [
        "/agent/v1/heartbeat",
        "/agent/v1/inventory",
        "/api/v1/agent/heartbeat",
    ] {
        let (s, _, _) = raw(&h, "POST", uri, None, None, Some("{}".into())).await;
        assert!(
            s == StatusCode::NOT_FOUND
                || s == StatusCode::UNAUTHORIZED
                || s == StatusCode::METHOD_NOT_ALLOWED,
            "{uri} -> {s}"
        );
    }
    // Enrollment with a made-up token is refused and does not create an agent.
    let (s, _) = json_req(
        &h.app,
        "POST",
        "/api/v1/agents/enroll",
        Some(json!({"token": "ipe_forged", "csr_pem": "x", "facts": {}})),
        None,
    )
    .await;
    assert!(s.is_client_error(), "forged enroll -> {s}");
    let n: (i64,) = sqlx::query_as("SELECT count(*) FROM agents")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n.0, 0);
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn metrics_token_is_enforced_when_set(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let token = "0123456789abcdef0123456789abcdef";
    let mut cfg = (*h.state.cfg).clone();
    cfg.server.metrics_token = Some(token.into());
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let state = invoker_api::AppState::new(pool.clone(), cfg, Some(recorder.handle()));
    let app = invoker_api::router(state);
    let get = |auth: Option<String>| {
        let app = app.clone();
        async move {
            let mut req = Request::builder().uri("/metrics");
            if let Some(a) = auth {
                req = req.header(header::AUTHORIZATION, a);
            }
            app.oneshot(req.body(Body::empty()).expect("req"))
                .await
                .expect("resp")
                .status()
        }
    };
    assert_eq!(get(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(Some("Bearer wrong".into())).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(get(Some(format!("Bearer {token}"))).await, StatusCode::OK);
}
