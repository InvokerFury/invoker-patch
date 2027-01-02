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
    ("GET", "/api/v1/branding"),
    ("GET", "/api/v1/auth/oidc/login"),
    ("GET", "/api/v1/auth/oidc/callback"),
    ("POST", "/api/v1/agents/enroll"),
    ("GET", "/api/v1/openapi.json"),
];

/// Routes any signed-in user may call: for their own account, and the version
/// of the server, which `/health/live` tells everybody.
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
    ("GET", "/api/v1/version"),
];

/// Routes for systems that hold a token of their own. No session and no API
/// token opens them.
const OWN_TOKEN: &[(&str, &str)] = &[("POST", "/api/v1/soc/ingest")];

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
            .replace("{framework}", "pci_dss")
            .replace("{control}", "6.3")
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
        if r.is(OWN_TOKEN) {
            assert!(seen.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
            continue;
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
        if !r.mutating() || r.is(PUBLIC) || r.is(OWN_TOKEN) {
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

/// Answers that never reach a handler are not a way around the headers.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn refusals_of_the_outer_layers_carry_security_headers(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let big = "a".repeat(h.state.cfg.server.max_body_bytes + 1);
    let (s, too_large, _) = raw(&h, "POST", "/api/v1/auth/login", None, None, Some(big)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);

    let panicking = axum::Router::new().route(
        "/panic",
        axum::routing::get(|| async {
            if true {
                panic!("secret detail");
            }
        }),
    );
    let app = invoker_api::middleware::apply(panicking, &h.state);
    let req = Request::get("/panic").body(Body::empty()).expect("req");
    let resp = app.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let panicked = resp.headers().clone();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains("secret detail"));

    for headers in [too_large, panicked] {
        for name in [
            "x-content-type-options",
            "x-frame-options",
            "content-security-policy",
            "strict-transport-security",
        ] {
            assert!(headers.contains_key(name), "missing {name}: {headers:?}");
        }
    }
}

/// Methods that no route has, such as TRACE, are refused without an echo.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn other_methods_are_refused(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for method in ["TRACE", "CONNECT", "PROPFIND"] {
        let (s, _, body) = raw(&h, method, "/api/v1/auth/me", Some(&h.cookie), None, None).await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert!(body.is_empty(), "{method} answered with a body");
    }
}

/// The id a caller sends ends up in logs and audit records.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn only_plain_request_ids_are_kept(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let long = "a".repeat(65);
    for (given, kept) in [
        ("trace-0001.a_b", true),
        (long.as_str(), false),
        ("a b", false),
        ("x\" outcome=success", false),
        ("", false),
    ] {
        let req = Request::get("/health/live")
            .header("x-request-id", given)
            .body(Body::empty())
            .expect("req");
        let resp = h.app.clone().oneshot(req).await.expect("resp");
        let id = resp.headers()["x-request-id"].to_str().expect("id");
        assert_eq!(id == given, kept, "{given}");
        assert!((1..=64).contains(&id.len()), "{given}");
    }
}

/// Many guesses at the same time do not get more tries than one after the
/// other.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn parallel_guesses_are_limited(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.auth.login_max_attempts = 3).await;
    let guess = async |uri: &str, body: serde_json::Value| {
        let guesses = (0..12).map(|_| {
            json_req(
                &h.app,
                "POST",
                uri,
                Some(body.clone()),
                Some((&h.cookie, &h.csrf)),
            )
        });
        let answers = futures_util::future::join_all(guesses).await;
        let count = |status| answers.iter().filter(|(s, _)| *s == status).count();
        (
            count(StatusCode::UNAUTHORIZED),
            count(StatusCode::TOO_MANY_REQUESTS),
        )
    };
    let wrong = json!({"username": "admin", "password": "wrong-password-123"});
    assert_eq!(guess("/api/v1/auth/login", wrong).await, (3, 9));
    let wrong =
        json!({"current_password": "wrong-password-123", "new_password": "Second-Passw0rd-456"});
    assert_eq!(guess("/api/v1/auth/password", wrong).await, (3, 9));
}

/// Signing in often with the right password is no attack.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn right_passwords_are_not_counted(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.auth.login_max_attempts = 2).await;
    for _ in 0..12 {
        login(&h.app, "admin", common::ADMIN_PW).await;
    }
}

/// A new login ends the session that the browser had, and only that one.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_new_login_replaces_the_session(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (other, _) = login(&h.app, "admin", common::ADMIN_PW).await;
    let body = json!({"username": "admin", "password": common::ADMIN_PW}).to_string();
    let (s, headers, _) = raw(
        &h,
        "POST",
        "/api/v1/auth/login",
        Some(&h.cookie),
        None,
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let set = headers[header::SET_COOKIE].to_str().expect("cookie");
    let new = set.split(';').next().expect("pair").to_owned();
    for (cookie, expected) in [
        (&h.cookie, StatusCode::UNAUTHORIZED),
        (&other, StatusCode::OK),
        (&new, StatusCode::OK),
    ] {
        let (s, _, _) = raw(&h, "GET", "/api/v1/auth/me", Some(cookie), None, None).await;
        assert_eq!(s, expected);
    }
}

/// Over HTTPS the names of the cookies keep other hosts of the domain from
/// planting them, and signing out still removes the session cookie.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn secure_cookies_belong_to_this_host(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.auth.cookie_secure = true).await;
    let value = h
        .cookie
        .strip_prefix("__Host-invoker_session=")
        .expect("prefix");
    let (s, me) = json_req(
        &h.app,
        "GET",
        "/api/v1/auth/me",
        None,
        Some((&h.cookie, "")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{me}");
    // The name that another host could set is not read.
    let planted = format!("invoker_session={value}");
    let (s, _, _) = raw(&h, "GET", "/api/v1/auth/me", Some(&planted), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, headers, _) = raw(
        &h,
        "POST",
        "/api/v1/auth/logout",
        Some(&h.cookie),
        Some(&h.csrf),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let removal = headers[header::SET_COOKIE].to_str().expect("cookie");
    assert!(removal.starts_with("__Host-invoker_session=;"), "{removal}");
    for part in ["Secure", "Path=/", "Max-Age=0"] {
        assert!(removal.contains(part), "{removal}");
    }
}

/// Refused changes are in the audit log of the customer, with a limit so that
/// they cannot fill it; refused reads are not.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn refused_changes_are_audited(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (cookie, csrf) = roleless_user(&h).await;
    let (s, _, _) = raw(&h, "GET", "/api/v1/users", Some(&cookie), None, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    for _ in 0..30 {
        let uri = format!("/api/v1/users/{NIL}");
        let body = Some(json!({"is_active": false}).to_string());
        let (s, _, _) = raw(&h, "PATCH", &uri, Some(&cookie), Some(&csrf), body).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let body = Some(json!({"username": "x"}).to_string());
        let (s, _, _) = raw(&h, "POST", "/api/v1/users", Some(&cookie), None, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    let (s, log) = h
        .admin(
            "GET",
            "/api/v1/audit-logs?action=access.refused&limit=100",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let rows = log["items"].as_array().expect("items");
    assert_eq!(rows.len(), 20, "limited");
    let csrf_failure = rows
        .iter()
        .find(|r| r["details"]["code"] == "csrf_failed")
        .expect("a request without the CSRF token");
    assert_eq!(csrf_failure["outcome"], "denied");
    assert_eq!(csrf_failure["actor_name"], "nobody");
    assert_eq!(csrf_failure["details"]["method"], "POST");
    assert_eq!(csrf_failure["details"]["path"], "/api/v1/users");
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
    assert!(cookie.contains("samesite=strict"), "{cookie}");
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
    let state = invoker_api::AppState::new(
        invoker_database::scope::closed_copy(&pool),
        cfg,
        Some(recorder.handle()),
    );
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

/// Everything about hosts outside a limited user's groups carries this.
const MARK: &str = "zzhidden";

struct Hidden {
    host: String,
    job: String,
    mixed_job: String,
    target: String,
    group: String,
    schedule: String,
}

/// Two hosts, `web-1` in group `web` and one outside it, each with
/// packages, updates, repositories, findings and patch jobs.
async fn split_fleet(h: &Harness, pool: &PgPool) -> (String, Hidden) {
    let mut ids = vec![];
    for (host, mark, group) in [("web-1", "shown", "web"), ("zzhidden-1", MARK, "zzhidden")] {
        let id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO agents (machine_id, hostname, agent_version, package_manager, environment, \
               last_seen_at, last_inventory_at, updates_state, update_count, security_update_count, \
               assessment_state, vulnerability_count, reboot_required, services_reported_at, runs_checks, checks_at) \
             VALUES (md5($1), $1, '0.4.0', 'dnf', $2, now(), now(), 'ok', 1, 1, 'ok', 1, true, now(), true, now()) \
             RETURNING id",
        )
        .bind(host)
        .bind(mark)
        .fetch_one(pool)
        .await
        .expect("agent");
        let cve = if mark == MARK {
            "CVE-2024-7777"
        } else {
            "CVE-2024-1111"
        };
        for sql in [
            "INSERT INTO package_inventory (agent_id, name, arch, version, release) VALUES ($1, $2 || '-pkg', 'x86_64', '1', '1')",
            "INSERT INTO package_updates (agent_id, name, arch, version, installed_version, is_security) VALUES ($1, $2 || '-pkg', 'x86_64', '2', '1', true)",
            "INSERT INTO repositories (agent_id, repo_id, name, enabled) VALUES ($1, $2 || '-repo', $2, true)",
            "INSERT INTO host_services (agent_id, name, state) VALUES ($1, $2 || '.service', 'failed')",
            "INSERT INTO host_containers (agent_id, container_id, name, image, image_id, state) VALUES ($1, $2, $2 || '-app', $2, $2, 'restarting')",
            "INSERT INTO host_images (agent_id, image_id, tags, size_bytes) VALUES ($1, $2, ARRAY[$2], 1)",
            "INSERT INTO benchmark_scans (agent_id, profile, status, finished_at, error, benchmark, score, passed, failed, unclear) VALUES ($1, 'cis_level1_server', 'completed', now(), $2, $2, 50, 1, 1, 0)",
            "INSERT INTO benchmark_rules (agent_id, profile, rule_id, title, severity, result) VALUES ($1, 'cis_level1_server', $2 || '_rule', $2, 'high', 'fail')",
            "INSERT INTO host_compliance_daily (day, agent_id, compliant, assessed, open_findings, overdue_findings, risk_critical, risk_high, kev_findings, reboot_required) VALUES ((now() AT TIME ZONE 'UTC')::date, $1, $2 <> '', true, 1, 0, 0, 1, 0, true)",
            "INSERT INTO host_metrics_latest (agent_id, sampled_at, sample, cpu, memory, disk, disk_mount) VALUES ($1, now(), '{\"at\": 0, \"period_secs\": 60, \"cpu\": {\"used\": 1, \"user\": 1, \"system\": 0, \"iowait\": 0, \"steal\": 0, \"cores\": [1]}, \"load_average\": [0, 0, 0], \"memory\": {\"total_bytes\": 1, \"available_bytes\": 1, \"swap_total_bytes\": 0, \"swap_used_bytes\": 0}, \"disks\": [], \"filesystems\": [], \"interfaces\": []}', 1, 1, 1, '/' || $2)",
            "INSERT INTO host_metrics_hourly (agent_id, hour, samples, cpu_sum, cpu_max, iowait_sum, steal_sum, load1_sum, memory_sum, memory_max, disk_read_sum, disk_write_sum, net_rx_sum, net_tx_sum) SELECT $1, date_trunc('hour', now()), 1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0 WHERE $2 <> ''",
            "INSERT INTO container_metrics_hourly (agent_id, at, name, samples, cpu_sum, cpu_max, memory_sum, memory_max) VALUES ($1, date_trunc('hour', now()), $2, 1, 1, 1, 1, 1)",
            "INSERT INTO device_metrics_hourly (agent_id, at, kind, name, samples, use_samples, use_sum, in_sum, in_max, out_sum, out_max, detail_samples, detail_sum) VALUES ($1, date_trunc('hour', now()), 'disk', $2, 1, 0, 0, 1, 1, 1, 1, 0, 0)",
            "INSERT INTO host_availability_daily (agent_id, day, down_secs, outages) SELECT $1, (now() AT TIME ZONE 'UTC')::date, 60, 1 WHERE $2 <> ''",
            "INSERT INTO host_availability_state (agent_id, counted_until, down) SELECT $1, now(), true WHERE $2 <> ''",
            "INSERT INTO host_watch (agent_id, sampled_at, state) SELECT $1, now(), jsonb_build_object('hostname', $2)",
            "INSERT INTO host_filesystem_forecast (agent_id, mount_point, status, used_bytes, available_bytes, history_days, full_earliest, full_at) VALUES ($1, '/' || $2, 'filling', 1, 1, 9, now(), now())",
            "WITH c AS (INSERT INTO service_checks (name, probe, severity, environment, updater_name) VALUES ($2, '{\"kind\": \"port\", \"port\": 1}', 'high', $2, 'x') RETURNING id) INSERT INTO service_check_results (agent_id, check_id, ok, detail) SELECT $1, id, false, $2 FROM c",
            "WITH c AS (INSERT INTO external_checks (name, target, severity, interval_secs, updater_name, state, detail, since, checked_at) SELECT $2, '{\"kind\": \"port\", \"host\": \"zzhidden\", \"port\": 1}', 'high', 300, 'x', 'failing', $2, now(), now() WHERE $1::uuid IS NOT NULL RETURNING id) INSERT INTO external_check_hours (check_id, hour, up_secs, down_secs, answers, ms_sum, ms_max) SELECT id, date_trunc('hour', now()), 1, 1, 1, 1, 1 FROM c",
            "WITH d AS (INSERT INTO snmp_devices (name, access, secret, severity, interval_secs, updater_name, state, detail, sys_name, since, checked_at) SELECT $2, '{\"host\": \"zzhidden\", \"port\": 161, \"login\": {\"version\": \"v2c\"}}', 'x', 'high', 300, 'x', 'failing', $2, $2, now(), now() WHERE $1::uuid IS NOT NULL RETURNING id), p AS (INSERT INTO snmp_ports (device_id, name, if_index, enabled, state) SELECT id, $2, 1, true, 'up' FROM d RETURNING id) INSERT INTO snmp_traffic SELECT id, 60, now(), 1, 1, 1, 1, 1, 1, 1 FROM p",
            "WITH s AS (INSERT INTO security_sources (name, kind) VALUES ($2, 'syslog') RETURNING id) INSERT INTO security_events (id, source_id, fingerprint, occurred_at, agent_id, host, source_ip, username, category, severity, title, raw) SELECT gen_random_uuid(), id, md5($2), now(), $1, $2, '10.0.0.1', $2, 'other', 'high', $2, $2 FROM s",
            "WITH i AS (INSERT INTO security_incidents (number, title, severity, priority, host, agent_id, keys, events, first_event_at, last_event_at) SELECT 1 + count(*), $2, 'high', 50, $2, $1, ARRAY[$2], 1, now(), now() FROM security_incidents RETURNING id), s AS (INSERT INTO security_incident_steps (incident_id, kind, text) SELECT id, 'opened', $2 FROM i) INSERT INTO security_incident_events (incident_id, event_id, occurred_at, reason, source_name, severity, title) SELECT id, gen_random_uuid(), now(), 'first', $2, 'high', $2 FROM i",
            "WITH q AS (INSERT INTO security_incident_queue (event_id) SELECT gen_random_uuid() WHERE $1::uuid IS NOT NULL) INSERT INTO security_mutes (source_id, rule, title, host, reason, until, creator_name) SELECT id, $2, $2, $2, $2, now() + interval '1 day', 'x' FROM security_sources WHERE name = $2",
            "INSERT INTO applications (name, description, agent_ids) VALUES ($2, $2, ARRAY[$1])",
            "INSERT INTO alert_dependencies (front_agent_id, group_ids) SELECT $1, ARRAY[$1] WHERE $2::text IS NOT NULL",
            "INSERT INTO maintenance_periods (name, reason, starts_at, ends_at, agent_ids, environments, created_by_name) VALUES ($2, $2, now(), now() + interval '1 day', ARRAY[$1], ARRAY[$2], $2)",
            "INSERT INTO alert_events (agent_id, kind, severity, dedup_key, title, summary) VALUES ($1, 'host.reboot_required', 'low', $2, $2, $2)",
            "INSERT INTO audit_logs (actor_type, action, outcome, target_type, target_id) SELECT 'system', 'x.y', 'success', 'agent', $2 WHERE $1::uuid IS NOT NULL",
        ] {
            sqlx::query(sql)
                .bind(id)
                .bind(mark)
                .execute(pool)
                .await
                .expect(sql);
        }
        sqlx::query("INSERT INTO cves (id, severity, cvss_score) VALUES ($1, 'high', 7.5)")
            .bind(cve)
            .execute(pool)
            .await
            .expect("cve");
        sqlx::query(
            "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, \
               fix_available, state, confidence, distro, distro_version, risk_level, sla_due_at) \
             VALUES ($1, $2, $3 || '-pkg', 'x86_64', '1', true, 'vulnerable', 'high', 'rocky', '9', 'high', now() - interval '1 day')",
        )
        .bind(id)
        .bind(cve)
        .bind(mark)
        .execute(pool)
        .await
        .expect("finding");
        let (s, g) = h
            .admin("POST", "/api/v1/host-groups", Some(json!({"name": group})))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{g}");
        let g = g["id"].as_str().expect("id").to_owned();
        let (s, r) = h
            .admin(
                "PUT",
                &format!("/api/v1/host-groups/{g}/members"),
                Some(json!({"agent_ids": [id]})),
            )
            .await;
        assert!(s.is_success(), "{r}");
        ids.push((id, g));
    }
    let job = async |name: &str, hosts: &[uuid::Uuid]| -> String {
        let id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO patch_jobs (name, selection, status, created_by) \
             SELECT $1, '{\"kind\": \"all\"}', 'awaiting_approval', id FROM users LIMIT 1 RETURNING id",
        )
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("job");
        sqlx::query(
            "INSERT INTO patch_job_targets (job_id, agent_id, status, plan_digest, finished_at) \
             SELECT $1, a, 'planned', repeat('a', 64), now() FROM unnest($2::uuid[]) a",
        )
        .bind(id)
        .bind(hosts)
        .execute(pool)
        .await
        .expect("targets");
        id.to_string()
    };
    let (web, web_group) = ids[0].clone();
    let (host, group) = ids[1].clone();
    job("shown-job", &[web]).await;
    let hidden_job = job("zzhidden-job", &[host]).await;
    let mixed_job = job("zzhidden-mixed", &[web, host]).await;
    job("zzhidden-empty", &[]).await;
    let target: i64 =
        sqlx::query_scalar("SELECT id FROM patch_job_targets WHERE job_id = $1::uuid")
            .bind(&hidden_job)
            .fetch_one(pool)
            .await
            .expect("target");
    let schedule = json!({"name": "zzhidden-schedule", "group_id": group, "selection": "all",
        "frequency": "daily", "hour": 1, "minute": 0, "timezone": "UTC"});
    let (s, r) = h
        .admin("POST", "/api/v1/patch-schedules", Some(schedule))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let hidden = Hidden {
        host: host.to_string(),
        job: hidden_job,
        mixed_job,
        target: target.to_string(),
        group,
        schedule: r["id"].as_str().expect("id").to_owned(),
    };
    (web_group, hidden)
}

/// An administrator limited to `group`: the widest role under the limit.
async fn limited_admin(h: &Harness, pool: &PgPool, group: &str) -> (String, (String, String)) {
    let role: uuid::Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'administrator'")
        .fetch_one(pool)
        .await
        .expect("role");
    let (s, u) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "limited", "password": "Initial-Passw0rd-123", "role_ids": [role]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'limited'")
        .execute(pool)
        .await
        .expect("password");
    let access = format!(
        "/api/v1/users/{}/host-access",
        u["id"].as_str().expect("id")
    );
    let (s, r) = h
        .admin(
            "PUT",
            &access,
            Some(json!({"restricted": true, "group_ids": [group]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["host_group_ids"], json!([group]));
    (
        access,
        login(&h.app, "limited", "Initial-Passw0rd-123").await,
    )
}

/// No route shows a limited user anything about other hosts, whatever id
/// or filter is asked for. New routes are covered without a change here.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn limited_users_see_only_their_hosts(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (web_group, x) = split_fleet(&h, &pool).await;
    let (_, (cookie, csrf)) = limited_admin(&h, &pool, &web_group).await;
    let all_ids = [&x.host, &x.job, &x.mixed_job, &x.group, &x.schedule];
    let mut served = 0;
    for r in openapi_routes(&h).await {
        if r.method != "GET" || r.template == "/api/v1/events" {
            continue;
        }
        let mut uris: Vec<String> = all_ids.iter().map(|i| r.with_ids(i, &x.target)).collect();
        uris.push(r.template.replace("/cves/{id}", "/cves/CVE-2024-7777"));
        uris.sort();
        uris.dedup();
        for uri in uris {
            for query in [
                String::new(),
                format!(
                    "?agent_id={}&name=zzhidden-pkg&limit=100&status=all",
                    x.host
                ),
                format!("?group_id={}&limit=100&days=7", x.group),
                "?search=zzhidden&environment=zzhidden".to_owned(),
            ] {
                let uri = format!("{uri}{query}");
                let (s, _, body) = raw(&h, "GET", &uri, Some(&cookie), None, None).await;
                assert!(!s.is_server_error(), "{uri}: {s}");
                let text = String::from_utf8_lossy(&body);
                assert!(!text.contains(MARK), "{uri} ({s}) shows {text}");
                if s.is_success() {
                    served += 1;
                    // CVE facts are public; that a host has one is not.
                    if !r.template.contains("/cves") {
                        assert!(!text.contains("CVE-2024-7777"), "{uri} shows {text}");
                    }
                }
            }
        }
    }
    assert!(
        served > 40,
        "only {served} answers: the test sees too little"
    );

    // These need their own questions to get past the check of the input.
    let own: String = sqlx::query_scalar("SELECT id::text FROM agents WHERE id::text <> $1")
        .bind(&x.host)
        .fetch_one(&pool)
        .await
        .expect("own host");
    for question in [
        "devices/history?kind=disk&name=sda&range=7d",
        "containers/history?name=web&range=7d",
    ] {
        for (host, expected) in [(&x.host, StatusCode::NOT_FOUND), (&own, StatusCode::OK)] {
            let uri = format!("/api/v1/hosts/{host}/{question}");
            let (s, _, _) = raw(&h, "GET", &uri, Some(&cookie), None, None).await;
            assert_eq!(s, expected, "{uri}");
        }
    }

    // Their own hosts are there, and the counts leave the others out.
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let get = async |uri: &str| {
        let (s, v) = json_req(&h.app, "GET", uri, None, auth).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        v
    };
    for (uri, field) in [
        ("/api/v1/hosts", "total"),
        ("/api/v1/hosts/summary", "total"),
        ("/api/v1/fleet/overview", "hosts"),
        ("/api/v1/packages", "total"),
        ("/api/v1/packages/hosts?name=shown-pkg", "total"),
        ("/api/v1/repositories", "total"),
        ("/api/v1/vulnerabilities", "total"),
        ("/api/v1/vulnerabilities/summary", "affected_hosts"),
        ("/api/v1/vulnerabilities/summary", "hosts_assessed"),
        ("/api/v1/cves/CVE-2024-1111/hosts", "total"),
        ("/api/v1/compliance/summary", "hosts"),
        ("/api/v1/compliance/hosts", "total"),
        ("/api/v1/compliance/violations", "total"),
        ("/api/v1/aiops/overview", "hosts"),
        ("/api/v1/aiops/overview", "ok"),
        ("/api/v1/aiops/hosts", "total"),
        ("/api/v1/aiops/forecasts", "total"),
        ("/api/v1/aiops/checks/results", "total"),
        ("/api/v1/soc/events/summary", "total"),
        ("/api/v1/patch-jobs", "total"),
        ("/api/v1/patch-jobs/summary", "total"),
    ] {
        assert_eq!(get(uri).await[field], 1, "{uri} {field}");
    }
    assert_eq!(get("/api/v1/cves/CVE-2024-7777/hosts").await["total"], 0);
    assert_eq!(get("/api/v1/compliance/history").await[0]["hosts"], 1);
    assert_eq!(get("/api/v1/aiops/metrics").await[0]["hosts"], 1);
    let events = get("/api/v1/soc/events").await;
    assert_eq!(
        events["items"].as_array().map(Vec::len),
        Some(1),
        "{events}"
    );
    let checks = get("/api/v1/aiops/checks").await;
    assert_eq!(checks.as_array().map(Vec::len), Some(1), "{checks}");
    assert_eq!(checks[0]["failing"], 1);
    for kind in ["vulnerabilities", "compliance", "patches", "inventory"] {
        let uri = format!("/api/v1/reports/{kind}");
        let (s, _, body) = raw(&h, "GET", &uri, Some(&cookie), None, None).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("web-1") && !text.contains(MARK), "{text}");
    }
    // A report names what it is filtered by, also when it has no rows.
    for kind in [
        "vulnerabilities",
        "compliance",
        "patches",
        "inventory",
        "benchmark",
    ] {
        for filter in [
            format!("agent_id={}", x.host),
            format!("group_id={}", x.group),
        ] {
            let uri = format!("/api/v1/reports/{kind}?format=pdf&{filter}");
            let (s, _, _) = raw(&h, "GET", &uri, Some(&cookie), None, None).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
        }
    }
}

/// The limit to host groups can be lifted later, so an account keeps the
/// protection of its roles while it is limited.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_limited_administrator_is_protected_like_one(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (web_group, _) = split_fleet(&h, &pool).await;
    let (access, _) = limited_admin(&h, &pool, &web_group).await;
    // The permissions that a limited user can have, and `users.write`.
    let mut codes = invoker_database::repo::users::RESTRICTED_PERMISSIONS.to_vec();
    codes.push("users.write");
    let (s, role) = h
        .admin(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "helpdesk", "permissions": codes})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let (s, u) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(
                json!({"username": "helper", "password": "Initial-Passw0rd-123",
                "role_ids": [role["id"]]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'helper'")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "helper", "Initial-Passw0rd-123").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let user = access.trim_end_matches("/host-access");
    for (method, path, body) in [
        (
            "POST",
            "reset-password",
            Some(json!({"new_password": "Taken-0ver-Passw0rd"})),
        ),
        ("DELETE", "two-factor", None),
        ("DELETE", "sessions", None),
    ] {
        let (s, r) = json_req(&h.app, method, &format!("{user}/{path}"), body, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: {r}");
    }
}

/// A limited user changes nothing outside the limit, and not the limit.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn limited_users_change_only_their_hosts(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (web_group, x) = split_fleet(&h, &pool).await;
    let (access, (cookie, csrf)) = limited_admin(&h, &pool, &web_group).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    for r in openapi_routes(&h).await {
        if r.method == "GET"
            || SELF_SERVICE.contains(&(&r.method, &r.template))
            || PUBLIC.contains(&(&r.method, &r.template))
        {
            continue;
        }
        for id in [&x.host, &x.job, &x.mixed_job, &x.group, &x.schedule] {
            let uri = r.with_ids(id, &x.target);
            let (s, v) = json_req(&h.app, &r.method, &uri, Some(json!({})), auth).await;
            assert!(s.is_client_error(), "{} {uri}: {s} {v}", r.method);
        }
    }
    let job =
        |hosts: Vec<&str>| json!({"name": "j", "agent_ids": hosts, "selection": {"kind": "all"}});
    let web: uuid::Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE hostname = 'web-1'")
        .fetch_one(&pool)
        .await
        .expect("host");
    let web = web.to_string();
    let jobs = "/api/v1/patch-jobs";
    let (s, r) = json_req(&h.app, "POST", jobs, Some(job(vec![&web, &x.host])), auth).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    let (s, r) = json_req(&h.app, "POST", jobs, Some(job(vec![&web])), auth).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");

    // Not even with the rights of an administrator can they widen it.
    let all = json!({"restricted": false});
    let (s, _) = json_req(&h.app, "PUT", &access, Some(all.clone()), auth).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let members = format!("/api/v1/host-groups/{web_group}/members");
    let (s, _) = json_req(
        &h.app,
        "PUT",
        &members,
        Some(json!({"agent_ids": [x.host]})),
        auth,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // An API token is limited like its owner.
    let token = json!({"name": "t", "permissions": ["hosts.read"]});
    let (s, t) = json_req(&h.app, "POST", "/api/v1/auth/tokens", Some(token), auth).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let secret = t
        .as_object()
        .expect("object")
        .values()
        .find_map(|v| v.as_str().filter(|s| s.len() > 40))
        .expect("secret")
        .to_owned();
    let req = Request::get(format!("/api/v1/hosts/{}", x.host))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body(Body::empty())
        .expect("req");
    let s = h.app.clone().oneshot(req).await.expect("resp").status();
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Without its last group the user sees no host, rather than every host.
    for g in [web_group.as_str(), x.group.as_str()] {
        sqlx::query("DELETE FROM patch_schedules")
            .execute(&pool)
            .await
            .expect("schedules");
        let (s, r) = h
            .admin("DELETE", &format!("/api/v1/host-groups/{g}"), None)
            .await;
        assert!(s.is_success(), "{r}");
    }
    let (s, l) = json_req(&h.app, "GET", "/api/v1/hosts", None, auth).await;
    assert_eq!((s, &l["total"]), (StatusCode::OK, &json!(0)));
    let (s, _) = h.admin("PUT", &access, Some(all)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, l) = json_req(&h.app, "GET", "/api/v1/hosts", None, auth).await;
    assert_eq!(l["total"], 2, "the limit is lifted at once");

    // The last unlimited administrator stays one.
    let (_, me) = h.admin("GET", "/api/v1/auth/me", None).await;
    let own = format!(
        "/api/v1/users/{}/host-access",
        me["user"]["id"].as_str().expect("id")
    );
    let (s, _) = h
        .admin("PUT", &own, Some(json!({"restricted": true})))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

const OTHER_TENANT: &str = "00000000-0000-0000-0000-0000000000b0";

/// One row in each table that `split_fleet` leaves empty.
async fn rest_of_a_customer(h: &Harness, pool: &PgPool) {
    h.new_token(5).await;
    for sql in [
        "INSERT INTO agent_certificates (serial, agent_id, fingerprint_sha256, not_before, not_after) \
         SELECT md5(id::text), id, md5(id::text) || md5(id::text), now(), now() + interval '1 day' FROM agents",
        "INSERT INTO agent_instances (agent_id, boot_id, machine_id, hostname, state) \
         SELECT id, gen_random_uuid(), machine_id, 'zzhidden', 'refused' FROM agents",
        "INSERT INTO agent_identity_history (agent_id, field, old_value, new_value) \
         SELECT id, 'hostname', 'zzhidden', 'zzhidden-2' FROM agents",
        "INSERT INTO maintenance_windows (name, days_of_week, start_time, duration_minutes) VALUES ('zzhidden', '{1}', '01:00', 60)",
        "INSERT INTO notification_channels (name, kind) VALUES ('zzhidden', 'webhook')",
        "INSERT INTO alert_limits (group_id, limits, updater_name) SELECT id, '{\"cpu_alert_percent\": 77}', 'zzhidden' FROM host_groups LIMIT 1",
        "INSERT INTO alert_rules (name, channel_ids) SELECT 'zzhidden', ARRAY[id] FROM notification_channels",
        "INSERT INTO notification_deliveries (event_id, rule_id, channel_id, status) \
         SELECT e.id, r.id, c.id, 'failed' FROM alert_events e, alert_rules r, notification_channels c",
        "INSERT INTO report_schedules (name, kind, format, frequency, hour, minute, timezone, channel_id, next_run_at) \
         SELECT 'zzhidden', 'patches', 'csv', 'daily', 1, 1, 'UTC', id, now() + interval '1 day' FROM notification_channels",
        "INSERT INTO integrations (id, kind, name, settings) VALUES (gen_random_uuid(), 'zabbix', 'zzhidden', '{\"url\": \"https://zzhidden.example\"}')",
        "INSERT INTO integration_hosts (integration_id, external_id, name, agent_id, link_method, linked_at) SELECT i.id, 'ext-1', 'zzhidden', a.id, 'manual', now() FROM integrations i, agents a LIMIT 1",
        "INSERT INTO integration_events (integration_id, external_id, external_host_id, severity, title, occurred_at) \
         SELECT id, 'ev-1', 'ext-1', 'high', 'zzhidden', now() FROM integrations",
        "INSERT INTO vulnerability_exceptions (cve_id, scope, agent_id, scope_name, kind, reason, expires_at, requester_name) \
         SELECT 'CVE-2024-7777', 'host', id, 'zzhidden', 'accepted_risk', 'zzhidden reason', now() + interval '9 days', 'zzhidden' FROM agents LIMIT 1",
        "INSERT INTO service_restarts (agent_id, services, requester_name) SELECT id, '{zzhidden.service}', 'zzhidden' FROM agents",
        "INSERT INTO runbooks (name, steps, updater_name) VALUES ('zzhidden', '[{\"step\": \"top_processes\"}]', 'zzhidden')",
        "INSERT INTO runbook_versions (runbook_id, version, name, description, steps, author_name) \
         SELECT id, version, name, description, steps, updater_name FROM runbooks",
        "INSERT INTO runbook_runs (agent_id, runbook_id, name, version, steps, changes_host, risk, requester_name, results) \
         SELECT a.id, r.id, 'zzhidden', 1, r.steps, false, 'medium', 'zzhidden', '[{\"ok\": true, \"output\": \"zzhidden\"}]' FROM agents a, runbooks r",
        "INSERT INTO roles (name, description) VALUES ('zzhidden', 'zzhidden')",
        "INSERT INTO role_permissions (role_id, permission_code) SELECT id, 'hosts.read' FROM roles WHERE name = 'zzhidden'",
        "INSERT INTO api_tokens (user_id, name, token_hash, token_prefix) SELECT id, 'zzhidden', repeat('a', 64), 'zzhidden' FROM users",
        "INSERT INTO user_totp (user_id, secret) SELECT id, 'zzhidden' FROM users",
        "INSERT INTO alert_reads (user_id, alert_id) SELECT u.id, a.id FROM users u, alert_events a",
        "INSERT INTO notification_tickets (channel_id, subject, server, reference) SELECT id, 'zzhidden', 'zzhidden', 'zzhidden' FROM notification_channels",
        "INSERT INTO user_identities (user_id, issuer, subject, managed) SELECT id, 'zzhidden', 'zzhidden', false FROM users",
        "INSERT INTO user_recovery_codes (user_id, code_hash) SELECT id, repeat('b', 64) FROM users",
        "INSERT INTO user_host_groups (user_id, group_id) SELECT u.id, g.id FROM users u, host_groups g",
        "INSERT INTO sessions (user_id, token_hash, csrf_token, idle_expires_at, absolute_expires_at) SELECT id, repeat('c', 64), 'zzhidden', now(), now() FROM users",
        "INSERT INTO package_inventory_history (agent_id, name, arch, change) SELECT id, 'zzhidden', 'x86_64', 'added' FROM agents",
        "INSERT INTO agent_jobs (agent_id, kind, operation, deadline) SELECT id, 'collect_inventory', '{}', now() + interval '1 day' FROM agents",
        "INSERT INTO patch_transactions (target_id, action, package, arch) SELECT id, 'upgrade', 'zzhidden', 'x86_64' FROM patch_job_targets",
        "INSERT INTO patch_approvals (job_id, user_id, decision, plan_digests) SELECT j.id, u.id, 'approve', '{}' FROM patch_jobs j, users u",
        "INSERT INTO vulnerability_evidence (assessment_id, advisory_id, source, advisory_package, verdict) SELECT id, 'zzhidden', 'zzhidden', 'zzhidden', 'no_fix_yet' FROM vulnerability_assessments",
        "INSERT INTO operating_systems (distro_id, version_id, name, family) VALUES ('rocky', '9', 'zzhidden', 'rpm')",
        "INSERT INTO action_policies (name, action, mode, status, updater_name) VALUES ('zzhidden', 'patch.apply', 'approval', 'active', 'zzhidden')",
        "INSERT INTO decisions (action, subject_id, title, risk, outcome, basis, requester_name, decider_name) \
         SELECT 'patch.apply', id, 'zzhidden', 'high', 'approved', 'person', 'zzhidden', 'zzhidden' FROM patch_jobs",
        "UPDATE agents SET operating_system_id = (SELECT id FROM operating_systems)",
        "INSERT INTO reported_advisories (id, kind, severity) VALUES ('RLSA-HIDDEN', 'security', 'low')",
        "INSERT INTO fleet_package_history (captured_hour, hosts, hosts_reporting, total_packages, outdated_packages, security_updates) \
         VALUES (now(), 1, 1, 1, 1, 1)",
        "INSERT INTO host_metrics (agent_id, sampled_at, cpu, iowait, steal, load1, memory, disk_read, disk_write, net_rx, net_tx, net_problems) \
         SELECT id, now(), 1, 0, 0, 1, 1, 1, 1, 1, 1, 0 FROM agents",
        "INSERT INTO container_metrics (agent_id, at, name, samples, cpu_sum, cpu_max, memory_sum, memory_max) \
         SELECT id, now(), 'zzhidden', 1, 1, 1, 1, 1 FROM agents",
        "INSERT INTO device_metrics (agent_id, at, kind, name, samples, use_samples, use_sum, in_sum, in_max, out_sum, out_max, detail_samples, detail_sum) \
         SELECT id, now(), 'disk', 'zzhidden', 1, 0, 0, 1, 1, 1, 1, 0, 0 FROM agents",
        "INSERT INTO ai_settings (enabled, updater_name) VALUES (true, 'zzhidden')",
        "INSERT INTO ai_providers (id, name, settings) VALUES (gen_random_uuid(), 'zzhidden', '{\"kind\": \"ollama\", \"model\": \"zzhidden\", \"url\": \"https://zzhidden.example\"}')",
        "INSERT INTO ai_runs (user_id, requester_name, permissions, question, kind, agent_id) \
         SELECT u.id, 'zzhidden', '{}', 'zzhidden', 'diagnosis', a.id FROM users u, agents a",
        "INSERT INTO ai_runs (user_id, requester_name, permissions, question, kind, incident_id) \
         SELECT u.id, 'zzhidden', '{}', 'zzhidden', 'triage', i.id FROM users u, (SELECT id FROM security_incidents LIMIT 1) i LIMIT 1",
        "INSERT INTO ai_calls (run_id, provider_id, provider_name, model, purpose, input_tokens, output_tokens) \
         SELECT r.id, p.id, 'zzhidden', 'zzhidden', 'question', 1, 1 FROM ai_runs r, ai_providers p",
        "INSERT INTO framework_controls (framework, version, control, status, statement, plan, owner_id, judge_name) \
         SELECT 'pci_dss', '4.0.1', '6.3', 'partial', 'zzhidden', 'zzhidden', id, 'zzhidden' FROM users",
        "INSERT INTO framework_findings (framework, version, control, title, severity, plan, creator_name) \
         VALUES ('pci_dss', '4.0.1', '6.3', 'zzhidden', 'high', 'zzhidden', 'zzhidden')",
        "WITH e AS (INSERT INTO evidence (title, kind, note, file_name, file, digest, collected_at, expires_on, creator_name) \
           VALUES ('zzhidden', 'external', 'zzhidden', 'zzhidden', 'zzhidden', repeat('a', 64), now(), current_date + 9, 'zzhidden') RETURNING id) \
         INSERT INTO evidence_controls (evidence_id, framework, version, control) SELECT id, 'pci_dss', '4.0.1', '6.3' FROM e",
        "WITH r AS (INSERT INTO risks (number, title, asset, threat, likelihood, impact, owner_id, creator_name, judge_name) \
           SELECT 1, 'zzhidden', 'zzhidden', 'zzhidden', 3, 3, id, 'zzhidden', 'zzhidden' FROM users LIMIT 1 RETURNING id) \
         INSERT INTO risk_controls (risk_id, framework, version, control) SELECT id, 'pci_dss', '4.0.1', '6.3' FROM r",
        "INSERT INTO host_filesystem_daily (agent_id, mount_point, day, sampled_at, used_bytes, available_bytes) SELECT id, '/zzhidden', current_date, now(), 1, 1 FROM agents",
    ] {
        sqlx::query(sql)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}

/// The administrator of a second customer.
async fn other_customer(h: &Harness, pool: &PgPool) -> (String, String) {
    for sql in [
        "INSERT INTO tenants (id, name) VALUES ($1::uuid, 'Other')",
        "INSERT INTO users (tenant_id, username, password_hash) \
         SELECT $1::uuid, 'other', password_hash FROM users WHERE username = 'admin'",
        "INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM users u, roles r \
         WHERE u.tenant_id = $1::uuid AND r.name = 'administrator'",
    ] {
        sqlx::query(sql)
            .bind(OTHER_TENANT)
            .execute(pool)
            .await
            .expect(sql);
    }
    login(&h.app, "other", common::ADMIN_PW).await
}

/// Tables with row level security.
async fn protected_tables(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relrowsecurity AND NOT relispartition \
         AND relnamespace = 'public'::regnamespace ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("tables")
}

/// What a connection limited to `tenant` sees, per table: rows and a digest.
async fn seen_by(pool: &PgPool, tenant: &str) -> Vec<(String, i64, Option<String>)> {
    let mut out = vec![];
    let mut tx = pool.begin().await.expect("tx");
    invoker_database::scope::within(&mut tx, tenant.parse().expect("uuid"))
        .await
        .expect("scope");
    for t in protected_tables(pool).await {
        let (n, digest): (i64, Option<String>) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT count(*), md5(string_agg(t::text, '|' ORDER BY t::text)) FROM {t} t"
        )))
        .fetch_one(&mut *tx)
        .await
        .expect("digest");
        out.push((t, n, digest));
    }
    out
}

/// Tables that hold nothing of a customer. A new table has to be protected
/// or, if it really is shared by all customers, added here.
const SHARED_TABLES: &[&str] = &[
    "_sqlx_migrations",
    "advisory_packages",
    "agent_releases",
    "alert_scan_state",
    "audit_forwarding",
    "audit_outbox",
    "benchmark_schedule",
    "branding",
    "clock_checks",
    "cve_history",
    "cve_references",
    "cve_sources",
    "cves",
    "login_attempts",
    "module_lifecycle",
    "os_lifecycle",
    "outbound_proxy",
    "permissions",
    "server_keys",
    "server_release",
    "time_settings",
    "vendor_advisories",
];

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn every_table_is_protected_or_shared(pool: PgPool) {
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relkind IN ('r', 'p') AND NOT relispartition \
         AND NOT relrowsecurity AND relnamespace = 'public'::regnamespace ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("tables");
    assert_eq!(open, SHARED_TABLES);
    // A migration that adds a table has to give the role its rights.
    let unusable: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relkind IN ('r', 'p') AND NOT relispartition \
         AND relnamespace = 'public'::regnamespace \
         AND NOT has_table_privilege('invoker_tenant', oid, 'SELECT') ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("rights");
    assert_eq!(
        unusable,
        [
            "_sqlx_migrations",
            "audit_outbox",
            "login_attempts",
            "server_keys"
        ]
    );
    // Each reference between two customers' rows is checked by a policy.
    let unchecked: Vec<String> = sqlx::query_scalar(
        "SELECT c.conrelid::regclass || '.' || a.attname FROM pg_constraint c \
         JOIN pg_class child ON child.oid = c.conrelid AND child.relrowsecurity \
         JOIN pg_class parent ON parent.oid = c.confrelid AND parent.relrowsecurity \
         JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1] \
         WHERE c.contype = 'f' AND c.conparentid = 0 AND c.conrelid <> c.confrelid \
           AND a.attname <> 'tenant_id' AND NOT EXISTS (SELECT 1 FROM pg_policies p \
             WHERE p.tablename = child.relname AND COALESCE(p.with_check, p.qual) LIKE '%.' || a.attname || ')%')",
    )
    .fetch_all(&pool)
    .await
    .expect("references");
    assert_eq!(unchecked, Vec::<String>::new());
}

/// The administrator of one customer asks every route for everything of
/// another, by its ids, and tries to change it. New routes are covered
/// without a change here.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn customers_never_reach_each_other(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, x) = split_fleet(&h, &pool).await;
    rest_of_a_customer(&h, &pool).await;
    let (cookie, csrf) = other_customer(&h, &pool).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));

    let first = invoker_database::scope::DEFAULT_TENANT.to_string();
    // A partition read by its own name shows nothing, not even one's own rows.
    let partitions: Vec<String> = sqlx::query_scalar(
        "SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'security_events'::regclass",
    )
    .fetch_all(&pool)
    .await
    .expect("partitions");
    assert!(!partitions.is_empty());
    let mut tx = pool.begin().await.expect("tx");
    invoker_database::scope::within(&mut tx, invoker_database::scope::DEFAULT_TENANT)
        .await
        .expect("scope");
    for p in &partitions {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {p}")))
            .fetch_one(&mut *tx)
            .await
            .expect("count");
        assert_eq!(n, 0, "{p}");
    }
    drop(tx);
    let before = seen_by(&pool, &first).await;
    let empty: Vec<&str> = before
        .iter()
        .filter(|t| t.1 == 0)
        .map(|t| t.0.as_str())
        .collect();
    assert_eq!(
        empty,
        Vec::<&str>::new(),
        "the first customer needs rows everywhere"
    );
    // Every id of the first customer.
    let mut ids: Vec<String> = vec![x.target.clone()];
    for t in &before {
        let sql = format!(
            "SELECT DISTINCT to_jsonb(t) ->> 'id' FROM {} t WHERE to_jsonb(t) ->> 'id' IS NOT NULL \
             AND NOT COALESCE((to_jsonb(t) ->> 'is_builtin')::boolean, false) \
             AND COALESCE(to_jsonb(t) ->> 'tenant_id', '') <> '{OTHER_TENANT}' \
             AND COALESCE(to_jsonb(t) ->> 'id', '') <> '{OTHER_TENANT}' \
             AND COALESCE(to_jsonb(t) ->> 'user_id', '') <> (SELECT id::text FROM users WHERE username = 'other')",
            t.0
        );
        let found: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(&pool)
            .await
            .expect("ids");
        ids.extend(found);
    }
    ids.sort();
    ids.dedup();
    assert!(ids.len() > 25, "only {} ids", ids.len());
    let marks: Vec<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|i| i.len() == 36)
        .chain([MARK, "web-1", "shown"])
        .collect();

    let mut failures = vec![];
    let mut served = 0;
    for r in openapi_routes(&h).await {
        if r.template == "/api/v1/events" || r.is(PUBLIC) {
            continue;
        }
        let mut uris: Vec<String> = ids.iter().map(|i| r.with_ids(i, &x.target)).collect();
        uris.push(r.template.replace("/cves/{id}", "/cves/CVE-2024-7777"));
        uris.sort();
        uris.dedup();
        for uri in uris {
            if r.mutating() {
                if !r.template.contains("{id}") {
                    continue;
                }
                let body = json!({});
                let (s, v) = json_req(&h.app, &r.method, &uri, Some(body), auth).await;
                if !s.is_client_error() {
                    failures.push(format!("{} {uri}: {s} {v}", r.method));
                }
                continue;
            }
            for query in [
                "?limit=100&days=7&status=all".to_owned(),
                format!("?agent_id={}&group_id={}", x.host, x.group),
            ] {
                let uri = format!("{uri}{query}");
                let (s, _, body) = raw(&h, "GET", &uri, Some(&cookie), None, None).await;
                let text = String::from_utf8_lossy(&body);
                if s.is_server_error() {
                    failures.push(format!("GET {uri}: {s}"));
                }
                if s.is_success() {
                    served += 1;
                }
                if let Some(m) = marks.iter().find(|m| text.contains(**m)) {
                    failures.push(format!("GET {uri} ({s}) shows {m}: {text:.300}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures[..failures.len().min(40)].join("\n")
    );
    assert!(served > 60, "only {served} answers");
    let alerts: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM alert_events WHERE tenant_id = $1::uuid AND recovery_of IS NULL",
    )
    .bind(&first)
    .fetch_all(&pool)
    .await
    .expect("alerts");
    assert!(!alerts.is_empty());
    for id in alerts {
        for part in ["fix", "trace"] {
            let uri = format!("/api/v1/alerts/{id}/{part}");
            let (s, v) = json_req(&h.app, "GET", &uri, None, auth).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{uri}: {v}");
        }
    }
    assert_eq!(seen_by(&pool, &first).await, before);
}

/// Valid requests of one customer that name a row of another, and requests
/// that change what all customers share.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn customers_cannot_use_each_others_rows(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, x) = split_fleet(&h, &pool).await;
    rest_of_a_customer(&h, &pool).await;
    let (cookie, csrf) = other_customer(&h, &pool).await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let id = async |sql: &'static str| -> String {
        sqlx::query_scalar(sql).fetch_one(&pool).await.expect(sql)
    };
    let channel = id("SELECT id::text FROM notification_channels").await;
    let role = id("SELECT id::text FROM roles WHERE name = 'zzhidden'").await;
    let me = id("SELECT id::text FROM users WHERE username = 'other'").await;
    let admin = id("SELECT id::text FROM users WHERE username = 'admin'").await;
    let window = id("SELECT id::text FROM maintenance_windows").await;

    let create = async |uri: &str, body: serde_json::Value| -> (StatusCode, serde_json::Value) {
        json_req(&h.app, "POST", uri, Some(body), auth).await
    };
    // A name that another customer uses is free.
    let (s, own) = create("/api/v1/host-groups", json!({"name": "zzhidden"})).await;
    assert_eq!(s, StatusCode::CREATED, "{own}");
    let own = own["id"].as_str().expect("id").to_owned();
    let schedule = |group: &str, window: Option<&str>| {
        json!({"name": "s", "group_id": group, "selection": "all", "maintenance_window_id": window,
            "frequency": "daily", "hour": 1, "minute": 0, "timezone": "UTC"})
    };
    let first = invoker_database::scope::DEFAULT_TENANT.to_string();
    let before = seen_by(&pool, &first).await;
    for (method, uri, body) in [
        (
            "PUT",
            format!("/api/v1/host-groups/{own}/members"),
            json!({"agent_ids": [x.host]}),
        ),
        (
            "PUT",
            format!("/api/v1/host-groups/{}/members", x.group),
            json!({"agent_ids": []}),
        ),
        (
            "PUT",
            format!("/api/v1/host-groups/{}", x.group),
            json!({"name": "taken"}),
        ),
        (
            "PUT",
            format!("/api/v1/users/{me}/roles"),
            json!({"role_ids": [role]}),
        ),
        (
            "PUT",
            format!("/api/v1/users/{admin}/roles"),
            json!({"role_ids": []}),
        ),
        (
            "PATCH",
            format!("/api/v1/users/{admin}"),
            json!({"is_active": false}),
        ),
        (
            "POST",
            format!("/api/v1/users/{admin}/reset-password"),
            json!({"new_password": "Taken-0ver-Passw0rd"}),
        ),
        (
            "PATCH",
            format!("/api/v1/roles/{role}"),
            json!({"permissions": ["users.read"]}),
        ),
        (
            "PATCH",
            format!("/api/v1/hosts/{}/context", x.host),
            json!({"environment": "taken"}),
        ),
        (
            "POST",
            "/api/v1/users".into(),
            json!({"username": "new-user", "password": "Initial-Passw0rd-123", "role_ids": [role]}),
        ),
        (
            "POST",
            "/api/v1/patch-schedules".into(),
            schedule(&x.group, None),
        ),
        (
            "POST",
            "/api/v1/patch-schedules".into(),
            schedule(&own, Some(&window)),
        ),
        (
            "POST",
            "/api/v1/patch-jobs".into(),
            json!({"name": "j", "agent_ids": [x.host], "selection": {"kind": "all"}}),
        ),
        (
            "POST",
            "/api/v1/alert-rules".into(),
            json!({"name": "r", "min_severity": "low", "channel_ids": [channel]}),
        ),
        (
            "POST",
            "/api/v1/report-schedules".into(),
            json!({"name": "r", "kind": "patches", "format": "csv",
            "frequency": "daily", "hour": 1, "minute": 0, "timezone": "UTC", "channel_id": channel}),
        ),
        (
            "POST",
            "/api/v1/vulnerability-exceptions".into(),
            json!({"cve_id": "CVE-2024-7777", "scope": "host",
            "agent_id": x.host, "kind": "accepted_risk", "reason": "not our own host", "days": 30}),
        ),
        // Shared by all customers: only the operator may change it.
        (
            "PUT",
            "/api/v1/branding".into(),
            json!({"organization": "taken"}),
        ),
        ("GET", "/api/v1/tenants".into(), json!({})),
        (
            "POST",
            "/api/v1/tenants".into(),
            json!({"name": "Mine", "admin": {"username": "mine", "password": "Initial-Passw0rd-123"}}),
        ),
        (
            "PATCH",
            format!("/api/v1/tenants/{first}"),
            json!({"name": "taken"}),
        ),
        (
            "PATCH",
            format!("/api/v1/tenants/{OTHER_TENANT}"),
            json!({"name": "renamed"}),
        ),
        ("GET", "/api/v1/audit-forwarding".into(), json!({})),
        (
            "PUT",
            "/api/v1/benchmarks/schedule".into(),
            json!({"schedule": null}),
        ),
        (
            "POST",
            "/api/v1/intel/sources/cisa_kev/sync".into(),
            json!({}),
        ),
    ] {
        let (s, v) = json_req(&h.app, method, &uri, Some(body), auth).await;
        assert!(s.is_client_error(), "{method} {uri}: {s} {v}");
        assert_ne!(
            v,
            serde_json::Value::Null,
            "{method} {uri} was not read: {v}"
        );
    }
    assert_eq!(seen_by(&pool, &first).await, before);

    // The machine of another customer, enrolled again: a new host here, and
    // nothing changes there.
    let (s, t) = create(
        "/api/v1/enrollment-tokens",
        json!({"name": "t", "max_uses": 1}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    sqlx::query("UPDATE agents SET machine_id = $1 WHERE id = $2::uuid")
        .bind(common::MACHINE_ID)
        .bind(&x.host)
        .execute(&pool)
        .await
        .expect("machine");
    let before = seen_by(&pool, &first).await;
    let (s, e, _) = h.enroll(t["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{e}");
    let (s, hosts) = json_req(&h.app, "GET", "/api/v1/hosts", None, auth).await;
    assert_eq!((s, &hosts["total"]), (StatusCode::OK, &json!(1)), "{hosts}");
    assert_eq!(hosts["items"][0]["id"], e["agent_id"]);
    assert_eq!(seen_by(&pool, &first).await, before);
}
