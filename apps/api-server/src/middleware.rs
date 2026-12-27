//! Cross-cutting HTTP layers: request ids, tracing, metrics, security headers.

use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use invoker_observability::names;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Content Security Policy for the WASM frontend: same-origin only.
/// `wasm-unsafe-eval` is required to instantiate WebAssembly.
const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
    base-uri 'none'; form-action 'self'; object-src 'none'";

pub fn apply(router: Router, state: &AppState) -> Router {
    let cfg = &state.cfg.server;
    let layers = ServiceBuilder::new()
        .layer(SetSensitiveHeadersLayer::new([header::AUTHORIZATION, header::COOKIE, header::SET_COOKIE]))
        .layer(SetRequestIdLayer::new(REQUEST_ID, MakeRequestUuid))
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request| {
                let rid = req.headers().get(REQUEST_ID).and_then(|v| v.to_str().ok()).unwrap_or("-");
                tracing::info_span!("http", method = %req.method(), path = %req.uri().path(), request_id = %rid)
            }),
        )
        .layer(PropagateRequestIdLayer::new(REQUEST_ID))
        .layer(CatchPanicLayer::new())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(cfg.request_timeout_secs),
        ))
        .layer(middleware::from_fn_with_state(cfg.max_body_bytes, body_limit))
        .layer(header_layer(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(header::X_FRAME_OPTIONS, "DENY"))
        .layer(header_layer(header::REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(header::CONTENT_SECURITY_POLICY, CSP))
        .layer(header_layer(
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ))
        .layer(header_layer(header::STRICT_TRANSPORT_SECURITY, "max-age=31536000; includeSubDomains"));
    router
        .layer(middleware::from_fn(tenant_scope))
        .layer(middleware::from_fn(no_store_api))
        .layer(layers)
}

/// A route that takes a large body: a signed agent release upload
/// (base64 binary up to [`invoker_agent_protocol::release::MAX_BINARY_BYTES`]).
pub const RELEASE_UPLOAD_PATH: &str = "/api/v1/agent-releases";
pub const RELEASE_UPLOAD_MAX_BYTES: usize =
    (invoker_agent_protocol::release::MAX_BINARY_BYTES as usize) / 3 * 4 + 1024 * 1024;

/// Evidence may come with a file (base64).
pub const EVIDENCE_PATH: &str = "/api/v1/compliance/evidence";
pub const EVIDENCE_MAX_BYTES: usize = crate::routes::frameworks::FILE_MAX_BYTES / 3 * 4 + 64 * 1024;

/// Request body limit: `server.max_body_bytes`, except for uploads.
/// Declared sizes are refused up front; streamed bodies stop at the limit.
async fn body_limit(
    axum::extract::State(max): axum::extract::State<usize>,
    req: Request,
    next: Next,
) -> Response {
    use axum::response::IntoResponse;
    let post = req.method() == axum::http::Method::POST;
    let limit = match req.uri().path() {
        RELEASE_UPLOAD_PATH if post => RELEASE_UPLOAD_MAX_BYTES,
        EVIDENCE_PATH if post => EVIDENCE_MAX_BYTES,
        _ => max,
    };
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let req = req.map(|b| axum::body::Body::new(http_body_util::Limited::new(b, limit)));
    next.run(req).await
}

fn header_layer(name: HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(value))
}

/// Must be installed with `route_layer` so `MatchedPath` is available
/// (keeps metric label cardinality bounded to route templates).
pub async fn record_metrics(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".into());
    let method = req.method().to_string();
    let resp = next.run(req).await;
    let status = resp.status().as_u16().to_string();
    metrics::counter!(names::HTTP_REQUESTS_TOTAL, "method" => method.clone(), "route" => route.clone(), "status" => status)
        .increment(1);
    metrics::histogram!(names::HTTP_REQUEST_DURATION, "method" => method, "route" => route)
        .record(start.elapsed().as_secs_f64());
    resp
}

/// Until the caller is known, a request reaches no customer's data.
pub async fn tenant_scope(req: Request, next: Next) -> Response {
    invoker_database::scope::request(next.run(req)).await
}

/// For routes that run before the caller is known, or without one.
pub async fn platform_scope(req: Request, next: Next) -> Response {
    invoker_database::scope::platform(next.run(req)).await
}

/// API responses can contain sensitive data; forbid caching.
async fn no_store_api(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    if is_api {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}
