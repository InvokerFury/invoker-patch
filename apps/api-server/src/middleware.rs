//! Cross-cutting HTTP layers: request ids, tracing, metrics, security headers.

use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use invoker_audit::{AuditEvent, Outcome};
use invoker_observability::names;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::error::ErrorCode;
use crate::principal::{Caller, is_plain_id, is_safe};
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
        // First, so that answers of the layers below carry them too.
        .layer(header_layer(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(header::X_FRAME_OPTIONS, "DENY"))
        .layer(header_layer(header::REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(header::CONTENT_SECURITY_POLICY, CSP))
        .layer(header_layer(
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ))
        .layer(header_layer(header::STRICT_TRANSPORT_SECURITY, "max-age=31536000; includeSubDomains"))
        .map_request(drop_odd_request_id)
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
        .layer(middleware::from_fn_with_state(cfg.max_body_bytes, body_limit));
    router
        .layer(middleware::from_fn_with_state(state.clone(), refusals))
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

/// The same for the channel of the hosts.
pub async fn host_scope(req: Request, next: Next) -> Response {
    invoker_database::scope::host(next.run(req)).await
}

/// For routes that run before the caller is known, or without one.
pub async fn platform_scope(req: Request, next: Next) -> Response {
    invoker_database::scope::platform(next.run(req)).await
}

/// Files of the dashboard are UTF-8, which the type of a page does not say.
pub fn name_charset<B>(mut resp: axum::http::Response<B>) -> axum::http::Response<B> {
    if let Some(t) = resp.headers_mut().get_mut(header::CONTENT_TYPE)
        && t == "text/html"
    {
        *t = HeaderValue::from_static("text/html; charset=utf-8");
    }
    resp
}

/// A caller may bring its own request id, which ends up in logs and audit
/// records: only a short, plain one. Others are replaced.
fn drop_odd_request_id<B>(mut req: axum::http::Request<B>) -> axum::http::Request<B> {
    if req
        .headers()
        .get(REQUEST_ID)
        .is_some_and(|v| !is_plain_id(v))
    {
        req.headers_mut().remove(REQUEST_ID);
    }
    req
}

/// Log requests that a signed-in user was not allowed to make, and audit those
/// that would have changed something. A flood of them is audited only at its
/// start.
async fn refusals(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let caller = Caller::default();
    req.extensions_mut().insert(caller.clone());
    let (method, path) = (req.method().clone(), req.uri().path().to_owned());
    let resp = next.run(req).await;
    if resp.status() != StatusCode::FORBIDDEN {
        return resp;
    }
    let Some(principal) = caller.0.get() else {
        return resp;
    };
    let code = resp
        .extensions()
        .get::<ErrorCode>()
        .map_or("forbidden", |c| c.0);
    tracing::warn!(user = %principal.user.username, %method, path, code, "request refused");
    if is_safe(&method) {
        return resp;
    }
    let key = principal.user.id.to_string();
    if state.refusal_limiter.check(&key).is_ok() {
        state.refusal_limiter.fail(&key);
        // A request without the CSRF token ended before this.
        invoker_database::scope::enter(principal.user.tenant_id);
        invoker_audit::record_detached(
            &state.pool,
            &principal.actor(),
            &AuditEvent::new("access.refused")
                .outcome(Outcome::Denied)
                .details(serde_json::json!({
                    "method": method.as_str(),
                    "path": path.chars().take(200).collect::<String>(),
                    "code": code,
                })),
        )
        .await;
    }
    resp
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
