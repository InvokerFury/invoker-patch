//! Liveness, readiness and Prometheus metrics for the worker.

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use metrics_exporter_prometheus::PrometheusHandle;
use sqlx::PgPool;

#[derive(Clone)]
struct HealthState {
    pool: PgPool,
    metrics: Option<PrometheusHandle>,
    token: Option<String>,
    delivers: bool,
}

/// `token`: optional bearer token required on `/metrics` (`server.metrics_token`).
/// `delivers`: `notifications.enabled`.
pub fn router(
    pool: PgPool,
    metrics: Option<PrometheusHandle>,
    token: Option<String>,
    delivers: bool,
) -> Router {
    Router::new()
        .route("/health/live", get(|| async { "ok" }))
        .route("/health/ready", get(ready))
        .route("/health/alerting", get(alerting))
        .route("/metrics", get(render_metrics))
        .with_state(HealthState {
            pool,
            metrics,
            token,
            delivers,
        })
}

async fn ready(State(s): State<HealthState>) -> impl IntoResponse {
    match invoker_database::ping(&s.pool).await {
        Ok(()) => (StatusCode::OK, "ok"),
        Err(e) => {
            tracing::warn!(error = %e, "readiness check failed");
            (StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
        }
    }
}

/// Whether alerts are found and sent, for a monitor outside this server.
async fn alerting(State(s): State<HealthState>) -> impl IntoResponse {
    match invoker_database::repo::alert_trace::blocked(&s.pool, s.delivers).await {
        Ok(None) => (StatusCode::OK, "ok".to_owned()),
        Ok(Some(why)) => (StatusCode::SERVICE_UNAVAILABLE, why),
        Err(e) => {
            tracing::warn!(error = %e, "alerting check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "database_unavailable".to_owned(),
            )
        }
    }
}

async fn render_metrics(
    State(s): State<HealthState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !invoker_observability::metrics_authorized(auth, s.token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    match &s.metrics {
        Some(h) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
            h.render(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
