//! Checks that the server makes itself: websites, ports, certificates and
//! domains. Reading needs `metrics.read`, changing `hosts.write`. They belong
//! to no host, so users limited to host groups do not see them.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::external_checks::{
    self as repo, CheckHour, CheckInput, ExternalCheck, MAX_CHECKS,
};
use invoker_external_checks::Target;
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Shortest time between two checks that people ask for.
const PAUSE_SECS: i64 = 15;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalCheckBody {
    pub name: String,
    /// One of `{"kind": "website", "url": "https://www.example.com/", "status": 200}`,
    /// `{"kind": "port", "host": "mail.example.com", "port": 25}`,
    /// `{"kind": "certificate", "host": "www.example.com", "port": 443, "days": 21}` and
    /// `{"kind": "domain", "domain": "example.com", "days": 30}`. Websites and
    /// certificates take `"any_certificate": true` for a private issuer.
    #[schema(value_type = Object)]
    pub target: serde_json::Value,
    /// Of the alert: `low`, `medium`, `high` or `critical`.
    #[serde(default = "high")]
    pub severity: String,
    /// Up to a day. At least 60 for websites and ports (300 when omitted),
    /// 3600 for certificates (21600) and 21600 for domains (86400).
    pub interval_secs: Option<i32>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn high() -> String {
    "high".into()
}

fn yes() -> bool {
    true
}

fn input(b: &ExternalCheckBody) -> ApiResult<CheckInput<'_>> {
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "the name must have 1 to 100 printable characters",
        ));
    }
    let target = Target::parse(b.target.clone())
        .map_err(|e| ApiError::validation(format!("target: {e}")))?;
    if !["low", "medium", "high", "critical"].contains(&b.severity.as_str()) {
        return Err(ApiError::validation(
            "severity must be low, medium, high or critical",
        ));
    }
    let (least, usual) = target.intervals();
    let interval_secs = b.interval_secs.unwrap_or(usual);
    if !(least..=86_400).contains(&interval_secs) {
        return Err(ApiError::validation(format!(
            "interval_secs must be between {least} and 86400 for this kind of check"
        )));
    }
    Ok(CheckInput {
        name,
        target: serde_json::to_value(&target).map_err(|e| ApiError::Internal(e.into()))?,
        severity: &b.severity,
        interval_secs,
        enabled: b.enabled,
    })
}

fn event(action: &'static str, c: &ExternalCheck) -> AuditEvent {
    AuditEvent::new(action)
        .target("external_check", c.id.to_string())
        .details(serde_json::json!({
            "name": c.name, "target": c.target, "severity": c.severity,
            "interval_secs": c.interval_secs, "enabled": c.enabled,
        }))
}

/// Checks with what they found last, problems first.
#[utoipa::path(get, path = "/api/v1/aiops/external-checks", tag = "aiops",
    responses((status = 200, body = [ExternalCheck]), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<ExternalCheck>>> {
    principal.require(Permission::MetricsRead)?;
    Ok(Json(repo::list(&state.pool).await?))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Option<Uuid>,
    body: ExternalCheckBody,
) -> ApiResult<ExternalCheck> {
    principal.require(Permission::HostsWrite)?;
    let new = input(&body)?;
    let mut tx = state.pool.begin().await?;
    if let Some(id) = id {
        repo::lock(&mut tx, id).await?;
    } else if repo::count(&mut tx).await? >= MAX_CHECKS {
        return Err(ApiError::Conflict(format!(
            "there are already {MAX_CHECKS} checks, which is the limit"
        )));
    }
    let saved = repo::save(&mut tx, id, &new, &principal.user.username).await?;
    let c = repo::lock(&mut tx, saved).await?;
    let action = if id.is_some() {
        "external_check.update"
    } else {
        "external_check.create"
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &event(action, &c)).await?;
    tx.commit().await?;
    Ok(c)
}

/// Create a check. The worker makes it within seconds.
#[utoipa::path(post, path = "/api/v1/aiops/external-checks", tag = "aiops", request_body = ExternalCheckBody,
    responses((status = 201, body = ExternalCheck), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ExternalCheckBody>,
) -> ApiResult<(StatusCode, Json<ExternalCheck>)> {
    let c = save(state, principal, None, body).await?;
    Ok((StatusCode::CREATED, Json(c)))
}

/// Replace a check. With another target its history starts again.
#[utoipa::path(put, path = "/api/v1/aiops/external-checks/{id}", tag = "aiops", request_body = ExternalCheckBody,
    responses((status = 200, body = ExternalCheck), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ExternalCheckBody>,
) -> ApiResult<Json<ExternalCheck>> {
    Ok(Json(save(state, principal, Some(id), body).await?))
}

/// Delete a check with its history. Its open alert ends.
#[utoipa::path(delete, path = "/api/v1/aiops/external-checks/{id}", tag = "aiops",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let c = repo::lock(&mut tx, id).await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("external_check.delete", &c),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Make a check now instead of at its next time.
#[utoipa::path(post, path = "/api/v1/aiops/external-checks/{id}/run", tag = "aiops",
    responses((status = 202), (status = 403), (status = 404), (status = 409)))]
pub async fn run(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let c = repo::lock(&mut tx, id).await?;
    if !repo::request_run(&mut tx, id, PAUSE_SECS).await? {
        return Err(ApiError::Conflict(if c.enabled {
            "the check was made a moment ago".into()
        } else {
            "the check is off".into()
        }));
    }
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct HistoryQuery {
    /// 1 to 90 days, 1 when omitted. Up to a week it is given by hour, then
    /// by six hours.
    pub days: Option<i32>,
}

/// How a website or port did over time. Empty for certificates and domains.
#[utoipa::path(get, path = "/api/v1/aiops/external-checks/{id}/history", tag = "aiops", params(HistoryQuery),
    responses((status = 200, body = [CheckHour]), (status = 403), (status = 404), (status = 422)))]
pub async fn history(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Vec<CheckHour>>> {
    principal.require(Permission::MetricsRead)?;
    let days = q.days.unwrap_or(1);
    if !(1..=90).contains(&days) {
        return Err(ApiError::validation("days must be between 1 and 90"));
    }
    let step = if days <= 7 { 1 } else { 6 };
    Ok(Json(repo::history(&state.pool, id, days, step).await?))
}
