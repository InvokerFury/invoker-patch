//! Patch compliance: SLA status, remediation performance and the daily
//! history. Needs `reports.read`.

use axum::Json;
use axum::extract::{Query, State};
use invoker_database::repo::compliance::{
    self, ComplianceSummary, HistoryPoint, HostCompliance, Scope,
};
use invoker_database::repo::groups;
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

pub(crate) fn validate_scope(s: &Scope) -> ApiResult<()> {
    if let Some(e) = s.environment.as_deref()
        && !groups::valid_environment(e)
    {
        return Err(ApiError::validation("invalid environment"));
    }
    if s.os_distro
        .as_deref()
        .is_some_and(|d| d.is_empty() || d.len() > 64)
    {
        return Err(ApiError::validation("invalid os_distro"));
    }
    Ok(())
}

#[utoipa::path(get, path = "/api/v1/compliance/summary", tag = "reports", params(Scope),
    responses((status = 200, body = ComplianceSummary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
    Query(scope): Query<Scope>,
) -> ApiResult<Json<ComplianceSummary>> {
    principal.require(Permission::ReportsRead)?;
    validate_scope(&scope)?;
    Ok(Json(compliance::summary(&state.pool, &scope).await?))
}

#[utoipa::path(get, path = "/api/v1/compliance/hosts", tag = "reports", params(Scope, PageRequest),
    responses((status = 200, body = Page<HostCompliance>)))]
pub async fn hosts(
    State(state): State<AppState>,
    principal: Principal,
    Query(scope): Query<Scope>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<HostCompliance>>> {
    principal.require(Permission::ReportsRead)?;
    validate_scope(&scope)?;
    Ok(Json(compliance::hosts(&state.pool, &scope, page).await?))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct HistoryQuery {
    /// Days back from today (UTC), 1-730. Default 90.
    pub days: Option<i32>,
}

#[utoipa::path(get, path = "/api/v1/compliance/history", tag = "reports", params(Scope, HistoryQuery),
    responses((status = 200, body = Vec<HistoryPoint>)))]
pub async fn history(
    State(state): State<AppState>,
    principal: Principal,
    Query(scope): Query<Scope>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Vec<HistoryPoint>>> {
    principal.require(Permission::ReportsRead)?;
    validate_scope(&scope)?;
    let days = q.days.unwrap_or(90);
    if !(1..=730).contains(&days) {
        return Err(ApiError::validation("days must be between 1 and 730"));
    }
    Ok(Json(compliance::history(&state.pool, &scope, days).await?))
}
