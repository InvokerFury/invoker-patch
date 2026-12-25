//! Patch compliance: SLA status, remediation performance and the daily
//! history. Needs `reports.read`.

use axum::Json;
use axum::extract::{Query, State};
use invoker_database::repo::compliance::{
    self, ComplianceSummary, HistoryPoint, HostCompliance, Scope, SlaViolation,
};
use invoker_database::repo::groups;
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};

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
    Query(mut scope): Query<Scope>,
) -> ApiResult<Json<ComplianceSummary>> {
    scope.allowed = principal
        .require_hosts(Permission::ReportsRead)?
        .map(<[_]>::to_vec);
    validate_scope(&scope)?;
    Ok(Json(compliance::summary(&state.pool, &scope).await?))
}

#[utoipa::path(get, path = "/api/v1/compliance/hosts", tag = "reports", params(Scope, PageRequest),
    responses((status = 200, body = Page<HostCompliance>)))]
pub async fn hosts(
    State(state): State<AppState>,
    principal: Principal,
    Query(mut scope): Query<Scope>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<HostCompliance>>> {
    scope.allowed = principal
        .require_hosts(Permission::ReportsRead)?
        .map(<[_]>::to_vec);
    validate_scope(&scope)?;
    Ok(Json(compliance::hosts(&state.pool, &scope, page).await?))
}

/// Open findings past their SLA target.
#[utoipa::path(get, path = "/api/v1/compliance/violations", tag = "reports", params(Scope, PageRequest),
    responses((status = 200, body = Page<SlaViolation>)))]
pub async fn violations(
    State(state): State<AppState>,
    principal: Principal,
    Query(mut scope): Query<Scope>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<SlaViolation>>> {
    scope.allowed = principal
        .require_hosts(Permission::ReportsRead)?
        .map(<[_]>::to_vec);
    validate_scope(&scope)?;
    Ok(Json(
        compliance::violations(&state.pool, &scope, page).await?,
    ))
}

/// Remediation targets in days from detection, per risk level.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SlaPolicy {
    pub critical_days: u32,
    pub high_days: u32,
    pub medium_days: u32,
    pub low_days: u32,
}

/// The configured remediation targets (`risk.sla`).
#[utoipa::path(get, path = "/api/v1/compliance/policy", tag = "reports",
    responses((status = 200, body = SlaPolicy)))]
pub async fn policy(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<SlaPolicy>> {
    principal.require_hosts(Permission::ReportsRead)?;
    let s = state.cfg.risk.sla;
    Ok(Json(SlaPolicy {
        critical_days: s.critical_days,
        high_days: s.high_days,
        medium_days: s.medium_days,
        low_days: s.low_days,
    }))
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
    Query(mut scope): Query<Scope>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Vec<HistoryPoint>>> {
    scope.allowed = principal
        .require_hosts(Permission::ReportsRead)?
        .map(<[_]>::to_vec);
    validate_scope(&scope)?;
    let days = q.days.unwrap_or(90);
    if !(1..=730).contains(&days) {
        return Err(ApiError::validation("days must be between 1 and 730"));
    }
    Ok(Json(compliance::history(&state.pool, &scope, days).await?))
}
