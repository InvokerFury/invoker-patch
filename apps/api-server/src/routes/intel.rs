//! CVE intelligence: source freshness and the CVE catalogue.
//!
//! All text returned here comes from external feeds. It is served as JSON
//! data and rendered escaped by the dashboard.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::cves;
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::Serialize;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Serialize, utoipa::ToSchema)]
pub struct SourcesResponse {
    pub sources: Vec<cves::SourceStatus>,
    /// True when at least one source is enabled and every enabled source has
    /// synchronised recently. When false,
    /// the dashboard must not present the intelligence as current.
    pub current: bool,
}

/// Synchronisation status and freshness of each intelligence source.
#[utoipa::path(get, path = "/api/v1/intel/sources", tag = "intel", responses((status = 200, body = SourcesResponse)))]
pub async fn sources(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<SourcesResponse>> {
    principal.require(Permission::CvesRead)?;
    let sources = cves::list_sources(&state.pool, state.cfg.intel.stale_after_intervals).await?;
    let current =
        sources.iter().any(|s| s.enabled) && sources.iter().all(|s| !s.enabled || !s.stale);
    Ok(Json(SourcesResponse { sources, current }))
}

/// Ask the worker to synchronise a source now.
#[utoipa::path(post, path = "/api/v1/intel/sources/{provider}/sync", tag = "intel",
    responses((status = 202), (status = 404)))]
pub async fn request_sync(
    State(state): State<AppState>,
    principal: Principal,
    Path(provider): Path<String>,
) -> ApiResult<StatusCode> {
    principal.require_platform(Permission::CvesSync)?;
    let provider: invoker_cve_intelligence::Provider =
        provider.parse().map_err(|_| ApiError::NotFound)?;
    let mut tx = state.pool.begin().await?;
    if !cves::request_sync(&mut *tx, provider.code()).await? {
        return Err(ApiError::NotFound);
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("intel.sync_request").target("cve_source", provider.code()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

/// Counts for the intelligence overview.
#[utoipa::path(get, path = "/api/v1/cves/summary", tag = "intel", responses((status = 200, body = cves::IntelSummary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<cves::IntelSummary>> {
    principal.require(Permission::CvesRead)?;
    Ok(Json(cves::summary(&state.pool).await?))
}

/// Recent changes to CVEs: scores, KEV status, advisories and fixes.
#[utoipa::path(get, path = "/api/v1/cves/changes", tag = "intel", params(PageRequest),
    responses((status = 200, body = Page<cves::RecentChange>)))]
pub async fn changes(
    State(state): State<AppState>,
    principal: Principal,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<cves::RecentChange>>> {
    principal.require(Permission::CvesRead)?;
    Ok(Json(cves::recent_changes(&state.pool, page).await?))
}

/// Search the CVE catalogue.
#[utoipa::path(get, path = "/api/v1/cves", tag = "intel", params(cves::CveFilter, PageRequest),
    responses((status = 200, body = Page<cves::CveSummaryRow>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(filter): Query<cves::CveFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<cves::CveSummaryRow>>> {
    principal.require(Permission::CvesRead)?;
    if filter.search.as_deref().is_some_and(|s| s.len() > 200) {
        return Err(ApiError::validation("search term too long"));
    }
    if let Some(s) = filter.severity.as_deref()
        && !matches!(s, "critical" | "high" | "medium" | "low" | "none")
    {
        return Err(ApiError::validation("unknown severity"));
    }
    if filter.min_epss.is_some_and(|e| !(0.0..=1.0).contains(&e)) {
        return Err(ApiError::validation("min_epss must be between 0 and 1"));
    }
    if let Some(s) = filter.sort.as_deref()
        && !cves::CVE_SORTS.contains(&s)
    {
        return Err(ApiError::validation("unknown sort"));
    }
    Ok(Json(cves::list(&state.pool, &filter, page).await?))
}

/// One CVE with its recorded changes.
#[utoipa::path(get, path = "/api/v1/cves/{id}", tag = "intel", responses((status = 200, body = cves::CveDetail), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<String>,
) -> ApiResult<Json<cves::CveDetail>> {
    principal.require(Permission::CvesRead)?;
    let id = invoker_cve_intelligence::normalize_cve_id(&id).ok_or(ApiError::NotFound)?;
    Ok(Json(cves::get(&state.pool, &id).await?))
}
