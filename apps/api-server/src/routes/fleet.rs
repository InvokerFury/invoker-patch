//! Fleet-wide dashboard views: host states, package trend, and the package
//! and repository catalogues. Read-only.

use axum::Json;
use axum::extract::{Query, State};
use invoker_database::repo::{docker, fleet};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Update, compliance and OS counts over active hosts.
#[utoipa::path(get, path = "/api/v1/fleet/overview", tag = "hosts",
    responses((status = 200, body = fleet::FleetOverview)))]
pub async fn overview(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<fleet::FleetOverview>> {
    let allowed = principal.require_hosts(Permission::HostsRead)?;
    Ok(Json(fleet::overview(&state.pool, allowed).await?))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct TrendQuery {
    /// Days back from now, 1-365. Default 30. Up to 7 days the points are
    /// hourly, beyond that daily.
    pub days: Option<i32>,
}

/// Installed, outdated and security package totals over time. The worker
/// records one point per hour. Empty for users limited to host groups.
#[utoipa::path(get, path = "/api/v1/fleet/package-trend", tag = "hosts", params(TrendQuery),
    responses((status = 200, body = Vec<fleet::PackageTrendPoint>)))]
pub async fn package_trend(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<TrendQuery>,
) -> ApiResult<Json<Vec<fleet::PackageTrendPoint>>> {
    let allowed = principal.require_hosts(Permission::HostsRead)?;
    let days = q.days.unwrap_or(30);
    if !(1..=365).contains(&days) {
        return Err(ApiError::validation("days must be between 1 and 365"));
    }
    // The history covers the whole fleet and cannot be split by host.
    if allowed.is_some() {
        return Ok(Json(vec![]));
    }
    Ok(Json(fleet::package_trend(&state.pool, days).await?))
}

/// Packages installed on active hosts, one row per name.
#[utoipa::path(get, path = "/api/v1/packages", tag = "hosts", params(fleet::PackageFilter, PageRequest),
    responses((status = 200, body = Page<fleet::FleetPackage>)))]
pub async fn packages(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<fleet::PackageFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<fleet::FleetPackage>>> {
    let allowed = principal.require_hosts(Permission::InventoryRead)?;
    if f.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    if let Some(s) = f.status.as_deref()
        && !matches!(s, "outdated" | "security")
    {
        return Err(ApiError::validation("status must be outdated or security"));
    }
    if let Some(s) = f.sort.as_deref()
        && !matches!(s, "security" | "outdated" | "hosts" | "name")
    {
        return Err(ApiError::validation(
            "sort must be security, outdated, hosts or name",
        ));
    }
    Ok(Json(fleet::packages(&state.pool, &f, page, allowed).await?))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct PackageHostsQuery {
    /// Exact package name. Required; defaulted so that a missing name is
    /// answered after the permission check, like any other bad value.
    #[serde(default)]
    pub name: String,
}

/// Active hosts that have a package installed, with the available update.
#[utoipa::path(get, path = "/api/v1/packages/hosts", tag = "hosts", params(PackageHostsQuery, PageRequest),
    responses((status = 200, body = Page<fleet::PackageHost>)))]
pub async fn package_hosts(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<PackageHostsQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<fleet::PackageHost>>> {
    let allowed = principal.require_hosts(Permission::InventoryRead)?;
    if q.name.is_empty() || q.name.len() > 256 {
        return Err(ApiError::validation("name must be 1-256 characters"));
    }
    Ok(Json(
        fleet::package_hosts(&state.pool, &q.name, page, allowed).await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct RepositoryQuery {
    /// Case-insensitive match on id, name or URL.
    pub search: Option<String>,
    /// Only repositories enabled on some host (or, with false, on none).
    pub enabled: Option<bool>,
}

/// Docker containers on active hosts, those with a problem first.
#[utoipa::path(get, path = "/api/v1/containers", tag = "hosts", params(docker::ContainerFilter, PageRequest),
    responses((status = 200, body = Page<docker::Container>)))]
pub async fn containers(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<docker::ContainerFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<docker::Container>>> {
    let allowed = principal.require_hosts(Permission::InventoryRead)?;
    if q.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    if q.status
        .as_deref()
        .is_some_and(|s| !docker::STATUSES.contains(&s))
    {
        return Err(ApiError::validation(
            "status must be problem, running or stopped",
        ));
    }
    if q.sort
        .as_deref()
        .is_some_and(|s| !docker::SORTS.contains(&s))
    {
        return Err(ApiError::validation("sort must be cpu or memory"));
    }
    let usage = principal
        .require_hosts(Permission::MetricsRead)
        .is_ok()
        .then(|| super::aiops::stale_secs(&state));
    Ok(Json(
        docker::list(&state.pool, &q, page, allowed, usage).await?,
    ))
}

/// Repositories configured on active hosts, one row per id, name and URL.
#[utoipa::path(get, path = "/api/v1/repositories", tag = "hosts", params(RepositoryQuery, PageRequest),
    responses((status = 200, body = Page<fleet::FleetRepository>)))]
pub async fn repositories(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<RepositoryQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<fleet::FleetRepository>>> {
    let allowed = principal.require_hosts(Permission::InventoryRead)?;
    if q.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    Ok(Json(
        fleet::repositories(&state.pool, q.search.as_deref(), q.enabled, page, allowed).await?,
    ))
}
