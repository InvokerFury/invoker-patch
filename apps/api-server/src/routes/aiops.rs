//! Resource metrics: state and history of hosts, and of the fleet.

use axum::Json;
use axum::extract::{Path, Query, State};
use invoker_database::repo::compliance::Scope;
use invoker_database::repo::{container_metrics, device_metrics, forecast, metrics};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Age in seconds from which the newest sample says nothing any more.
pub(super) fn stale_secs(state: &AppState) -> i64 {
    state.cfg.agent.metrics_stale_secs()
}

/// The hosts asked for, within the limit of the user.
fn scope(principal: &Principal, mut s: Scope) -> ApiResult<Scope> {
    s.allowed = principal
        .require_hosts(Permission::MetricsRead)?
        .map(<[_]>::to_vec);
    Ok(s)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct RangeQuery {
    /// `1h`, `6h`, `24h` (default), `7d`, `30d` or `90d`.
    pub range: Option<String>,
}

impl RangeQuery {
    fn get(&self) -> ApiResult<metrics::Range> {
        metrics::Range::find(self.range.as_deref().unwrap_or("24h"))
            .ok_or_else(|| ApiError::validation("range must be 1h, 6h, 24h, 7d, 30d or 90d"))
    }
}

/// Newest resource metrics of a host, and their history.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/metrics", tag = "aiops", params(RangeQuery),
    responses((status = 200, body = metrics::HostMetrics), (status = 404)))]
pub async fn host(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<RangeQuery>,
) -> ApiResult<Json<metrics::HostMetrics>> {
    principal.require_host(Permission::MetricsRead, id)?;
    metrics::host(&state.pool, id, q.get()?, stale_secs(&state))
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ContainerQuery {
    /// Name of the container. Required.
    pub name: Option<String>,
    /// `1h`, `6h`, `24h` (default), `7d`, `30d` or `90d`.
    pub range: Option<String>,
}

/// CPU and memory of a container over time. It goes by the name, so a
/// container that was created again keeps its history.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/containers/history", tag = "aiops", params(ContainerQuery),
    responses((status = 200, body = container_metrics::ContainerHistory), (status = 422)))]
pub async fn container(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<ContainerQuery>,
) -> ApiResult<Json<container_metrics::ContainerHistory>> {
    principal.require_host(Permission::MetricsRead, id)?;
    // The names of containers are part of the inventory.
    principal.require_host(Permission::InventoryRead, id)?;
    let name = q.name.unwrap_or_default();
    if name.is_empty() || name.len() > 256 || name.contains('\0') {
        return Err(ApiError::validation("name must have 1 to 256 bytes"));
    }
    let range = RangeQuery { range: q.range }.get()?;
    Ok(Json(
        container_metrics::history(&state.pool, id, &name, range).await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct DeviceQuery {
    /// `filesystem`, `disk` or `interface`. Required.
    pub kind: Option<device_metrics::DeviceKind>,
    /// Mount point, or name of the device. Required.
    pub name: Option<String>,
    /// `1h`, `6h`, `24h` (default), `7d`, `30d` or `90d`.
    pub range: Option<String>,
}

/// What one filesystem, disk or network card of a host did over time.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/devices/history", tag = "aiops", params(DeviceQuery),
    responses((status = 200, body = device_metrics::DeviceHistory), (status = 422)))]
pub async fn device(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<DeviceQuery>,
) -> ApiResult<Json<device_metrics::DeviceHistory>> {
    principal.require_host(Permission::MetricsRead, id)?;
    let kind = q
        .kind
        .ok_or_else(|| ApiError::validation("kind must be filesystem, disk or interface"))?;
    let name = q.name.unwrap_or_default();
    if name.is_empty() || name.len() > device_metrics::MAX_NAME || name.contains('\0') {
        return Err(ApiError::validation("name must have 1 to 1024 bytes"));
    }
    let range = RangeQuery { range: q.range }.get()?;
    Ok(Json(
        device_metrics::history(&state.pool, id, kind, &name, range).await?,
    ))
}

/// When the filesystems of a host are expected to be full. A filesystem that
/// was mounted within the last hour may be missing.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/forecasts", tag = "aiops",
    responses((status = 200, body = Vec<forecast::FilesystemForecast>)))]
pub async fn host_forecasts(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<forecast::FilesystemForecast>>> {
    principal.require_host(Permission::MetricsRead, id)?;
    Ok(Json(forecast::of_host(&state.pool, id).await?))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct DaysQuery {
    /// 1 to 90, default 30.
    pub days: Option<i32>,
}

/// How full the three fullest filesystems of a host were on each day.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/filesystems/history", tag = "aiops", params(DaysQuery),
    responses((status = 200, body = Vec<forecast::FilesystemDay>), (status = 422)))]
pub async fn host_filesystems(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Vec<forecast::FilesystemDay>>> {
    principal.require_host(Permission::MetricsRead, id)?;
    let days = q.days.unwrap_or(30);
    if !(1..=90).contains(&days) {
        return Err(ApiError::validation("days must be between 1 and 90"));
    }
    Ok(Json(forecast::by_day(&state.pool, id, days, 3).await?))
}

/// Filesystems that are expected to be full within 90 days, the first ones
/// first.
#[utoipa::path(get, path = "/api/v1/aiops/forecasts", tag = "aiops", params(Scope, PageRequest),
    responses((status = 200, body = Page<forecast::FillingFilesystem>)))]
pub async fn forecasts(
    State(state): State<AppState>,
    principal: Principal,
    Query(s): Query<Scope>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<forecast::FillingFilesystem>>> {
    let s = scope(&principal, s)?;
    Ok(Json(
        forecast::filling(&state.pool, &s, page, stale_secs(&state)).await?,
    ))
}

/// Active hosts by the state of their resources.
#[utoipa::path(get, path = "/api/v1/aiops/overview", tag = "aiops", params(Scope),
    responses((status = 200, body = metrics::MetricsOverview)))]
pub async fn overview(
    State(state): State<AppState>,
    principal: Principal,
    Query(s): Query<Scope>,
) -> ApiResult<Json<metrics::MetricsOverview>> {
    let s = scope(&principal, s)?;
    Ok(Json(
        metrics::overview(&state.pool, &s, stale_secs(&state)).await?,
    ))
}

/// Active hosts with their load, those with a problem first.
#[utoipa::path(get, path = "/api/v1/aiops/hosts", tag = "aiops",
    params(Scope, metrics::HostFilter, PageRequest),
    responses((status = 200, body = Page<metrics::HostLoad>)))]
pub async fn hosts(
    State(state): State<AppState>,
    principal: Principal,
    Query(s): Query<Scope>,
    Query(f): Query<metrics::HostFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<metrics::HostLoad>>> {
    let s = scope(&principal, s)?;
    // The members of an application are not told to users limited to groups.
    if f.application_id.is_some() && s.allowed.is_some() {
        return Err(ApiError::NotFound);
    }
    if f.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    let known = |v: &Option<String>, list: &[&str]| v.as_deref().is_none_or(|v| list.contains(&v));
    if !known(&f.level, metrics::LEVELS) {
        return Err(ApiError::validation(
            "level must be critical, warning, ok, stale or none",
        ));
    }
    if !known(&f.sort, metrics::SORTS) {
        return Err(ApiError::validation(
            "sort must be level, hostname, cpu, memory or disk",
        ));
    }
    Ok(Json(
        metrics::hosts(
            &state.pool,
            &s,
            &f,
            page,
            stale_secs(&state),
            state.cfg.agent.offline_after_secs,
        )
        .await?,
    ))
}

/// Mean load of the hosts in scope over time, at most one point an hour.
#[utoipa::path(get, path = "/api/v1/aiops/metrics", tag = "aiops", params(Scope, RangeQuery),
    responses((status = 200, body = Vec<metrics::FleetPoint>)))]
pub async fn trend(
    State(state): State<AppState>,
    principal: Principal,
    Query(s): Query<Scope>,
    Query(q): Query<RangeQuery>,
) -> ApiResult<Json<Vec<metrics::FleetPoint>>> {
    let s = scope(&principal, s)?;
    Ok(Json(metrics::trend(&state.pool, &s, q.get()?).await?))
}
