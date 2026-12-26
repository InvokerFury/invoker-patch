//! CIS benchmark scans: results, requests and the schedule. A scan only
//! checks a host; nothing here can change one.

use axum::Json;
use axum::extract::{Path, Query, State};
use invoker_agent_protocol::benchmark::BenchmarkProfile;
use invoker_audit::AuditEvent;
use invoker_database::repo::benchmarks::{self, HostFilter};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

fn profile(name: Option<&str>) -> ApiResult<BenchmarkProfile> {
    match name {
        None => Ok(BenchmarkProfile::CisLevel1Server),
        Some(n) => BenchmarkProfile::parse(n).ok_or_else(|| {
            ApiError::validation("profile must be cis_level1_server or cis_level2_server")
        }),
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ProfileQuery {
    /// `cis_level1_server` (the default) or `cis_level2_server`.
    pub profile: Option<String>,
}

/// Scores over all active hosts, and the scan schedule.
#[utoipa::path(get, path = "/api/v1/benchmarks/summary", tag = "benchmarks", params(ProfileQuery),
    responses((status = 200, body = benchmarks::Summary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<ProfileQuery>,
) -> ApiResult<Json<benchmarks::Summary>> {
    let allowed = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    let p = profile(q.profile.as_deref())?;
    Ok(Json(benchmarks::summary(&state.pool, p, allowed).await?))
}

/// Active hosts with their latest result, lowest score first.
#[utoipa::path(get, path = "/api/v1/benchmarks/hosts", tag = "benchmarks", params(HostFilter, PageRequest),
    responses((status = 200, body = Page<benchmarks::HostScore>)))]
pub async fn hosts(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<HostFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<benchmarks::HostScore>>> {
    let allowed = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    let p = profile(q.profile.as_deref())?;
    if q.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    if q.status
        .as_deref()
        .is_some_and(|s| !benchmarks::STATUSES.contains(&s))
    {
        return Err(ApiError::validation(
            "status must be scanned, not_scanned, not_ready or failed",
        ));
    }
    Ok(Json(
        benchmarks::hosts(&state.pool, p, &q, page, allowed).await?,
    ))
}

/// Rules that fail, by the number of hosts.
#[utoipa::path(get, path = "/api/v1/benchmarks/rules", tag = "benchmarks", params(ProfileQuery, PageRequest),
    responses((status = 200, body = Page<benchmarks::FailedRule>)))]
pub async fn rules(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<ProfileQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<benchmarks::FailedRule>>> {
    let allowed = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    let p = profile(q.profile.as_deref())?;
    Ok(Json(
        benchmarks::failed_rules(&state.pool, p, page, allowed).await?,
    ))
}

/// Scans of one host and the rules of its latest result.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/benchmark", tag = "benchmarks", params(ProfileQuery),
    responses((status = 200, body = benchmarks::HostBenchmark), (status = 404)))]
pub async fn host(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<ProfileQuery>,
) -> ApiResult<Json<benchmarks::HostBenchmark>> {
    principal.require_host(Permission::VulnerabilitiesRead, id)?;
    let p = profile(q.profile.as_deref())?;
    Ok(Json(benchmarks::host(&state.pool, id, p).await?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanRequest {
    pub profile: String,
    /// The hosts to scan; without it every active host that can be scanned.
    pub agent_ids: Option<Vec<Uuid>>,
}

/// Queue scans. Hosts that are busy or cannot be scanned are counted, not
/// an error.
#[utoipa::path(post, path = "/api/v1/benchmarks/scans", tag = "benchmarks", request_body = ScanRequest,
    responses((status = 200, body = benchmarks::Requested), (status = 422)))]
pub async fn scan(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ScanRequest>,
) -> ApiResult<Json<benchmarks::Requested>> {
    let allowed = principal.require_hosts(Permission::BenchmarksScan)?;
    let p = profile(Some(&body.profile))?;
    if let Some(ids) = &body.agent_ids
        && (ids.is_empty() || ids.len() > 5000)
    {
        return Err(ApiError::validation("choose 1 to 5000 hosts"));
    }
    // Hosts outside the user's groups look like unknown ones.
    let mut hidden = 0;
    let hosts: Option<Vec<Uuid>> = match (body.agent_ids, allowed) {
        (Some(mut ids), allowed) => {
            ids.sort_unstable();
            ids.dedup();
            let asked = ids.len();
            if let Some(a) = allowed {
                ids.retain(|i| a.contains(i));
            }
            hidden = (asked - ids.len()) as u64;
            Some(ids)
        }
        (None, allowed) => allowed.map(<[_]>::to_vec),
    };
    let mut tx = state.pool.begin().await?;
    let mut out =
        benchmarks::request(&mut tx, p, hosts.as_deref(), Some(principal.user.id)).await?;
    out.not_found += hidden;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("benchmark.scan")
            .target("benchmark", p.as_str())
            .details(serde_json::json!({
                "queued": out.queued, "busy": out.busy, "not_ready": out.not_ready,
                "not_found": out.not_found,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRequest {
    /// Null turns the schedule off.
    pub schedule: Option<benchmarks::Schedule>,
}

/// Scan every host that can be scanned each `interval_days`, or never.
#[utoipa::path(put, path = "/api/v1/benchmarks/schedule", tag = "benchmarks", request_body = ScheduleRequest,
    responses((status = 204), (status = 422)))]
pub async fn set_schedule(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ScheduleRequest>,
) -> ApiResult<axum::http::StatusCode> {
    // Covers every host, so not for users limited to host groups.
    principal.require_platform(Permission::BenchmarksScan)?;
    if let Some(s) = &body.schedule {
        profile(Some(&s.profile))?;
        if !(1..=90).contains(&s.interval_days) {
            return Err(ApiError::validation("interval_days must be 1 to 90"));
        }
    }
    let mut tx = state.pool.begin().await?;
    benchmarks::set_schedule(&mut *tx, body.schedule.as_ref()).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("benchmark.schedule")
            .target("benchmark", "schedule")
            .details(serde_json::json!({ "schedule": body.schedule })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
