//! Vulnerability assessments: per-host findings, affected hosts per CVE and
//! fleet counts. Findings are computed by the worker; this module only
//! reads them and lets operators queue a reassessment.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::vulns;
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Fleet-wide vulnerability counts.
#[utoipa::path(get, path = "/api/v1/vulnerabilities/summary", tag = "vulnerabilities",
    responses((status = 200, body = vulns::VulnSummary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<vulns::VulnSummary>> {
    principal.require(Permission::VulnerabilitiesRead)?;
    Ok(Json(vulns::summary(&state.pool).await?))
}

/// Findings for one host, with source scores and the evidence behind each.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/vulnerabilities", tag = "vulnerabilities",
    params(vulns::VulnFilter, PageRequest),
    responses((status = 200, body = Page<vulns::HostVulnerability>)))]
pub async fn host_findings(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(filter): Query<vulns::VulnFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<vulns::HostVulnerability>>> {
    principal.require(Permission::VulnerabilitiesRead)?;
    if filter.search.as_deref().is_some_and(|s| s.len() > 200) {
        return Err(ApiError::validation("search term too long"));
    }
    if let Some(s) = filter.status.as_deref()
        && !matches!(s, "open" | "resolved" | "all")
    {
        return Err(ApiError::validation("status must be open, resolved or all"));
    }
    if let Some(s) = filter.severity.as_deref()
        && !matches!(s, "critical" | "high" | "medium" | "low" | "none")
    {
        return Err(ApiError::validation("unknown severity"));
    }
    if let Some(s) = filter.sort.as_deref()
        && !vulns::VULN_SORTS.contains(&s)
    {
        return Err(ApiError::validation("unknown sort"));
    }
    Ok(Json(
        vulns::list_for_host(&state.pool, id, &filter, page).await?,
    ))
}

/// Queue a fresh assessment of a host. The worker picks it up within
/// seconds; findings change only from the host's reported inventory.
#[utoipa::path(post, path = "/api/v1/hosts/{id}/assess", tag = "vulnerabilities",
    responses((status = 202), (status = 404)))]
pub async fn request_assessment(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::VulnerabilitiesRead)?;
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    if !vulns::request(&mut *tx, id).await? {
        return Err(ApiError::NotFound);
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host.assess_request").target("agent", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

/// Hosts with an open finding for a CVE.
#[utoipa::path(get, path = "/api/v1/cves/{id}/hosts", tag = "vulnerabilities", params(PageRequest),
    responses((status = 200, body = Page<vulns::AffectedHost>), (status = 404)))]
pub async fn affected_hosts(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<String>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<vulns::AffectedHost>>> {
    principal.require(Permission::VulnerabilitiesRead)?;
    let id = invoker_cve_intelligence::normalize_cve_id(&id).ok_or(ApiError::NotFound)?;
    Ok(Json(vulns::affected_hosts(&state.pool, &id, page).await?))
}
