//! Dashboard APIs for hosts, inventory and agent enrollment tokens.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_auth::token::{self, TokenKind};
use invoker_database::repo::{agents, docker, enrollment_tokens, identity, inventory};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

fn offline_after(state: &AppState) -> i64 {
    state.cfg.agent.offline_after_secs
}

/// Fleet counts for the overview.
#[utoipa::path(get, path = "/api/v1/hosts/summary", tag = "hosts", responses((status = 200, body = agents::FleetSummary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<agents::FleetSummary>> {
    let allowed = principal.require_hosts(Permission::HostsRead)?;
    Ok(Json(
        agents::summary(&state.pool, offline_after(&state), allowed).await?,
    ))
}

/// List hosts.
#[utoipa::path(get, path = "/api/v1/hosts", tag = "hosts", params(agents::HostFilter, PageRequest),
    responses((status = 200, body = Page<agents::Host>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(filter): Query<agents::HostFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<agents::Host>>> {
    let allowed = principal.require_hosts(Permission::HostsRead)?;
    if filter.search.as_deref().is_some_and(|s| s.len() > 253) {
        return Err(ApiError::validation("search term too long"));
    }
    if let Some(s) = filter.state.as_deref()
        && !matches!(s, "online" | "offline" | "revoked" | "failed_service")
    {
        return Err(ApiError::validation(
            "state must be online, offline or revoked",
        ));
    }
    if let Some(s) = filter.sort.as_deref()
        && !agents::HOST_SORTS.contains(&s)
    {
        return Err(ApiError::validation(format!(
            "sort must be one of: {}",
            agents::HOST_SORTS.join(", ")
        )));
    }
    if let Some(s) = filter.updates.as_deref()
        && !matches!(s, "current" | "pending" | "problem")
    {
        return Err(ApiError::validation(
            "updates must be current, pending or problem",
        ));
    }
    Ok(Json(
        agents::list(&state.pool, &filter, page, offline_after(&state), allowed).await?,
    ))
}

/// Host detail including collected facts and agent health.
#[utoipa::path(get, path = "/api/v1/hosts/{id}", tag = "hosts", responses((status = 200, body = agents::HostDetail)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<agents::HostDetail>> {
    principal.require_host(Permission::HostsRead, id)?;
    Ok(Json(
        agents::get(&state.pool, id, offline_after(&state)).await?,
    ))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct PackageQuery {
    /// Case-insensitive match on package name.
    pub search: Option<String>,
}

/// Installed packages of a host.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/packages", tag = "hosts", params(PackageQuery, PageRequest),
    responses((status = 200, body = Page<inventory::InstalledPackage>)))]
pub async fn packages(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<PackageQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<inventory::InstalledPackage>>> {
    principal.require_host(Permission::InventoryRead, id)?;
    if q.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    Ok(Json(
        inventory::list_packages(&state.pool, id, q.search.as_deref(), page).await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct UpdateQuery {
    /// Case-insensitive match on package name.
    pub search: Option<String>,
    /// Only security updates.
    #[serde(default)]
    pub security: bool,
}

/// Updates available to a host, security updates first.
///
/// Detection reads the host's cached repository metadata; check the host's
/// `updates_refreshed_at` for freshness.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/updates", tag = "hosts", params(UpdateQuery, PageRequest),
    responses((status = 200, body = Page<inventory::AvailableUpdateRow>)))]
pub async fn updates(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<UpdateQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<inventory::AvailableUpdateRow>>> {
    principal.require_host(Permission::InventoryRead, id)?;
    if q.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    Ok(Json(
        inventory::list_updates(&state.pool, id, q.search.as_deref(), q.security, page).await?,
    ))
}

/// Package change history of a host.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/package-changes", tag = "hosts", params(PageRequest),
    responses((status = 200, body = Page<inventory::PackageChange>)))]
pub async fn package_changes(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<inventory::PackageChange>>> {
    principal.require_host(Permission::InventoryRead, id)?;
    Ok(Json(inventory::list_changes(&state.pool, id, page).await?))
}

/// Configured package repositories of a host.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/repositories", tag = "hosts",
    responses((status = 200, body = Vec<inventory::HostRepository>)))]
pub async fn repositories(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<inventory::HostRepository>>> {
    principal.require_host(Permission::InventoryRead, id)?;
    Ok(Json(inventory::list_repositories(&state.pool, id).await?))
}

/// Docker containers and images of a host.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/docker", tag = "hosts",
    responses((status = 200, body = docker::HostDocker), (status = 404)))]
pub async fn docker(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<docker::HostDocker>> {
    principal.require_host(Permission::InventoryRead, id)?;
    let usage = principal
        .require_host(Permission::MetricsRead, id)
        .is_ok()
        .then(|| super::aiops::stale_secs(&state));
    Ok(Json(docker::host(&state.pool, id, usage).await?))
}

/// Running and failed systemd services of a host.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/services", tag = "hosts",
    responses((status = 200, body = inventory::HostServices), (status = 404)))]
pub async fn services(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<inventory::HostServices>> {
    principal.require_host(Permission::InventoryRead, id)?;
    Ok(Json(inventory::list_services(&state.pool, id).await?))
}

/// Revoke a host's agent: its certificates stop working immediately.
#[utoipa::path(post, path = "/api/v1/hosts/{id}/revoke", tag = "hosts", responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::AgentsEnroll)?;
    let mut tx = state.pool.begin().await?;
    let certs = agents::revoke_agent(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agents.revoke")
            .target("agent", id)
            .details(serde_json::json!({ "certificates_revoked": certs })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Which machine a host is: its identifiers, other machines that used its
/// certificate, hosts that share something with it, and what changed.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/identity", tag = "hosts",
    responses((status = 200, body = identity::IdentityReport), (status = 404)))]
pub async fn identity_report(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<identity::IdentityReport>> {
    principal.require_host(Permission::HostsRead, id)?;
    let allowed = principal.require_hosts(Permission::HostsRead)?;
    Ok(Json(identity::report(&state.pool, id, allowed).await?))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct IdentityReview {
    /// Why the warnings are fine. Kept in the audit log.
    pub note: Option<String>,
}

/// Mark the identity warnings of a host as looked at. What it shares with
/// other hosts is accepted on all of them. Changes no host and merges nothing;
/// a copy that reports again is shown again.
#[utoipa::path(post, path = "/api/v1/hosts/{id}/identity/review", tag = "hosts", request_body = IdentityReview,
    responses((status = 204), (status = 404)))]
pub async fn review_identity(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<IdentityReview>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::AgentsEnroll)?;
    let note = req.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > 500) {
        return Err(ApiError::validation("note must be at most 500 characters"));
    }
    agents::get(&state.pool, id, offline_after(&state)).await?;
    let mut tx = state.pool.begin().await?;
    let accepted = identity::review(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agents.identity_review")
            .target("agent", id)
            .details(serde_json::json!({ "accepted": accepted, "note": note })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Give the identity of a host to the other machine that uses its
/// certificate. The machine that has it now is refused from then on.
#[utoipa::path(post, path = "/api/v1/hosts/{id}/identity/copies/{copy}/adopt", tag = "hosts",
    responses((status = 204), (status = 404)))]
pub async fn adopt_copy(
    State(state): State<AppState>,
    principal: Principal,
    Path((id, copy)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::AgentsEnroll)?;
    let mut tx = state.pool.begin().await?;
    let now = identity::adopt(&mut tx, id, copy).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agents.identity_adopt")
            .target("agent", id)
            .details(serde_json::json!({
                "hostname": now.hostname, "machine_id": now.machine_id, "vm_uuid": now.vm_uuid,
                "boot_id": now.boot_id, "client_ip": now.client_ip,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Create a token with which one machine becomes this host again, for example
/// after its disk was replaced. The machine that is the host now is cut off as
/// soon as the token is used. Valid for 24 hours.
#[utoipa::path(post, path = "/api/v1/hosts/{id}/recovery-token", tag = "hosts",
    responses((status = 201, body = CreatedEnrollmentToken), (status = 404)))]
pub async fn recovery_token(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<CreatedEnrollmentToken>)> {
    principal.require(Permission::AgentsEnroll)?;
    let host = agents::get(&state.pool, id, offline_after(&state)).await?;
    let name: String = format!("Recover {}", host.host.hostname)
        .chars()
        .take(100)
        .collect();
    issue_token(&state, &principal, &name, 1, 24, Some(id)).await
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct CreateEnrollmentTokenRequest {
    pub name: String,
    /// How many hosts may enroll with this token (1-10000). Default 1.
    pub max_uses: Option<i32>,
    /// Lifetime in hours (1-720). Default 24.
    pub expires_in_hours: Option<i64>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct CreatedEnrollmentToken {
    pub token: enrollment_tokens::EnrollmentToken,
    /// The secret token. Shown once.
    pub secret: String,
    /// SHA-256 fingerprint of the agent CA; pass to the agent to pin it.
    pub ca_fingerprint: String,
    /// Public URL agents enroll against (this API) and the mTLS endpoint.
    pub agent_endpoint: String,
}

fn runtime(state: &AppState) -> ApiResult<&crate::state::AgentRuntime> {
    state
        .agents
        .as_deref()
        .ok_or_else(|| ApiError::Unavailable("agent channel is disabled on this server".into()))
}

/// Create a one-time (or limited-use) enrollment token.
#[utoipa::path(post, path = "/api/v1/enrollment-tokens", tag = "hosts", request_body = CreateEnrollmentTokenRequest,
    responses((status = 201, body = CreatedEnrollmentToken)))]
pub async fn create_token(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<CreateEnrollmentTokenRequest>,
) -> ApiResult<(StatusCode, Json<CreatedEnrollmentToken>)> {
    principal.require(Permission::AgentsEnroll)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::validation("name must be 1-100 characters"));
    }
    let max_uses = req.max_uses.unwrap_or(1);
    if !(1..=10_000).contains(&max_uses) {
        return Err(ApiError::validation("max_uses must be between 1 and 10000"));
    }
    let hours = req.expires_in_hours.unwrap_or(24);
    if !(1..=720).contains(&hours) {
        return Err(ApiError::validation(
            "expires_in_hours must be between 1 and 720",
        ));
    }
    issue_token(&state, &principal, name, max_uses, hours, None).await
}

async fn issue_token(
    state: &AppState,
    principal: &Principal,
    name: &str,
    max_uses: i32,
    hours: i64,
    host: Option<Uuid>,
) -> ApiResult<(StatusCode, Json<CreatedEnrollmentToken>)> {
    let rt = runtime(state)?;
    let generated =
        token::generate(TokenKind::Enrollment).map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = state.pool.begin().await?;
    let tok = enrollment_tokens::create(
        &mut *tx,
        name,
        &generated.hash,
        max_uses,
        OffsetDateTime::now_utc() + Duration::hours(hours),
        principal.user.id,
        host,
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agents.enrollment_token_create")
            .target("enrollment_token", tok.id)
            .details(serde_json::json!({ "name": name, "max_uses": max_uses, "expires_in_hours": hours, "host": host })),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedEnrollmentToken {
            token: tok,
            secret: generated.plaintext,
            ca_fingerprint: rt.ca.fingerprint(),
            agent_endpoint: state.cfg.agent.public_endpoint.clone(),
        }),
    ))
}

#[utoipa::path(get, path = "/api/v1/enrollment-tokens", tag = "hosts",
    responses((status = 200, body = Vec<enrollment_tokens::EnrollmentToken>)))]
pub async fn list_tokens(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<enrollment_tokens::EnrollmentToken>>> {
    principal.require(Permission::AgentsEnroll)?;
    Ok(Json(enrollment_tokens::list(&state.pool).await?))
}

#[utoipa::path(delete, path = "/api/v1/enrollment-tokens/{id}", tag = "hosts", responses((status = 204)))]
pub async fn revoke_token(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::AgentsEnroll)?;
    let mut tx = state.pool.begin().await?;
    enrollment_tokens::revoke(&mut *tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agents.enrollment_token_revoke").target("enrollment_token", id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
