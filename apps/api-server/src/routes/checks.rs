//! Service checks: what must work on which hosts, and whether it does.
//! Reading needs `metrics.read`, changing `hosts.write`.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_agent_protocol::monitor::{MAX_CHECKS, Probe};
use invoker_audit::AuditEvent;
use invoker_database::repo::checks::{
    self as repo, CheckInput, HostCheck, ResultFilter, STATES, ServiceCheck,
};
use invoker_database::repo::groups;
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckBody {
    pub name: String,
    /// One of `{"kind": "service", "name": "nginx"}`,
    /// `{"kind": "port", "port": 5432}`, `{"kind": "process", "name": "java"}`,
    /// `{"kind": "http", "port": 443, "tls": true, "host": "www.example.com",
    /// "path": "/health", "status": 200}`,
    /// `{"kind": "certificate", "port": 443, "host": "www.example.com", "days": 14}` and
    /// `{"kind": "log", "path": "/var/log/messages", "text": "Out of memory",
    /// "ignore_case": true, "minutes": 15}`.
    #[schema(value_type = Object)]
    pub probe: serde_json::Value,
    /// Of the alert: `low`, `medium`, `high` or `critical`.
    #[serde(default = "high")]
    pub severity: String,
    /// Only hosts of this group. Omit for every group.
    pub group_id: Option<Uuid>,
    /// Only hosts of this environment. Omit for every environment.
    pub environment: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn high() -> String {
    "high".into()
}

fn yes() -> bool {
    true
}

fn input(b: &CheckBody) -> ApiResult<CheckInput<'_>> {
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "the name must have 1 to 100 printable characters",
        ));
    }
    let bad = |e: String| ApiError::validation(format!("probe: {e}"));
    let probe: Probe = serde_json::from_value(b.probe.clone()).map_err(|e| bad(e.to_string()))?;
    probe.validate().map_err(|e| bad(e.to_string()))?;
    if !["low", "medium", "high", "critical"].contains(&b.severity.as_str()) {
        return Err(ApiError::validation(
            "severity must be low, medium, high or critical",
        ));
    }
    let environment = b.environment.as_deref().filter(|e| !e.is_empty());
    if environment.is_some_and(|e| !groups::valid_environment(e)) {
        return Err(ApiError::validation(
            "environment must be lowercase letters, digits, - and _",
        ));
    }
    Ok(CheckInput {
        name,
        probe: serde_json::to_value(&probe).map_err(|e| ApiError::Internal(e.into()))?,
        severity: &b.severity,
        group_id: b.group_id,
        environment,
        enabled: b.enabled,
    })
}

fn event(action: &'static str, c: &ServiceCheck) -> AuditEvent {
    AuditEvent::new(action)
        .target("service_check", c.id.to_string())
        .details(serde_json::json!({
            "name": c.name, "probe": c.probe, "severity": c.severity, "group": c.group_name,
            "environment": c.environment, "enabled": c.enabled,
        }))
}

fn stale_secs(state: &AppState) -> i64 {
    state.cfg.agent.metrics_stale_secs()
}

/// Checks with the number of hosts on which they work or fail.
#[utoipa::path(get, path = "/api/v1/aiops/checks", tag = "aiops",
    responses((status = 200, body = [ServiceCheck]), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<ServiceCheck>>> {
    let allowed = principal.require_hosts(Permission::MetricsRead)?;
    let mut all = repo::list(&state.pool, stale_secs(&state), allowed).await?;
    // A user limited to groups sees the checks of these hosts.
    all.retain(|c| allowed.is_none() || c.hosts > 0);
    Ok(Json(all))
}

/// Each check on each host that runs it, problems first.
#[utoipa::path(get, path = "/api/v1/aiops/checks/results", tag = "aiops", params(ResultFilter, PageRequest),
    responses((status = 200, body = Page<HostCheck>), (status = 403), (status = 422)))]
pub async fn results(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<ResultFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<HostCheck>>> {
    let allowed = principal.require_hosts(Permission::MetricsRead)?;
    if f.state.as_deref().is_some_and(|s| !STATES.contains(&s)) {
        return Err(ApiError::validation(
            "state must be failing, ok, waiting, stale or unsupported",
        ));
    }
    if f.search.as_deref().is_some_and(|s| s.len() > 256) {
        return Err(ApiError::validation("search term too long"));
    }
    Ok(Json(
        repo::results(&state.pool, &f, page, stale_secs(&state), allowed).await?,
    ))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Option<Uuid>,
    body: CheckBody,
) -> ApiResult<ServiceCheck> {
    principal.require(Permission::HostsWrite)?;
    let new = input(&body)?;
    let mut tx = state.pool.begin().await?;
    if let Some(id) = id {
        repo::lock(&mut tx, id, stale_secs(&state)).await?;
    } else if repo::count(&mut tx).await? >= MAX_CHECKS as i64 {
        return Err(ApiError::Conflict(format!(
            "there are already {MAX_CHECKS} checks, which is the limit"
        )));
    }
    if let Some(g) = new.group_id
        && !groups::unknown_groups(&mut tx, &[g]).await?.is_empty()
    {
        return Err(ApiError::validation("the group does not exist"));
    }
    let saved = repo::save(&mut tx, id, &new, &principal.user.username).await?;
    let c = repo::lock(&mut tx, saved, stale_secs(&state)).await?;
    let name = if id.is_some() {
        "service_check.update"
    } else {
        "service_check.create"
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &event(name, &c)).await?;
    tx.commit().await?;
    Ok(c)
}

/// Create a check. Hosts run it from their next heartbeat on.
#[utoipa::path(post, path = "/api/v1/aiops/checks", tag = "aiops", request_body = CheckBody,
    responses((status = 201, body = ServiceCheck), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<CheckBody>,
) -> ApiResult<(StatusCode, Json<ServiceCheck>)> {
    let c = save(state, principal, None, body).await?;
    Ok((StatusCode::CREATED, Json(c)))
}

#[utoipa::path(put, path = "/api/v1/aiops/checks/{id}", tag = "aiops", request_body = CheckBody,
    responses((status = 200, body = ServiceCheck), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<CheckBody>,
) -> ApiResult<Json<ServiceCheck>> {
    Ok(Json(save(state, principal, Some(id), body).await?))
}

/// Delete a check. Its open alerts end.
#[utoipa::path(delete, path = "/api/v1/aiops/checks/{id}", tag = "aiops",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let c = repo::lock(&mut tx, id, stale_secs(&state)).await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("service_check.delete", &c),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
