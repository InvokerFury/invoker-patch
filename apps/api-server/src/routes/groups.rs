//! Host groups and environments. Reading needs `hosts.read`; changing
//! groups or membership needs `hosts.write`. Every change is audited.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_agent_protocol::health::HealthCheck;
use invoker_audit::AuditEvent;
use invoker_database::repo::groups::{self, HostGroup};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MembersBody {
    /// The group's hosts (replaces the current members).
    pub agent_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthChecksBody {
    /// At most 20: `{"kind": "service", "name": "nginx"}` or
    /// `{"kind": "port", "port": 443}`.
    #[schema(value_type = Vec<Object>)]
    pub checks: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletedGroup {
    /// Alert rules that were limited to this group only and are now
    /// disabled (instead of silently matching every host).
    pub disabled_rules: Vec<String>,
}

fn clean(b: &GroupBody) -> ApiResult<(String, String)> {
    let name = b.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::validation("name must be 1-64 characters"));
    }
    let description = b.description.trim().to_owned();
    if description.chars().count() > 500 {
        return Err(ApiError::validation(
            "description must be at most 500 characters",
        ));
    }
    Ok((name, description))
}

#[utoipa::path(get, path = "/api/v1/host-groups", tag = "hosts",
    responses((status = 200, body = Vec<HostGroup>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<HostGroup>>> {
    principal.require_hosts(Permission::HostsRead)?;
    let mut all = groups::list(&state.pool).await?;
    all.retain(|g| principal.sees_group(g.id));
    Ok(Json(all))
}

#[utoipa::path(post, path = "/api/v1/host-groups", tag = "hosts", request_body = GroupBody,
    responses((status = 201, body = HostGroup), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<GroupBody>,
) -> ApiResult<(StatusCode, Json<HostGroup>)> {
    principal.require(Permission::HostsWrite)?;
    let (name, description) = clean(&body)?;
    let mut tx = state.pool.begin().await?;
    let id = groups::create(&mut tx, &name, &description).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host_group.create")
            .target("host_group", id.to_string())
            .details(serde_json::json!({ "name": name })),
    )
    .await?;
    let group = groups::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(group)))
}

#[utoipa::path(put, path = "/api/v1/host-groups/{id}", tag = "hosts", request_body = GroupBody,
    responses((status = 200, body = HostGroup), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<GroupBody>,
) -> ApiResult<Json<HostGroup>> {
    principal.require(Permission::HostsWrite)?;
    let (name, description) = clean(&body)?;
    let mut tx = state.pool.begin().await?;
    groups::update(&mut tx, id, &name, &description).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host_group.update")
            .target("host_group", id.to_string())
            .details(serde_json::json!({ "name": name })),
    )
    .await?;
    let group = groups::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(group))
}

/// Delete a group. Hosts stay; alert rules lose the group, and a rule that
/// named only this group is disabled.
#[utoipa::path(delete, path = "/api/v1/host-groups/{id}", tag = "hosts",
    responses((status = 200, body = DeletedGroup), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeletedGroup>> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let group = groups::get(&mut tx, id).await?;
    let disabled_rules = groups::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host_group.delete")
            .target("host_group", id.to_string())
            .details(serde_json::json!({
                "name": group.name,
                "hosts": group.host_count,
                "disabled_rules": disabled_rules,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(DeletedGroup { disabled_rules }))
}

#[utoipa::path(put, path = "/api/v1/host-groups/{id}/members", tag = "hosts",
    request_body = MembersBody,
    responses((status = 200, body = HostGroup), (status = 404), (status = 422)))]
pub async fn set_members(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<MembersBody>,
) -> ApiResult<Json<HostGroup>> {
    principal.require(Permission::HostsWrite)?;
    let mut ids = body.agent_ids;
    ids.sort();
    ids.dedup();
    if ids.len() > 10_000 {
        return Err(ApiError::validation("at most 10000 hosts per request"));
    }
    let mut tx = state.pool.begin().await?;
    groups::get(&mut tx, id).await?;
    if let Some(u) = groups::unknown_hosts(&mut tx, &ids).await?.first() {
        return Err(ApiError::Validation(format!("unknown host {u}")));
    }
    let (added, removed) = groups::set_members(&mut tx, id, &ids).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host_group.members")
            .target("host_group", id.to_string())
            .details(
                serde_json::json!({ "added": added, "removed": removed, "members": ids.len() }),
            ),
    )
    .await?;
    let group = groups::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(group))
}

/// Replace the group's health checks. Patch jobs run them on each host
/// before and after patching and stop when patching broke one.
#[utoipa::path(put, path = "/api/v1/host-groups/{id}/health-checks", tag = "hosts",
    request_body = HealthChecksBody,
    responses((status = 200, body = HostGroup), (status = 404), (status = 422)))]
pub async fn set_health_checks(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<HealthChecksBody>,
) -> ApiResult<Json<HostGroup>> {
    principal.require(Permission::HostsWrite)?;
    let mut checks = body
        .checks
        .into_iter()
        .map(|c| {
            let asked = c["name"].as_str().map(str::to_owned);
            serde_json::from_value(c).map_err(|e| {
                ApiError::Validation(match asked {
                    Some(name) => format!("{name:?}: {e}"),
                    None => e.to_string(),
                })
            })
        })
        .collect::<ApiResult<Vec<HealthCheck>>>()?;
    checks.sort();
    checks.dedup();
    if checks.len() > 20 {
        return Err(ApiError::validation("at most 20 checks per group"));
    }
    let mut tx = state.pool.begin().await?;
    groups::set_health_checks(&mut tx, id, &checks).await?;
    let group = groups::get(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host_group.health_checks")
            .target("host_group", id.to_string())
            .details(serde_json::json!({ "name": group.name, "checks": checks })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(group))
}

/// Environments in use on hosts (for filters).
#[utoipa::path(get, path = "/api/v1/host-environments", tag = "hosts",
    responses((status = 200, body = Vec<String>)))]
pub async fn environments(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<String>>> {
    let allowed = principal.require_hosts(Permission::HostsRead)?;
    Ok(Json(groups::environments(&state.pool, allowed).await?))
}
