use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::roles;
use invoker_rbac::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Serialize, utoipa::ToSchema)]
pub struct PermissionInfo {
    pub code: Permission,
    pub description: &'static str,
}

/// List every permission known to this server.
#[utoipa::path(get, path = "/api/v1/permissions", tag = "roles", responses((status = 200, body = Vec<PermissionInfo>)))]
pub async fn permissions(principal: Principal) -> ApiResult<Json<Vec<PermissionInfo>>> {
    principal.require(Permission::RolesRead)?;
    Ok(Json(
        Permission::ALL
            .iter()
            .map(|p| PermissionInfo {
                code: *p,
                description: p.description(),
            })
            .collect(),
    ))
}

/// List roles with their permissions.
#[utoipa::path(get, path = "/api/v1/roles", tag = "roles", responses((status = 200, body = Vec<roles::Role>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<roles::Role>>> {
    principal.require(Permission::RolesRead)?;
    Ok(Json(roles::list(&state.pool).await?))
}

#[utoipa::path(get, path = "/api/v1/roles/{id}", tag = "roles", responses((status = 200, body = roles::Role)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<roles::Role>> {
    principal.require(Permission::RolesRead)?;
    Ok(Json(roles::get(&state.pool, id).await?))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct CreateRoleRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub permissions: Vec<Permission>,
}

fn checked_codes(principal: &Principal, perms: &[Permission]) -> ApiResult<Vec<String>> {
    let requested: PermissionSet = perms.iter().copied().collect();
    if !principal.permissions.is_superset_of(&requested) {
        return Err(ApiError::Forbidden(
            "cannot grant permissions you do not hold".into(),
        ));
    }
    Ok(requested.iter().map(|p| p.code().to_owned()).collect())
}

/// Create a custom role.
#[utoipa::path(post, path = "/api/v1/roles", tag = "roles", request_body = CreateRoleRequest,
    responses((status = 201, body = roles::Role)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<CreateRoleRequest>,
) -> ApiResult<(StatusCode, Json<roles::Role>)> {
    principal.require(Permission::RolesWrite)?;
    if req.description.chars().count() > 512 {
        return Err(ApiError::validation("description too long"));
    }
    let codes = checked_codes(&principal, &req.permissions)?;
    let mut tx = state.pool.begin().await?;
    let id = roles::create(&mut tx, req.name.trim(), &req.description, &codes).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("roles.create")
            .target("role", id)
            .details(serde_json::json!({ "name": req.name, "permissions": codes })),
    )
    .await?;
    let role = roles::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(role)))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateRoleRequest {
    pub description: Option<String>,
    pub permissions: Option<Vec<Permission>>,
}

/// Update a custom role. Built-in roles are immutable.
#[utoipa::path(patch, path = "/api/v1/roles/{id}", tag = "roles", request_body = UpdateRoleRequest,
    responses((status = 200, body = roles::Role)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRoleRequest>,
) -> ApiResult<Json<roles::Role>> {
    principal.require(Permission::RolesWrite)?;
    if req
        .description
        .as_deref()
        .is_some_and(|d| d.chars().count() > 512)
    {
        return Err(ApiError::validation("description too long"));
    }
    let codes = req
        .permissions
        .as_deref()
        .map(|p| checked_codes(&principal, p))
        .transpose()?;
    let mut tx = state.pool.begin().await?;
    let before = roles::get(&mut *tx, id).await?;
    // Changing a role also changes what its members can do; the actor must
    // already hold whatever the role currently grants.
    if !principal
        .permissions
        .is_superset_of(&PermissionSet::from_codes(&before.permissions))
    {
        return Err(ApiError::Forbidden(
            "role grants permissions you do not hold".into(),
        ));
    }
    roles::update(&mut tx, id, req.description.as_deref(), codes.as_deref()).await?;
    let after = roles::get(&mut *tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("roles.update")
            .target("role", id)
            .details(serde_json::json!({
                "before": before.permissions, "after": after.permissions,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(after))
}

/// Delete an unassigned custom role.
#[utoipa::path(delete, path = "/api/v1/roles/{id}", tag = "roles", responses((status = 204)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::RolesWrite)?;
    let mut tx = state.pool.begin().await?;
    let role = roles::get(&mut *tx, id).await?;
    if role.is_builtin {
        return Err(ApiError::validation("built-in roles cannot be deleted"));
    }
    roles::delete(&mut tx, id).await.map_err(|e| match e {
        invoker_database::DbError::Constraint(_) => {
            ApiError::Conflict("role is assigned to users".into())
        }
        other => other.into(),
    })?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("roles.delete")
            .target("role", id)
            .details(serde_json::json!({ "name": role.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
