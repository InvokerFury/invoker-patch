//! The customers of the installation, managed by its operator. The operator
//! creates a customer with its first administrator and can pause it, but has
//! no way into its data: that takes an account of the customer.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::{Actor, ActorType, AuditEvent};
use invoker_auth::{PasswordPolicy, password};
use invoker_database::repo::{roles, tenants, users};
use invoker_database::scope;
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::branding::unprintable;
use crate::routes::users::validate_email;
use crate::state::AppState;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantRequest {
    /// At most 128 characters; unique without regard to case.
    pub name: String,
    pub admin: FirstAdmin,
}

/// The first administrator of a customer.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FirstAdmin {
    /// User names are unique in the whole installation.
    pub username: String,
    pub email: Option<String>,
    /// Initial password; the user must change it at first login.
    pub password: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantRequest {
    pub name: Option<String>,
    /// `false` pauses the customer: nobody of it can sign in, its schedules,
    /// reports and integrations do not run and its hosts get no new jobs.
    pub is_active: Option<bool>,
}

fn valid_name(name: &str) -> ApiResult<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 128 || name.chars().any(unprintable) {
        return Err(ApiError::validation(
            "the name must have 1 to 128 printable characters",
        ));
    }
    Ok(name)
}

/// All customers of the installation.
#[utoipa::path(get, path = "/api/v1/tenants", tag = "tenants",
    responses((status = 200, body = [tenants::Tenant]), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<tenants::Tenant>>> {
    principal.require_platform(Permission::TenantsWrite)?;
    Ok(Json(scope::platform(tenants::list(&state.pool)).await?))
}

/// Add a customer and its first administrator.
#[utoipa::path(post, path = "/api/v1/tenants", tag = "tenants", request_body = CreateTenantRequest,
    responses((status = 201, body = tenants::Tenant), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<CreateTenantRequest>,
) -> ApiResult<(StatusCode, Json<tenants::Tenant>)> {
    principal.require_platform(Permission::TenantsWrite)?;
    let name = valid_name(&req.name)?;
    let username = req.admin.username.trim();
    let email = req.admin.email.as_deref();
    validate_email(email)?;
    PasswordPolicy::new(state.cfg.auth.password_min_length)
        .check(&req.admin.password, username)
        .map_err(|v| ApiError::validation(v.to_string()))?;
    let pw = req.admin.password.clone();
    let hash = tokio::task::spawn_blocking(move || password::hash(&pw))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::Internal(e.into()))?;

    scope::platform(async {
        let mut tx = state.pool.begin().await?;
        if !scope::is_enforced(&mut tx).await? {
            return Err(ApiError::Conflict(
                "the database cannot keep customers apart yet: the role invoker_tenant is missing, \
                 see docs/operations/tenants.md"
                    .into(),
            ));
        }
        let id = tenants::create(&mut tx, name).await?;
        invoker_audit::record(
            &mut *tx,
            &principal.actor(),
            &AuditEvent::new("tenants.create")
                .target("tenant", id)
                .details(serde_json::json!({ "name": name, "admin": username })),
        )
        .await?;
        // From here on as the new customer, whose log this belongs in.
        scope::within(&mut tx, id).await?;
        let role = roles::get_by_name(&mut *tx, "administrator").await?;
        let user = users::create(
            &mut tx,
            &users::NewUser {
                username,
                email,
                display_name: None,
                password_hash: &hash,
                must_change_password: true,
            },
        )
        .await?;
        users::set_roles(&mut tx, user.id, &[role.id], None).await?;
        // Who exactly it was is in the operator's own log.
        let actor = Actor {
            kind: ActorType::User,
            id: None,
            name: Some("operator".into()),
            client_ip: None,
            request_id: None,
        };
        invoker_audit::record(
            &mut *tx,
            &actor,
            &AuditEvent::new("users.create")
                .target("user", user.id)
                .details(serde_json::json!({ "username": user.username })),
        )
        .await?;
        tx.commit().await?;
        let tenant = tenants::get(&state.pool, id).await?;
        Ok((StatusCode::CREATED, Json(tenant)))
    })
    .await
}

/// Rename, pause or resume a customer.
#[utoipa::path(patch, path = "/api/v1/tenants/{id}", tag = "tenants", params(("id" = Uuid, Path)),
    request_body = UpdateTenantRequest,
    responses((status = 200, body = tenants::Tenant), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateTenantRequest>,
) -> ApiResult<Json<tenants::Tenant>> {
    principal.require_platform(Permission::TenantsWrite)?;
    let name = req.name.as_deref().map(valid_name).transpose()?;
    if id == scope::DEFAULT_TENANT && req.is_active == Some(false) {
        return Err(ApiError::validation(
            "the operator of the installation cannot be paused",
        ));
    }
    scope::platform(async {
        let mut tx = state.pool.begin().await?;
        tenants::update(&mut tx, id, name, req.is_active).await?;
        invoker_audit::record(
            &mut *tx,
            &principal.actor(),
            &AuditEvent::new("tenants.update")
                .target("tenant", id)
                .details(serde_json::json!({ "name": name, "is_active": req.is_active })),
        )
        .await?;
        let tenant = tenants::get(&mut *tx, id).await?;
        tx.commit().await?;
        Ok(Json(tenant))
    })
    .await
}
