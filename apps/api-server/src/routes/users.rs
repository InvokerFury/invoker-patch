use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_auth::{PasswordPolicy, password};
use invoker_database::repo::{roles, sessions, users};
use invoker_database::{Page, PageRequest};
use invoker_rbac::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Deserialize, utoipa::IntoParams)]
pub struct ListQuery {
    /// Case-insensitive match on username, email or display name.
    pub search: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct UserDetail {
    #[serde(flatten)]
    pub user: users::User,
    pub roles: Vec<String>,
}

/// List users with their role names.
#[utoipa::path(get, path = "/api/v1/users", tag = "users", params(ListQuery, PageRequest),
    responses((status = 200, body = Page<UserDetail>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<ListQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<UserDetail>>> {
    principal.require(Permission::UsersRead)?;
    if q.search.as_deref().is_some_and(|s| s.len() > 128) {
        return Err(ApiError::validation("search term too long"));
    }
    let found = users::list(&state.pool, q.search.as_deref(), page).await?;
    let ids: Vec<Uuid> = found.items.iter().map(|u| u.id).collect();
    let names = users::role_names_of(&state.pool, &ids).await?;
    let items = found
        .items
        .into_iter()
        .map(|user| UserDetail {
            roles: names
                .iter()
                .filter(|(id, _)| *id == user.id)
                .map(|(_, name)| name.clone())
                .collect(),
            user,
        })
        .collect();
    Ok(Json(Page {
        items,
        total: found.total,
        limit: found.limit,
        offset: found.offset,
    }))
}

/// Get one user with role names.
#[utoipa::path(get, path = "/api/v1/users/{id}", tag = "users",
    responses((status = 200, body = UserDetail), (status = 404, body = crate::error::ErrorBody)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<UserDetail>> {
    principal.require(Permission::UsersRead)?;
    let user = users::get(&state.pool, id).await?;
    let roles = users::role_names(&state.pool, id).await?;
    Ok(Json(UserDetail { user, roles }))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// Initial password; the user must change it at first login.
    pub password: String,
    #[serde(default)]
    pub role_ids: Vec<Uuid>,
}

pub(super) fn validate_email(email: Option<&str>) -> ApiResult<()> {
    if let Some(e) = email {
        let ok = e.len() <= 254
            && e.split_once('@')
                .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.'))
            && !e.chars().any(char::is_whitespace);
        if !ok {
            return Err(ApiError::validation("invalid email address"));
        }
    }
    Ok(())
}

/// Ensure the actor holds every permission the given roles grant
/// (prevents privilege escalation through role assignment).
async fn ensure_can_grant(
    state: &AppState,
    principal: &Principal,
    role_ids: &[Uuid],
) -> ApiResult<()> {
    let found = roles::existing_ids(&state.pool, role_ids).await?;
    if found.len() != role_ids.len() {
        return Err(ApiError::validation("one or more roles do not exist"));
    }
    let granted =
        PermissionSet::from_codes(roles::permission_codes_of(&state.pool, role_ids).await?);
    if !principal.permissions.is_superset_of(&granted) {
        return Err(ApiError::Forbidden(
            "cannot grant permissions you do not hold".into(),
        ));
    }
    Ok(())
}

async fn ensure_admin_remains(tx: &mut Transaction<'_, Postgres>) -> ApiResult<()> {
    if users::count_active_admins(&mut **tx).await? == 0 {
        return Err(ApiError::Conflict(
            "at least one active administrator must remain".into(),
        ));
    }
    Ok(())
}

/// Create a user.
#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = CreateUserRequest,
    responses((status = 201, body = UserDetail), (status = 409, body = crate::error::ErrorBody),
              (status = 422, body = crate::error::ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<UserDetail>)> {
    principal.require(Permission::UsersWrite)?;
    let username = req.username.trim();
    validate_email(req.email.as_deref())?;
    if req
        .display_name
        .as_deref()
        .is_some_and(|d| d.chars().count() > 128)
    {
        return Err(ApiError::validation("display name too long"));
    }
    PasswordPolicy::new(state.cfg.auth.password_min_length)
        .check(&req.password, username)
        .map_err(|v| ApiError::validation(v.to_string()))?;
    ensure_can_grant(&state, &principal, &req.role_ids).await?;

    let pw = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || password::hash(&pw))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = state.pool.begin().await?;
    let user = users::create(
        &mut tx,
        &users::NewUser {
            username,
            email: req.email.as_deref(),
            display_name: req.display_name.as_deref(),
            password_hash: &hash,
            must_change_password: true,
        },
    )
    .await?;
    users::set_roles(&mut tx, user.id, &req.role_ids, Some(principal.user.id)).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("users.create")
            .target("user", user.id)
            .details(serde_json::json!({ "username": user.username, "role_ids": req.role_ids })),
    )
    .await?;
    let roles = users::role_names(&mut *tx, user.id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(UserDetail { user, roles })))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateUserRequest {
    /// `null` clears the email; omit to leave unchanged.
    #[serde(default, with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub email: Option<Option<String>>,
    #[serde(default, with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub display_name: Option<Option<String>>,
    pub is_active: Option<bool>,
}

mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<String>>, D::Error> {
        Option::<String>::deserialize(d).map(Some)
    }
}

/// Update profile fields or activate/deactivate a user.
#[utoipa::path(patch, path = "/api/v1/users/{id}", tag = "users", request_body = UpdateUserRequest,
    responses((status = 200, body = UserDetail)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<UserDetail>> {
    principal.require(Permission::UsersWrite)?;
    if let Some(Some(e)) = &req.email {
        validate_email(Some(e))?;
    }
    if req
        .display_name
        .as_ref()
        .and_then(|d| d.as_deref())
        .is_some_and(|d| d.chars().count() > 128)
    {
        return Err(ApiError::validation("display name too long"));
    }
    if id == principal.user.id && req.is_active == Some(false) {
        return Err(ApiError::validation(
            "you cannot deactivate your own account",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let upd = users::UserUpdate {
        email: req.email.as_ref().map(|e| e.as_deref()),
        display_name: req.display_name.as_ref().map(|d| d.as_deref()),
        is_active: req.is_active,
    };
    let user = users::update(&mut tx, id, &upd).await?;
    if req.is_active == Some(false) {
        ensure_admin_remains(&mut tx).await?;
        sessions::revoke_all_for_user(&mut *tx, id, None).await?;
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("users.update")
            .target("user", id)
            .details(serde_json::json!({
                "email_changed": req.email.is_some(),
                "display_name_changed": req.display_name.is_some(),
                "is_active": req.is_active,
            })),
    )
    .await?;
    let roles = users::role_names(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(UserDetail { user, roles }))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct SetRolesRequest {
    pub role_ids: Vec<Uuid>,
}

/// Replace a user's roles.
#[utoipa::path(put, path = "/api/v1/users/{id}/roles", tag = "users", request_body = SetRolesRequest,
    responses((status = 200, body = UserDetail)))]
pub async fn set_roles(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<SetRolesRequest>,
) -> ApiResult<Json<UserDetail>> {
    principal.require(Permission::UsersWrite)?;
    principal.require(Permission::RolesRead)?;
    if req.role_ids.len() > 50 {
        return Err(ApiError::validation("too many roles"));
    }
    ensure_can_grant(&state, &principal, &req.role_ids).await?;
    let mut tx = state.pool.begin().await?;
    let user = users::get(&mut *tx, id).await?;
    let before = users::role_names(&mut *tx, id).await?;
    users::set_roles(&mut tx, id, &req.role_ids, Some(principal.user.id)).await?;
    ensure_admin_remains(&mut tx).await?;
    let after = users::role_names(&mut *tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("users.roles_change")
            .target("user", id)
            .details(serde_json::json!({ "before": before, "after": after })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(UserDetail { user, roles: after }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HostAccessRequest {
    /// True limits the user to the hosts of `group_ids`; false gives access
    /// to all hosts again.
    pub restricted: bool,
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
}

/// Limit a user to the hosts of some groups. Permissions that cover the
/// whole fleet stop working for that user. Takes effect at once.
#[utoipa::path(put, path = "/api/v1/users/{id}/host-access", tag = "users", request_body = HostAccessRequest,
    responses((status = 200, body = UserDetail), (status = 404), (status = 409), (status = 422)))]
pub async fn set_host_access(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<HostAccessRequest>,
) -> ApiResult<Json<UserDetail>> {
    principal.require(Permission::UsersWrite)?;
    if id == principal.user.id {
        return Err(ApiError::validation(
            "you cannot change the host access of your own account",
        ));
    }
    let mut groups = req.group_ids;
    groups.sort();
    groups.dedup();
    if groups.len() > 200 {
        return Err(ApiError::validation("at most 200 groups"));
    }
    if !req.restricted && !groups.is_empty() {
        return Err(ApiError::validation("group_ids need restricted to be true"));
    }
    let mut tx = state.pool.begin().await?;
    let before = users::get(&mut *tx, id).await?;
    // Lifting a limit gives back what the roles grant.
    let granted = PermissionSet::from_codes(users::role_permission_codes(&mut *tx, id).await?);
    if !principal.permissions.is_superset_of(&granted) {
        return Err(ApiError::Forbidden(
            "target user holds permissions you do not".into(),
        ));
    }
    let unknown = invoker_database::repo::groups::unknown_groups(&mut tx, &groups).await?;
    if let Some(g) = unknown.first() {
        return Err(ApiError::Validation(format!("unknown host group {g}")));
    }
    users::set_host_access(&mut tx, id, req.restricted, &groups).await?;
    ensure_admin_remains(&mut tx).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("users.host_access_change")
            .target("user", id)
            .details(serde_json::json!({
                "before": { "restricted": before.restricted_to_groups, "group_ids": before.host_group_ids },
                "after": { "restricted": req.restricted, "group_ids": groups },
            })),
    )
    .await?;
    let user = users::get(&mut *tx, id).await?;
    let roles = users::role_names(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(UserDetail { user, roles }))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct ResetPasswordRequest {
    pub new_password: String,
}

/// Set a temporary password for another user and sign them out everywhere.
#[utoipa::path(post, path = "/api/v1/users/{id}/reset-password", tag = "users",
    request_body = ResetPasswordRequest, responses((status = 204)))]
pub async fn reset_password(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(req): Json<ResetPasswordRequest>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::UsersWrite)?;
    if id == principal.user.id {
        return Err(ApiError::validation(
            "use /auth/password to change your own password",
        ));
    }
    let target = users::get(&state.pool, id).await?;
    // Resetting an account's password is equivalent to holding its permissions.
    let target_perms =
        PermissionSet::from_codes(users::role_permission_codes(&state.pool, id).await?);
    if !principal.permissions.is_superset_of(&target_perms) {
        return Err(ApiError::Forbidden(
            "target user holds permissions you do not".into(),
        ));
    }
    PasswordPolicy::new(state.cfg.auth.password_min_length)
        .check(&req.new_password, &target.username)
        .map_err(|v| ApiError::validation(v.to_string()))?;
    let pw = req.new_password;
    let hash = tokio::task::spawn_blocking(move || password::hash(&pw))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = state.pool.begin().await?;
    users::set_password(&mut *tx, id, &hash, true).await?;
    sessions::revoke_all_for_user(&mut *tx, id, None).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("users.password_reset").target("user", id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
