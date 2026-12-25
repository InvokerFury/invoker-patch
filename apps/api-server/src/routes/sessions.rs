//! Browser sessions: people see where they are signed in and can end those
//! sessions; administrators can sign a user out everywhere.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::{sessions, users};
use invoker_rbac::{Permission, PermissionSet};
use serde::Serialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Serialize, utoipa::ToSchema)]
pub struct SessionView {
    #[serde(flatten)]
    pub session: sessions::ActiveSession,
    /// The session this request was made with.
    pub current: bool,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RevokedSessions {
    pub revoked: u64,
}

/// An API token must not reveal or end the browser sessions of its owner.
fn own_session(principal: &Principal) -> ApiResult<Uuid> {
    principal
        .session_id()
        .ok_or_else(|| ApiError::Forbidden("interactive session".into()))
}

/// Your active browser sessions, most recently used first.
#[utoipa::path(get, path = "/api/v1/auth/sessions", tag = "auth",
    responses((status = 200, body = Vec<SessionView>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<SessionView>>> {
    let own = own_session(&principal)?;
    let items = sessions::list_active(&state.pool, principal.user.id).await?;
    Ok(Json(
        items
            .into_iter()
            .map(|session| SessionView {
                current: session.id == own,
                session,
            })
            .collect(),
    ))
}

/// End one of your other sessions.
#[utoipa::path(delete, path = "/api/v1/auth/sessions/{id}", tag = "auth",
    responses((status = 204), (status = 404, body = crate::error::ErrorBody)))]
pub async fn revoke(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    if id == own_session(&principal)? {
        return Err(ApiError::validation("sign out to end this session"));
    }
    let mut tx = state.pool.begin().await?;
    if !sessions::revoke_for_user(&mut *tx, id, principal.user.id).await? {
        return Err(ApiError::NotFound);
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.session_revoke").target("session", id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// End all your sessions except this one.
#[utoipa::path(post, path = "/api/v1/auth/sessions/revoke-others", tag = "auth",
    responses((status = 200, body = RevokedSessions)))]
pub async fn revoke_others(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<RevokedSessions>> {
    let own = own_session(&principal)?;
    sign_out(&state, &principal, principal.user.id, Some(own)).await
}

/// Sign a user out everywhere. API tokens keep working; disable the account
/// or revoke the tokens to stop those.
#[utoipa::path(delete, path = "/api/v1/users/{id}/sessions", tag = "users",
    responses((status = 200, body = RevokedSessions), (status = 404, body = crate::error::ErrorBody)))]
pub async fn revoke_user(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RevokedSessions>> {
    principal.require(Permission::UsersWrite)?;
    users::get(&state.pool, id).await?;
    let target = PermissionSet::from_codes(users::role_permission_codes(&state.pool, id).await?);
    if !principal.permissions.is_superset_of(&target) {
        return Err(ApiError::Forbidden(
            "target user holds permissions you do not".into(),
        ));
    }
    let keep = principal.session_id().filter(|_| id == principal.user.id);
    sign_out(&state, &principal, id, keep).await
}

async fn sign_out(
    state: &AppState,
    principal: &Principal,
    user: Uuid,
    keep: Option<Uuid>,
) -> ApiResult<Json<RevokedSessions>> {
    let mut tx = state.pool.begin().await?;
    let revoked = sessions::revoke_all_for_user(&mut *tx, user, keep).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.sessions_revoke")
            .target("user", user)
            .details(serde_json::json!({ "revoked": revoked, "kept_own": keep.is_some() })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RevokedSessions { revoked }))
}
