use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_auth::token::{self, TokenKind};
use invoker_database::repo::api_tokens;
use invoker_rbac::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// List own API tokens (metadata only).
#[utoipa::path(get, path = "/api/v1/auth/tokens", tag = "auth", responses((status = 200, body = Vec<api_tokens::ApiToken>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<api_tokens::ApiToken>>> {
    Ok(Json(
        api_tokens::list_for_user(&state.pool, principal.user.id).await?,
    ))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct CreateTokenRequest {
    pub name: String,
    /// Subset of your own permissions this token may use.
    pub permissions: Vec<Permission>,
    /// Lifetime in days (1-365). Defaults to 90.
    pub expires_in_days: Option<i64>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct CreatedToken {
    pub token: api_tokens::ApiToken,
    /// The secret. Shown once; store it securely.
    pub secret: String,
}

/// Create an API token. Only interactive sessions may mint tokens.
#[utoipa::path(post, path = "/api/v1/auth/tokens", tag = "auth", request_body = CreateTokenRequest,
    responses((status = 201, body = CreatedToken)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<CreateTokenRequest>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    if principal.session_id().is_none() {
        return Err(ApiError::Forbidden(
            "API tokens cannot create API tokens".into(),
        ));
    }
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::validation("name must be 1-100 characters"));
    }
    if req.permissions.is_empty() {
        return Err(ApiError::validation("at least one permission is required"));
    }
    let requested: PermissionSet = req.permissions.iter().copied().collect();
    if !principal.permissions.is_superset_of(&requested) {
        return Err(ApiError::Forbidden(
            "cannot grant permissions you do not hold".into(),
        ));
    }
    let days = req.expires_in_days.unwrap_or(90);
    if !(1..=365).contains(&days) {
        return Err(ApiError::validation(
            "expires_in_days must be between 1 and 365",
        ));
    }
    let generated =
        token::generate(TokenKind::ApiToken).map_err(|e| ApiError::Internal(e.into()))?;
    let prefix: String = generated.plaintext.chars().take(10).collect();
    let codes: Vec<String> = requested.iter().map(|p| p.code().to_owned()).collect();
    let mut tx = state.pool.begin().await?;
    let tok = api_tokens::create(
        &mut *tx,
        &api_tokens::NewApiToken {
            user_id: principal.user.id,
            name,
            token_hash: &generated.hash,
            token_prefix: &prefix,
            permissions: &codes,
            expires_at: Some(OffsetDateTime::now_utc() + Duration::days(days)),
        },
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.token_create")
            .target("api_token", tok.id)
            .details(
                serde_json::json!({ "name": name, "permissions": codes, "expires_in_days": days }),
            ),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedToken {
            token: tok,
            secret: generated.plaintext,
        }),
    ))
}

/// Revoke one of your API tokens. Holders of `users.write` may revoke anyone's.
#[utoipa::path(delete, path = "/api/v1/auth/tokens/{id}", tag = "auth", responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let owner = if principal.permissions.contains(Permission::UsersWrite) {
        None
    } else {
        Some(principal.user.id)
    };
    let mut tx = state.pool.begin().await?;
    api_tokens::revoke(&mut *tx, id, owner).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.token_revoke").target("api_token", id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
