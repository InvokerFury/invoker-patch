use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use invoker_audit::{AuditEvent, Outcome};
use invoker_auth::token::{self, TokenKind};
use invoker_auth::{PasswordPolicy, password};
use invoker_database::repo::{sessions, users};
use invoker_observability::names;
use invoker_rbac::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};
use time::Duration;

use crate::error::{ApiError, ApiResult};
use crate::principal::{AuthMethod, Principal, RequestContext, SESSION_COOKIE};
use crate::state::AppState;

#[derive(Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct MeResponse {
    pub user: users::User,
    pub roles: Vec<String>,
    pub permissions: Vec<Permission>,
    /// Present for cookie sessions. Send it as `X-CSRF-Token` on POST/PUT/PATCH/DELETE.
    pub csrf_token: Option<String>,
}

async fn me_response(
    state: &AppState,
    user: users::User,
    perms: &PermissionSet,
    csrf: Option<String>,
) -> ApiResult<MeResponse> {
    let roles = users::role_names(&state.pool, user.id).await?;
    Ok(MeResponse {
        user,
        roles,
        permissions: perms.iter().collect(),
        csrf_token: csrf,
    })
}

/// Log in with username and password; sets an HttpOnly session cookie.
#[utoipa::path(post, path = "/api/v1/auth/login", tag = "auth", request_body = LoginRequest,
    responses((status = 200, body = MeResponse), (status = 401, body = crate::error::ErrorBody),
              (status = 429, body = crate::error::ErrorBody)))]
pub async fn login(
    State(state): State<AppState>,
    ctx: RequestContext,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> ApiResult<(CookieJar, Json<MeResponse>)> {
    let username = req.username.trim().to_lowercase();
    if username.is_empty() || username.len() > 64 || req.password.is_empty() {
        return Err(ApiError::InvalidCredentials);
    }
    let ip = ctx.client_ip.map(|i| i.to_string()).unwrap_or_default();
    let user_key = format!("u:{username}|{ip}");
    let ip_key = format!("ip:{ip}");
    for (limiter, key) in [
        (&state.login_limiter, &user_key),
        (&state.ip_limiter, &ip_key),
    ] {
        if let Err(wait) = limiter.check(key) {
            metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "rate_limited")
                .increment(1);
            return Err(ApiError::RateLimited(wait.as_secs().max(1)));
        }
    }

    let found = users::find_for_login(&state.pool, &username).await?;
    let pw = req.password.clone();
    let verified = match &found {
        Some((user, hash)) if user.is_active => {
            let hash = hash.clone();
            tokio::task::spawn_blocking(move || password::verify(&pw, &hash))
                .await
                .map_err(|e| ApiError::Internal(e.into()))?
        }
        _ => {
            tokio::task::spawn_blocking(move || password::verify_dummy(&pw))
                .await
                .map_err(|e| ApiError::Internal(e.into()))?;
            false
        }
    };

    let Some((user, stored_hash)) = found.filter(|_| verified) else {
        state.login_limiter.fail(&user_key);
        state.ip_limiter.fail(&ip_key);
        metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "failure").increment(1);
        invoker_audit::record_detached(
            &state.pool,
            &ctx.anonymous_actor(Some(username.clone())),
            &AuditEvent::new("auth.login").outcome(Outcome::Failure),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    };
    state.login_limiter.reset(&user_key);

    if password::needs_rehash(&stored_hash) {
        let pw = req.password.clone();
        if let Ok(Ok(h)) = tokio::task::spawn_blocking(move || password::hash(&pw)).await {
            users::set_password(&state.pool, user.id, &h, user.must_change_password).await?;
        }
    }

    let session_tok =
        token::generate(TokenKind::Session).map_err(|e| ApiError::Internal(e.into()))?;
    let csrf = token::generate(TokenKind::Csrf).map_err(|e| ApiError::Internal(e.into()))?;
    let absolute = Duration::hours(state.cfg.auth.session_absolute_hours);
    let mut tx = state.pool.begin().await?;
    let session_id = sessions::create(
        &mut *tx,
        &sessions::NewSession {
            user_id: user.id,
            token_hash: &session_tok.hash,
            csrf_token: &csrf.plaintext,
            client_ip: ctx.client_ip,
            user_agent: ctx.user_agent.as_deref(),
            idle: Duration::minutes(state.cfg.auth.session_idle_minutes),
            absolute,
        },
    )
    .await?;
    users::record_login(&mut *tx, user.id).await?;
    let mut actor = ctx.anonymous_actor(Some(user.username.clone()));
    actor.id = Some(user.id);
    invoker_audit::record(
        &mut *tx,
        &actor,
        &AuditEvent::new("auth.login").target("session", session_id),
    )
    .await?;
    tx.commit().await?;
    metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "success").increment(1);

    let cookie = Cookie::build((SESSION_COOKIE, session_tok.plaintext))
        .http_only(true)
        .secure(state.cfg.auth.cookie_secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(absolute)
        .build();
    let perms = PermissionSet::from_codes(users::permission_codes(&state.pool, user.id).await?);
    let body = me_response(&state, user, &perms, Some(csrf.plaintext)).await?;
    Ok((jar.add(cookie), Json(body)))
}

/// End the current session.
#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth", responses((status = 204)))]
pub async fn logout(
    State(state): State<AppState>,
    principal: Principal,
    jar: CookieJar,
) -> ApiResult<(CookieJar, StatusCode)> {
    if let Some(id) = principal.session_id() {
        let mut tx = state.pool.begin().await?;
        sessions::revoke(&mut *tx, id).await?;
        invoker_audit::record(
            &mut *tx,
            &principal.actor(),
            &AuditEvent::new("auth.logout").target("session", id),
        )
        .await?;
        tx.commit().await?;
    }
    let removal = Cookie::build((SESSION_COOKIE, "")).path("/").build();
    Ok((jar.remove(removal), StatusCode::NO_CONTENT))
}

/// Current user, roles, effective permissions and CSRF token.
#[utoipa::path(get, path = "/api/v1/auth/me", tag = "auth",
    responses((status = 200, body = MeResponse), (status = 401, body = crate::error::ErrorBody)))]
pub async fn me(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<MeResponse>> {
    let csrf = match &principal.method {
        AuthMethod::Session { csrf_token, .. } => Some(csrf_token.clone()),
        AuthMethod::ApiToken { .. } => None,
    };
    Ok(Json(
        me_response(&state, principal.user, &principal.permissions, csrf).await?,
    ))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// Change own password. Revokes all other sessions.
#[utoipa::path(post, path = "/api/v1/auth/password", tag = "auth", request_body = ChangePasswordRequest,
    responses((status = 204), (status = 401, body = crate::error::ErrorBody), (status = 422, body = crate::error::ErrorBody)))]
pub async fn change_password(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<StatusCode> {
    if principal.session_id().is_none() {
        return Err(ApiError::Forbidden("interactive session".into()));
    }
    let key = format!("pw:{}", principal.user.id);
    if let Err(wait) = state.login_limiter.check(&key) {
        return Err(ApiError::RateLimited(wait.as_secs().max(1)));
    }
    let current_hash = users::password_hash(&state.pool, principal.user.id).await?;
    let cur = req.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || password::verify(&cur, &current_hash))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    if !ok {
        state.login_limiter.fail(&key);
        invoker_audit::record_detached(
            &state.pool,
            &principal.actor(),
            &AuditEvent::new("auth.password_change").outcome(Outcome::Failure),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    }
    if req.new_password == req.current_password {
        return Err(ApiError::validation(
            "new password must differ from the current password",
        ));
    }
    PasswordPolicy::new(state.cfg.auth.password_min_length)
        .check(&req.new_password, &principal.user.username)
        .map_err(|v| ApiError::validation(v.to_string()))?;
    let new = req.new_password;
    let hash = tokio::task::spawn_blocking(move || password::hash(&new))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = state.pool.begin().await?;
    users::set_password(&mut *tx, principal.user.id, &hash, false).await?;
    let revoked =
        sessions::revoke_all_for_user(&mut *tx, principal.user.id, principal.session_id()).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.password_change")
            .target("user", principal.user.id)
            .details(serde_json::json!({ "other_sessions_revoked": revoked })),
    )
    .await?;
    tx.commit().await?;
    state.login_limiter.reset(&key);
    Ok(StatusCode::NO_CONTENT)
}
