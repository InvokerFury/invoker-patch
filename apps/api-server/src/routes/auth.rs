use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use invoker_audit::{AuditEvent, Outcome};
use invoker_auth::token::{self, TokenKind};
use invoker_auth::{PasswordPolicy, password};
use invoker_database::repo::time_settings::{self, TimeDisplay};
use invoker_database::repo::{sessions, users};
use invoker_database::scope;
use invoker_observability::names;
use invoker_rbac::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};
use time::Duration;

use crate::error::{ApiError, ApiResult};
use crate::hashing;
use crate::principal::{
    AuthMethod, Principal, RequestContext, needs_two_factor_setup, session_cookie,
};
use crate::rate_limit::address_key;
use crate::routes::two_factor;
use crate::state::AppState;

#[derive(Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    /// Authenticator or recovery code. Needed when the answer to a login
    /// without it is `two_factor_required`.
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct MeResponse {
    pub user: users::User,
    pub roles: Vec<String>,
    pub permissions: Vec<Permission>,
    /// Present for cookie sessions. Send it as `X-CSRF-Token` on POST/PUT/PATCH/DELETE.
    pub csrf_token: Option<String>,
    /// Belongs to the operator of the installation, who alone can change what
    /// all customers share.
    pub operator: bool,
    /// The server requires two-factor login and this account has none yet;
    /// until it is set up, only the setup is available.
    pub two_factor_setup_required: bool,
    /// How to write times for people.
    pub time: TimeDisplay,
}

/// How the identity of a user was proven.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    Password { second_factor: Option<&'static str> },
    Sso,
}

async fn me_response(
    state: &AppState,
    user: users::User,
    perms: &PermissionSet,
    csrf: Option<String>,
    two_factor_setup_required: bool,
) -> ApiResult<MeResponse> {
    let roles = users::role_names(&state.pool, user.id).await?;
    Ok(MeResponse {
        operator: user.tenant_id == scope::DEFAULT_TENANT,
        user,
        roles,
        permissions: perms.iter().collect(),
        csrf_token: csrf,
        two_factor_setup_required,
        time: time_settings::get(&state.pool).await?.display,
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
    let limited = |e: &ApiError| {
        if matches!(e, ApiError::RateLimited(_)) {
            metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "rate_limited")
                .increment(1);
        }
    };
    let address = address_key(ctx.client_ip);
    let ip_try = state
        .ip_limiter
        .begin(&format!("ip:{address}"))
        .await
        .inspect_err(limited)?;
    let user_key = format!("u:{username}|{address}");
    let user_try = match state.login_limiter.begin(&user_key).await {
        Ok(t) => t,
        Err(e) => {
            limited(&e);
            ip_try.end().await?;
            return Err(e);
        }
    };

    let found = users::find_for_login(&state.pool, &username).await?;
    if let Some((user, _)) = &found {
        // Everything else, the audit record included, is about this customer.
        scope::enter(user.tenant_id);
    }
    let stored = found
        .as_ref()
        .filter(|(user, _)| user.may_sign_in())
        .map(|(_, hash)| hash.clone());
    let verified = hashing::verify(&state, req.password.clone(), stored).await?;

    let Some((user, stored_hash)) = found.filter(|_| verified) else {
        user_try.wrong().await?;
        ip_try.wrong().await?;
        metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "failure").increment(1);
        invoker_audit::record_detached(
            &state.pool,
            &ctx.anonymous_actor(Some(username.clone())),
            &AuditEvent::new("auth.login").outcome(Outcome::Failure),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    };
    let second_factor = if user.two_factor_enabled {
        let code = req.code.as_deref().map(str::trim).unwrap_or_default();
        if code.is_empty() {
            metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "second_factor")
                .increment(1);
            user_try.end().await?;
            ip_try.end().await?;
            return Err(ApiError::TwoFactorRequired);
        }
        match two_factor::check_code(&state, user.id, code).await {
            Ok(used) => Some(used),
            Err(e) => {
                // The password was right; wrong codes have their own limit.
                user_try.end().await?;
                if matches!(e, ApiError::TwoFactorInvalid) {
                    ip_try.wrong().await?;
                } else {
                    ip_try.end().await?;
                }
                metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "failure").increment(1);
                invoker_audit::record_detached(
                    &state.pool,
                    &ctx.anonymous_actor(Some(username.clone())),
                    &AuditEvent::new("auth.login")
                        .outcome(Outcome::Failure)
                        .details(serde_json::json!({ "reason": e.code() })),
                )
                .await;
                return Err(e);
            }
        }
    } else {
        None
    };
    user_try.succeed().await;
    ip_try.end().await?;

    if password::needs_rehash(&stored_hash)
        && let Ok(h) = hashing::hash(&state, req.password.clone()).await
    {
        users::set_password(&state.pool, user.id, &h, user.must_change_password).await?;
    }

    let previous = previous_session(&state, &jar);
    let (jar, body) = start_session(
        &state,
        &ctx,
        jar,
        user,
        LoginMethod::Password { second_factor },
        previous,
    )
    .await?;
    Ok((jar, Json(body)))
}

/// Hash of the session that this browser has now, if any.
pub fn previous_session(state: &AppState, jar: &CookieJar) -> Option<String> {
    jar.get(session_cookie(state))
        .map(|c| token::hash_token(c.value()))
}

/// Create the session of a user whose identity has been proven. It replaces
/// the `previous` one of the browser.
pub async fn start_session(
    state: &AppState,
    ctx: &RequestContext,
    jar: CookieJar,
    user: users::User,
    method: LoginMethod,
    previous: Option<String>,
) -> ApiResult<(CookieJar, MeResponse)> {
    if let Some(hash) = &previous {
        // It may belong to a user of another customer.
        scope::platform(sessions::revoke_by_token(&state.pool, hash)).await?;
    }
    scope::enter(user.tenant_id);
    let sso = method == LoginMethod::Sso;
    let details = match method {
        LoginMethod::Password { second_factor } => {
            serde_json::json!({ "method": "password", "second_factor": second_factor })
        }
        LoginMethod::Sso => serde_json::json!({ "method": "sso" }),
    };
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
            auth_method: if sso { "sso" } else { "password" },
        },
    )
    .await?;
    users::record_login(&mut *tx, user.id).await?;
    let mut actor = ctx.anonymous_actor(Some(user.username.clone()));
    actor.id = Some(user.id);
    invoker_audit::record(
        &mut *tx,
        &actor,
        &AuditEvent::new("auth.login")
            .target("session", session_id)
            .details(details),
    )
    .await?;
    tx.commit().await?;
    metrics::counter!(names::LOGIN_ATTEMPTS_TOTAL, "outcome" => "success").increment(1);

    let cookie = Cookie::build((session_cookie(state), session_tok.plaintext))
        .http_only(true)
        .secure(state.cfg.auth.cookie_secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(absolute)
        .build();
    let perms = PermissionSet::from_codes(users::permission_codes(&state.pool, user.id).await?);
    let mut user = user;
    user.must_change_password &= !sso;
    let setup = !sso && state.cfg.auth.require_two_factor && !user.two_factor_enabled;
    let body = me_response(state, user, &perms, Some(csrf.plaintext), setup).await?;
    Ok((jar.add(cookie), body))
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
    // A browser ignores a `__Host-` cookie without `Secure`, also its removal.
    let removal = Cookie::build((session_cookie(&state), ""))
        .path("/")
        .secure(state.cfg.auth.cookie_secure)
        .build();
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
    let setup = needs_two_factor_setup(&state, &principal);
    let mut principal = principal;
    // The same exception as in the request check.
    principal.user.must_change_password &= !principal.is_sso();
    Ok(Json(
        me_response(&state, principal.user, &principal.permissions, csrf, setup).await?,
    ))
}

/// Ask for the password again before a sensitive change to the own account.
/// Failures are limited and audited as `action`.
pub async fn confirm_password(
    state: &AppState,
    principal: &Principal,
    given: &str,
    action: &'static str,
) -> ApiResult<()> {
    let attempt = state
        .login_limiter
        .begin(&format!("pw:{}", principal.user.id))
        .await?;
    let current_hash = users::password_hash(&state.pool, principal.user.id).await?;
    if !hashing::verify(state, given.to_owned(), Some(current_hash)).await? {
        attempt.wrong().await?;
        invoker_audit::record_detached(
            &state.pool,
            &principal.actor(),
            &AuditEvent::new(action).outcome(Outcome::Failure),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    }
    attempt.succeed().await;
    Ok(())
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
    confirm_password(
        &state,
        &principal,
        &req.current_password,
        "auth.password_change",
    )
    .await?;
    if req.new_password == req.current_password {
        return Err(ApiError::validation(
            "new password must differ from the current password",
        ));
    }
    PasswordPolicy::new(state.cfg.auth.password_min_length)
        .check(&req.new_password, &principal.user.username)
        .map_err(|v| ApiError::validation(v.to_string()))?;
    let hash = hashing::hash(&state, req.new_password).await?;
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
    Ok(StatusCode::NO_CONTENT)
}
