//! Two-factor login: authenticator app codes (TOTP) and recovery codes.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::{AuditEvent, Outcome};
use invoker_auth::totp;
use invoker_database::repo::{sessions, two_factor, users};
use invoker_rbac::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::rate_limit::Guess;
use crate::routes::auth::confirm_password;
use crate::state::AppState;

const ISSUER: &str = "Invoker Unified Platform";

/// Context a TOTP secret is sealed with.
pub fn seal_context(user: Uuid) -> String {
    format!("totp:{user}")
}

/// Check a code at login or before a sensitive change, and use it up.
/// Wrong codes are counted per user over all addresses: whoever tries them
/// already knows the password. Returns which factor was used.
pub async fn check_code(state: &AppState, user: Uuid, code: &str) -> ApiResult<&'static str> {
    let attempt = begin_attempt(state, user).await?;
    if let Some(hash) = totp::recovery_hash(code) {
        if two_factor::use_recovery_code(&state.pool, user, &hash).await? {
            attempt.succeed().await;
            return Ok("recovery_code");
        }
    } else if let Some(sealed) = two_factor::secret(&state.pool, user, true).await? {
        let secret = match open(state, user, &sealed) {
            Ok(s) => s,
            Err(e) => {
                // No code was checked, so none counts: a recovery code must still work.
                attempt.end().await?;
                return Err(e);
            }
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if let Some(step) = totp::verify(&secret, code, now)
            && two_factor::accept_step(&state.pool, user, step).await?
        {
            attempt.succeed().await;
            return Ok("totp");
        }
    }
    attempt.wrong().await?;
    Err(ApiError::TwoFactorInvalid)
}

async fn begin_attempt(state: &AppState, user: Uuid) -> ApiResult<Guess<'_>> {
    state.login_limiter.begin(&format!("2fa:{user}")).await
}

fn open(state: &AppState, user: Uuid, sealed: &str) -> ApiResult<String> {
    state
        .secrets
        .open(&seal_context(user), sealed)
        .map_err(|e| {
            tracing::error!(%user, error = %e, "two-factor secret cannot be opened");
            ApiError::Unavailable(
                "authenticator codes cannot be checked: the server's secrets master key has \
                 changed. Use a recovery code, or ask an administrator to reset two-factor login."
                    .into(),
            )
        })
}

fn interactive(p: &Principal) -> ApiResult<()> {
    p.session_id()
        .map(|_| ())
        .ok_or_else(|| ApiError::Forbidden("interactive session".into()))
}

fn new_recovery_codes() -> ApiResult<(Vec<String>, Vec<String>)> {
    let codes = totp::generate_recovery_codes().map_err(|e| ApiError::Internal(e.into()))?;
    let hashes = codes
        .iter()
        .filter_map(|c| totp::recovery_hash(c))
        .collect();
    Ok((codes, hashes))
}

/// Password and, where the call needs it, a current code.
async fn confirm_both(
    state: &AppState,
    principal: &Principal,
    req: &ConfirmRequest,
    action: &'static str,
) -> ApiResult<()> {
    interactive(principal)?;
    confirm_password(state, principal, &req.password, action).await?;
    if !principal.user.two_factor_enabled {
        return Err(ApiError::Conflict("two-factor login is not on".into()));
    }
    if let Err(e) = check_code(state, principal.user.id, &req.code).await {
        invoker_audit::record_detached(
            &state.pool,
            &principal.actor(),
            &AuditEvent::new(action).outcome(Outcome::Failure),
        )
        .await;
        return Err(e);
    }
    Ok(())
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct TwoFactorStatus {
    pub enabled: bool,
    /// The administrator requires it for every account.
    pub required: bool,
    /// The server has a secrets master key, which setup needs.
    pub available: bool,
    pub recovery_codes_left: i64,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct SetupRequest {
    pub password: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SetupResponse {
    /// Base32 secret, for typing it into the app.
    pub secret: String,
    /// `otpauth://` address, the content of the QR code.
    pub uri: String,
    /// Side length of the QR code in modules.
    pub qr_size: i32,
    /// Dark modules as SVG path data, one unit per module.
    pub qr_path: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct EnableRequest {
    pub code: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct ConfirmRequest {
    pub password: String,
    /// Authenticator or recovery code.
    pub code: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RecoveryCodes {
    /// Shown once. Each works for one login.
    pub recovery_codes: Vec<String>,
}

/// Whether two-factor login is on for your account.
#[utoipa::path(get, path = "/api/v1/auth/two-factor", tag = "auth",
    responses((status = 200, body = TwoFactorStatus)))]
pub async fn status(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<TwoFactorStatus>> {
    interactive(&principal)?;
    Ok(Json(TwoFactorStatus {
        enabled: principal.user.two_factor_enabled,
        required: state.cfg.auth.require_two_factor,
        available: state.secrets.is_enabled(),
        recovery_codes_left: two_factor::recovery_codes_left(&state.pool, principal.user.id)
            .await?,
    }))
}

/// Create a secret for your authenticator app. Nothing changes until its
/// first code is confirmed.
#[utoipa::path(post, path = "/api/v1/auth/two-factor/setup", tag = "auth", request_body = SetupRequest,
    responses((status = 200, body = SetupResponse), (status = 401, body = crate::error::ErrorBody),
              (status = 409, body = crate::error::ErrorBody)))]
pub async fn setup(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<SetupRequest>,
) -> ApiResult<Json<SetupResponse>> {
    interactive(&principal)?;
    if !state.secrets.is_enabled() {
        return Err(ApiError::Unavailable(
            "two-factor login needs a secrets master key on the server".into(),
        ));
    }
    let action = "auth.two_factor_setup";
    confirm_password(&state, &principal, &req.password, action).await?;
    let user = principal.user.id;
    let secret = totp::generate_secret().map_err(|e| ApiError::Internal(e.into()))?;
    let sealed = state
        .secrets
        .seal(&seal_context(user), &secret)
        .map_err(|e| ApiError::Internal(e.into()))?;
    if !two_factor::begin(&state.pool, user, &sealed).await? {
        return Err(ApiError::Conflict("two-factor login is already on".into()));
    }
    let uri = totp::uri(ISSUER, &principal.user.username, &secret);
    let qr = qrcodegen::QrCode::encode_text(&uri, qrcodegen::QrCodeEcc::Medium)
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut qr_path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                qr_path.push_str(&format!("M{x} {y}h1v1h-1z"));
            }
        }
    }
    Ok(Json(SetupResponse {
        secret,
        uri,
        qr_size: qr.size(),
        qr_path,
    }))
}

/// Turn two-factor login on with the first code of the app. Signs out your
/// other sessions and returns the recovery codes.
#[utoipa::path(post, path = "/api/v1/auth/two-factor/enable", tag = "auth", request_body = EnableRequest,
    responses((status = 200, body = RecoveryCodes), (status = 401, body = crate::error::ErrorBody),
              (status = 409, body = crate::error::ErrorBody)))]
pub async fn enable(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<EnableRequest>,
) -> ApiResult<Json<RecoveryCodes>> {
    interactive(&principal)?;
    let user = principal.user.id;
    let sealed = two_factor::secret(&state.pool, user, false)
        .await?
        .ok_or_else(|| ApiError::Conflict("start the setup first".into()))?;
    let secret = open(&state, user, &sealed)?;
    let attempt = begin_attempt(&state, user).await?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let Some(step) = totp::verify(&secret, &req.code, now) else {
        attempt.wrong().await?;
        return Err(ApiError::TwoFactorInvalid);
    };
    let (recovery_codes, hashes) = new_recovery_codes()?;
    let mut tx = state.pool.begin().await?;
    if !two_factor::confirm(&mut *tx, user, &sealed, step).await? {
        attempt.end().await?;
        return Err(ApiError::Conflict("the setup was started again".into()));
    }
    two_factor::replace_recovery_codes(&mut tx, user, &hashes).await?;
    let revoked = sessions::revoke_all_for_user(&mut *tx, user, principal.session_id()).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.two_factor_enable")
            .target("user", user)
            .details(serde_json::json!({ "other_sessions_revoked": revoked })),
    )
    .await?;
    tx.commit().await?;
    attempt.succeed().await;
    Ok(Json(RecoveryCodes { recovery_codes }))
}

/// Replace your recovery codes. The old ones stop working.
#[utoipa::path(post, path = "/api/v1/auth/two-factor/recovery-codes", tag = "auth", request_body = ConfirmRequest,
    responses((status = 200, body = RecoveryCodes), (status = 401, body = crate::error::ErrorBody),
              (status = 409, body = crate::error::ErrorBody)))]
pub async fn recovery_codes(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<ConfirmRequest>,
) -> ApiResult<Json<RecoveryCodes>> {
    let action = "auth.two_factor_recovery_codes";
    confirm_both(&state, &principal, &req, action).await?;
    let (recovery_codes, hashes) = new_recovery_codes()?;
    let mut tx = state.pool.begin().await?;
    two_factor::replace_recovery_codes(&mut tx, principal.user.id, &hashes).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new(action).target("user", principal.user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RecoveryCodes { recovery_codes }))
}

/// Turn two-factor login off for your account.
#[utoipa::path(post, path = "/api/v1/auth/two-factor/disable", tag = "auth", request_body = ConfirmRequest,
    responses((status = 204), (status = 401, body = crate::error::ErrorBody),
              (status = 403, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn disable(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<ConfirmRequest>,
) -> ApiResult<StatusCode> {
    interactive(&principal)?;
    if state.cfg.auth.require_two_factor {
        return Err(ApiError::Denied(
            "two-factor login is required on this server".into(),
        ));
    }
    let action = "auth.two_factor_disable";
    confirm_both(&state, &principal, &req, action).await?;
    let mut tx = state.pool.begin().await?;
    two_factor::remove(&mut tx, principal.user.id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new(action).target("user", principal.user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reset two-factor login of a user who lost the app and the recovery
/// codes. The user is signed out everywhere.
#[utoipa::path(delete, path = "/api/v1/users/{id}/two-factor", tag = "users",
    responses((status = 204), (status = 404, body = crate::error::ErrorBody),
              (status = 409, body = crate::error::ErrorBody)))]
pub async fn reset_user(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::UsersWrite)?;
    if id == principal.user.id {
        return Err(ApiError::validation(
            "turn off your own two-factor login under My account",
        ));
    }
    users::get(&state.pool, id).await?;
    let target = PermissionSet::from_codes(users::role_permission_codes(&state.pool, id).await?);
    if !principal.permissions.is_superset_of(&target) {
        return Err(ApiError::Forbidden(
            "target user holds permissions you do not".into(),
        ));
    }
    let mut tx = state.pool.begin().await?;
    if !two_factor::remove(&mut tx, id).await? {
        return Err(ApiError::Conflict(
            "two-factor login is not on for this user".into(),
        ));
    }
    sessions::revoke_all_for_user(&mut *tx, id, None).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("users.two_factor_reset").target("user", id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
