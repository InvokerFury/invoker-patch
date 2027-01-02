//! Structured API errors. Internal details are logged, never returned.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use invoker_database::DbError;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("authentication required")]
    Unauthenticated,
    #[error("invalid username or password")]
    InvalidCredentials,
    #[error("missing permission `{0}`")]
    Forbidden(String),
    /// A 403 whose message is a full sentence (a rule, not a permission).
    #[error("{0}")]
    Denied(String),
    #[error("CSRF token missing or invalid")]
    Csrf,
    #[error("password change required")]
    PasswordChangeRequired,
    /// The password was right; the login needs a second factor.
    #[error("enter the code from your authenticator app")]
    TwoFactorRequired,
    #[error("this code is wrong or was used before")]
    TwoFactorInvalid,
    #[error("set up two-factor login first")]
    TwoFactorSetupRequired,
    #[error("resource not found")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    /// An agent whose identity another machine holds.
    #[error("another machine reports with this identity; enroll this one as its own host")]
    IdentityInUse,
    #[error("{0}")]
    Validation(String),
    #[error("too many attempts, retry in {0} seconds")]
    RateLimited(u64),
    #[error("{0}")]
    Unavailable(String),
    #[error("internal server error")]
    Internal(#[source] anyhow::Error),
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ErrorDetail {
    /// Stable machine-readable code.
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn status(&self) -> StatusCode {
        match self {
            ApiError::Unauthenticated
            | ApiError::InvalidCredentials
            | ApiError::TwoFactorRequired
            | ApiError::TwoFactorInvalid => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden(_)
            | ApiError::Denied(_)
            | ApiError::Csrf
            | ApiError::PasswordChangeRequired
            | ApiError::TwoFactorSetupRequired => StatusCode::FORBIDDEN,
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::Conflict(_) | ApiError::IdentityInUse => StatusCode::CONFLICT,
            ApiError::Validation(_) => StatusCode::UNPROCESSABLE_ENTITY,
            ApiError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            ApiError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            ApiError::Unauthenticated => "unauthenticated",
            ApiError::InvalidCredentials => "invalid_credentials",
            ApiError::Forbidden(_) | ApiError::Denied(_) => "forbidden",
            ApiError::Csrf => "csrf_failed",
            ApiError::PasswordChangeRequired => "password_change_required",
            ApiError::TwoFactorRequired => "two_factor_required",
            ApiError::TwoFactorInvalid => "two_factor_invalid",
            ApiError::TwoFactorSetupRequired => "two_factor_setup_required",
            ApiError::NotFound => "not_found",
            ApiError::Conflict(_) => "conflict",
            ApiError::IdentityInUse => invoker_agent_protocol::identity::IDENTITY_IN_USE,
            ApiError::Validation(_) => "validation_failed",
            ApiError::RateLimited(_) => "rate_limited",
            ApiError::Unavailable(_) => "unavailable",
            ApiError::Internal(_) => "internal_error",
        }
    }

    pub fn validation(msg: impl Into<String>) -> Self {
        ApiError::Validation(msg.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Internal(e) = &self {
            tracing::error!(error = ?e, "internal error");
        }
        let status = self.status();
        let body = ErrorBody {
            error: ErrorDetail {
                code: self.code(),
                message: self.to_string(),
            },
        };
        let code = ErrorCode(self.code());
        let mut resp = (status, Json(body)).into_response();
        resp.extensions_mut().insert(code);
        if let ApiError::RateLimited(secs) = self
            && let Ok(v) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::NotFound => ApiError::NotFound,
            DbError::Conflict(c) => ApiError::Conflict(conflict_message(&c)),
            DbError::Constraint(c) => ApiError::Validation(constraint_message(&c)),
            DbError::Timeout => ApiError::Validation(
                "the search took too long: choose a shorter period or add a filter".into(),
            ),
            DbError::Sqlx(e) if unreachable(&e) => {
                tracing::error!(error = ?e, "the database cannot be reached");
                ApiError::Unavailable("the database cannot be reached at the moment".into())
            }
            other => ApiError::Internal(other.into()),
        }
    }
}

/// The database is down, restarting or full of connections: trying again later
/// can work, unlike after an error in a query.
fn unreachable(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => true,
        // admin_shutdown, crash_shutdown, cannot_connect_now, too_many_connections
        sqlx::Error::Database(db) => matches!(
            db.code().as_deref(),
            Some("57P01" | "57P02" | "57P03" | "53300")
        ),
        _ => false,
    }
}

impl From<invoker_rbac::Forbidden> for ApiError {
    fn from(e: invoker_rbac::Forbidden) -> Self {
        ApiError::Forbidden(e.0.code().to_owned())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        DbError::classify(e).into()
    }
}

fn conflict_message(constraint: &str) -> String {
    match constraint {
        "users_username_lower_uq" => "username already exists".into(),
        "tenants_name_uq" => "a customer with this name already exists".into(),
        "users_email_lower_uq" => "email already in use".into(),
        "roles_name_uq" => "role name already exists".into(),
        "notification_channels_name_key" => "a channel with this name already exists".into(),
        "alert_rules_name_key" => "an alert rule with this name already exists".into(),
        "action_policies_name_key" => "a policy with this name already exists".into(),
        "applications_name_key" => "an application with this name already exists".into(),
        "service_checks_name_key" => "a check with this name already exists".into(),
        "ai_providers_name_key" => "a provider with this name already exists".into(),
        "security_sources_name_key" => "a source with this name already exists".into(),
        "host_groups_name_key" => "a host group with this name already exists".into(),
        // Repository code may raise a conflict with a full sentence.
        c if c.contains(' ') => c.to_owned(),
        _ => "resource already exists".into(),
    }
}

fn constraint_message(constraint: &str) -> String {
    match constraint {
        "users_username_check" => {
            "username must be 3-64 characters: letters, digits, '.', '_', '-'".into()
        }
        "roles_name_check" => "role name must be 3-64 lowercase letters, digits or '_'".into(),
        "user_roles_role_id_fkey" => "role is still assigned to users or does not exist".into(),
        "role_permissions_permission_code_fkey" => "unknown permission".into(),
        "builtin_role_immutable" => "built-in roles cannot be modified".into(),
        _ => "request violates a data constraint".into(),
    }
}

/// The code of a refused request, for the log and the audit record.
#[derive(Clone, Copy)]
pub struct ErrorCode(pub &'static str);

pub type ApiResult<T> = Result<T, ApiError>;
