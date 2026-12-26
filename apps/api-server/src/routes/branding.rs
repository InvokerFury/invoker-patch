//! The organization's own name and logo. Reading is public, because the
//! login page shows them; changing needs `settings.write`.

use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use invoker_audit::AuditEvent;
use invoker_database::repo::branding::{self, Branding};
use invoker_rbac::Permission;
use invoker_reporting::logo::Logo;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrandingBody {
    /// At most 60 characters; `null` for none.
    pub organization: Option<String>,
    /// PNG file as base64: at most 256 KB and 1024 by 1024 pixels; `null`
    /// for none.
    pub logo: Option<String>,
}

impl From<Branding> for BrandingBody {
    fn from(b: Branding) -> Self {
        Self {
            organization: b.organization,
            logo: b.logo_png.map(|p| STANDARD.encode(p)),
        }
    }
}

/// Anyone can read it, so many requests share one database query. Another
/// API server notices a change after this time.
const CACHED_FOR: Duration = Duration::from_secs(10);

/// Control characters, and invisible ones that reorder text.
pub(super) fn unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Name and logo of the organization. Public: shown on the login page.
#[utoipa::path(get, path = "/api/v1/branding", tag = "settings",
    responses((status = 200, body = BrandingBody)))]
pub async fn get(State(state): State<AppState>) -> ApiResult<Response> {
    let mut cached = state.branding.lock().await;
    let json = match &*cached {
        Some((at, json)) if at.elapsed() < CACHED_FOR => json.clone(),
        _ => {
            let body = BrandingBody::from(branding::get(&state.pool).await?);
            let json =
                Bytes::from(serde_json::to_vec(&body).map_err(|e| ApiError::Internal(e.into()))?);
            *cached = Some((Instant::now(), json.clone()));
            json
        }
    };
    Ok(([(CONTENT_TYPE, "application/json")], json).into_response())
}

/// Replace the name and the logo.
#[utoipa::path(put, path = "/api/v1/branding", tag = "settings", request_body = BrandingBody,
    responses((status = 200, body = BrandingBody), (status = 403), (status = 422)))]
pub async fn set(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<BrandingBody>,
) -> ApiResult<Json<BrandingBody>> {
    principal.require_platform(Permission::SettingsWrite)?;
    let organization = body
        .organization
        .map(|o| o.trim().to_owned())
        .filter(|o| !o.is_empty());
    if organization
        .as_deref()
        .is_some_and(|o| o.chars().count() > 60 || o.chars().any(unprintable))
    {
        return Err(ApiError::validation(
            "the organization name must be at most 60 printable characters",
        ));
    }
    let logo_png = match body.logo {
        None => None,
        Some(b64) => {
            let raw = STANDARD
                .decode(b64)
                .map_err(|_| ApiError::validation("the logo is not valid base64"))?;
            // What is stored is always written by this server.
            let stored = branding::get(&state.pool).await?.logo_png;
            if stored.as_deref() == Some(&raw) {
                stored
            } else {
                Some(Logo::sanitize(&raw).map_err(|e| ApiError::validation(e.to_string()))?)
            }
        }
    };
    let new = Branding {
        organization,
        logo_png,
    };
    let mut tx = state.pool.begin().await?;
    branding::set(&mut *tx, &new).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("branding.update")
            .target("branding", "branding")
            .details(serde_json::json!({
                "organization": new.organization, "logo": new.logo_png.is_some(),
            })),
    )
    .await?;
    tx.commit().await?;
    *state.branding.lock().await = None;
    Ok(Json(new.into()))
}
