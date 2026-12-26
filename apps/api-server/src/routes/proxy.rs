//! The proxy that the server and the worker use to reach the internet.

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use invoker_audit::AuditEvent;
use invoker_database::repo::proxy::{self, SEAL_CONTEXT, Stored};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Another API server and the worker notice a change after this time.
pub const REFRESH: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProxyView {
    /// `null` without a setting.
    pub url: Option<String>,
    pub username: Option<String>,
    pub has_password: bool,
    /// Reached without the proxy.
    pub direct: Vec<String>,
    /// Host and port from `HTTPS_PROXY`, used without a setting.
    pub environment: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyBody {
    /// `http://proxy.example.com:3128`; `null` removes the setting.
    pub url: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    /// Write-only. Leave out to keep the stored one; it is needed again when
    /// the address or the user changes.
    #[serde(default)]
    pub password: Option<String>,
    /// Names (with everything below them), IP addresses and networks, at
    /// most 100.
    #[serde(default)]
    pub direct: Vec<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProxyTest {
    pub ok: bool,
    /// What was asked for.
    pub target: String,
    /// Host and port of the proxy; `null` for a direct connection.
    pub via: Option<String>,
    pub detail: String,
}

fn view(p: Option<Stored>) -> ProxyView {
    let environment = invoker_egress::from_environment();
    match p {
        None => ProxyView {
            url: None,
            username: None,
            has_password: false,
            direct: vec![],
            environment,
        },
        Some(p) => ProxyView {
            url: Some(p.url),
            username: p.username,
            has_password: p.password.is_some(),
            direct: p.direct,
            environment,
        },
    }
}

/// Use the stored setting in this process.
pub async fn apply(state: &AppState) {
    let open = |sealed: &str| {
        state
            .secrets
            .open(SEAL_CONTEXT, sealed)
            .map_err(|e| e.to_string())
    };
    if let Err(e) = proxy::apply(&state.pool, open).await {
        tracing::warn!(error = %e, "could not read the outbound proxy");
    }
}

#[utoipa::path(get, path = "/api/v1/proxy", tag = "settings",
    responses((status = 200, body = ProxyView), (status = 403)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<ProxyView>> {
    principal.require_platform(Permission::SettingsWrite)?;
    Ok(Json(view(proxy::get(&state.pool).await?)))
}

fn text(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Replace the setting. Applies at once here, and within seconds in the
/// worker.
#[utoipa::path(put, path = "/api/v1/proxy", tag = "settings", request_body = ProxyBody,
    responses((status = 200, body = ProxyView), (status = 403), (status = 422)))]
pub async fn set(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ProxyBody>,
) -> ApiResult<Json<ProxyView>> {
    principal.require_platform(Permission::SettingsWrite)?;
    let mut tx = state.pool.begin().await?;
    let current = proxy::lock(&mut *tx).await?;
    let new = match text(body.url) {
        None => None,
        Some(url) => {
            let parsed = invoker_egress::parse_url(&url).map_err(ApiError::Validation)?;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(ApiError::validation(
                    "enter the user and the password in their own fields",
                ));
            }
            let url = parsed.as_str().trim_end_matches('/').to_owned();
            let username = text(body.username);
            let password = body.password.filter(|p| !p.is_empty());
            if username.is_none() && password.is_some() {
                return Err(ApiError::validation("a password needs a user"));
            }
            let printable =
                |s: &String| s.chars().count() <= 200 && !s.chars().any(char::is_control);
            if !username.iter().chain(&password).all(printable)
                || username.as_ref().is_some_and(|u| u.contains(':'))
            {
                return Err(ApiError::validation(
                    "user and password: at most 200 printable characters, and no colon in the user",
                ));
            }
            let kept = current
                .as_ref()
                .filter(|_| username.is_some())
                .and_then(|c| c.password.as_ref().map(|p| (c, p)));
            let password = match (password, kept) {
                (Some(p), _) => Some(seal(&state, &p)?),
                (None, None) => None,
                (None, Some((c, sealed))) if c.url == url && c.username == username => {
                    Some(sealed.clone())
                }
                // Otherwise the password could be sent to another server.
                (None, Some(_)) => {
                    return Err(ApiError::validation(
                        "enter the password again, because the address or the user changed",
                    ));
                }
            };
            let mut direct: Vec<String> = body
                .direct
                .into_iter()
                .filter_map(|d| text(Some(d)))
                .collect();
            direct.dedup();
            invoker_egress::Proxy::new(&url, None, &direct).map_err(ApiError::Validation)?;
            Some(Stored {
                url,
                username,
                password,
                direct,
            })
        }
    };
    proxy::set(&mut *tx, new.as_ref()).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("proxy.update")
            .target("proxy", "proxy")
            .details(serde_json::json!({
                "url": new.as_ref().map(|p| &p.url),
                "username": new.as_ref().and_then(|p| p.username.as_ref()),
                "password_set": new.as_ref().is_some_and(|p| p.password.is_some()),
                "direct": new.as_ref().map(|p| &p.direct),
            })),
    )
    .await?;
    tx.commit().await?;
    apply(&state).await;
    Ok(Json(view(new)))
}

fn seal(state: &AppState, password: &str) -> ApiResult<String> {
    if !state.secrets.is_enabled() {
        return Err(ApiError::validation(
            "the password cannot be stored: the server has no secrets master key \
             (set INVOKER_SECRETS__MASTER_KEY, see `invoker-api generate-key`)",
        ));
    }
    state
        .secrets
        .seal(SEAL_CONTEXT, password)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("sealing a credential: {e}")))
}

/// Ask for the CISA KEV feed with the stored setting. The address comes from
/// the server's configuration, not from the caller.
#[utoipa::path(post, path = "/api/v1/proxy/test", tag = "settings",
    responses((status = 200, body = ProxyTest), (status = 403)))]
pub async fn test(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<ProxyTest>> {
    principal.require_platform(Permission::SettingsWrite)?;
    apply(&state).await;
    let kev = &state.cfg.intel.kev;
    // cisa.gov itself refuses many cloud addresses.
    let target = kev.fallback().unwrap_or(&kev.url).to_owned();
    let result = ask(&target).await;
    let via = reqwest::Url::parse(&target)
        .ok()
        .and_then(|u| invoker_egress::route(&u));
    let ok = result.is_ok();
    let detail = result.unwrap_or_else(|e| e);
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("proxy.test")
            .target("proxy", "proxy")
            .details(serde_json::json!({ "ok": ok, "via": via, "detail": detail })),
    )
    .await?;
    Ok(Json(ProxyTest {
        ok,
        target,
        via,
        detail,
    }))
}

async fn ask(target: &str) -> Result<String, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let started = Instant::now();
    let answer = reqwest::Client::builder()
        .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .proxy(invoker_egress::proxy())
        .tls_backend_rustls()
        .build()
        .map_err(|e| e.to_string())?
        .get(target)
        .send()
        .await
        .map_err(|e| {
            let mut chain = e.to_string();
            let mut source = std::error::Error::source(&e);
            while let Some(s) = source {
                chain = format!("{chain}: {s}");
                source = s.source();
            }
            chain
        })?;
    let status = answer.status();
    // Over HTTPS every answer comes from the feed's server, so the way there
    // works. Over HTTP it can come from the proxy.
    if status.is_success() || answer.url().scheme() == "https" {
        Ok(format!(
            "HTTP {} after {} ms",
            status.as_u16(),
            started.elapsed().as_millis()
        ))
    } else {
        Err(format!("the server answered HTTP {}", status.as_u16()))
    }
}
