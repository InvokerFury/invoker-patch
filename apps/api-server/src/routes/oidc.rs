//! Single sign-on. The browser is sent to the provider with a sealed,
//! short-lived cookie that ties its answer to this browser; the callback
//! verifies the answer and starts a normal session.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Redirect;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use invoker_audit::{Actor, AuditEvent, Outcome};
use invoker_auth::token::{self, TokenKind};
use invoker_config::OidcConfig;
use invoker_database::DbError;
use invoker_database::repo::{identities, roles, sessions, users};
use invoker_database::scope;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::hashing;
use crate::oidc::{Claims, Provider};
use crate::principal::{Principal, RequestContext};
use crate::routes::auth::{LoginMethod, confirm_password, previous_session, start_session};
use crate::state::AppState;

/// `__Secure-` in front when cookies are secure. `__Host-` would need the path `/`.
fn flow_cookie_name(state: &AppState) -> &'static str {
    if state.cfg.auth.cookie_secure {
        "__Secure-invoker_sso"
    } else {
        "invoker_sso"
    }
}
const FLOW_PATH: &str = "/api/v1/auth/oidc";
const FLOW_SECS: i64 = 600;
const SEAL_CONTEXT: &str = "oidc-login";

/// What the browser carries between the two redirects.
#[derive(Serialize, Deserialize)]
struct Flow {
    state: String,
    nonce: String,
    verifier: String,
    expires: i64,
    /// Set when a signed-in user connects the account: user and session.
    link: Option<(Uuid, Uuid)>,
    /// Hash of the browser's session. Its strict cookie is not sent when the
    /// provider sends the browser back.
    #[serde(default)]
    previous: Option<String>,
}

/// Why a login failed, as the login page explains it. The details are in
/// the server log only.
#[derive(Debug)]
struct Refused(&'static str);

impl<E: Into<ApiError>> From<E> for Refused {
    fn from(e: E) -> Self {
        let e = e.into();
        tracing::error!(error = ?e, "single sign-on failed");
        Refused("sso_failed")
    }
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct LoginMethods {
    /// Label of the single sign-on button; `null` when it is not configured.
    pub sso_name: Option<String>,
}

/// How people can sign in, for the login page.
#[utoipa::path(get, path = "/api/v1/auth/methods", tag = "auth",
    responses((status = 200, body = LoginMethods)))]
pub async fn methods(State(state): State<AppState>) -> Json<LoginMethods> {
    Json(LoginMethods {
        sso_name: state.oidc.as_ref().map(|p| p.config().display_name.clone()),
    })
}

fn provider(state: &AppState) -> ApiResult<&Provider> {
    state.oidc.as_deref().ok_or(ApiError::NotFound)
}

fn flow_cookie(state: &AppState, value: String, age: i64) -> Cookie<'static> {
    // Lax: the provider's redirect back to us must carry it.
    Cookie::build((flow_cookie_name(state), value))
        .http_only(true)
        .secure(state.cfg.auth.cookie_secure)
        .same_site(SameSite::Lax)
        .path(FLOW_PATH)
        .max_age(time::Duration::seconds(age))
        .build()
}

/// Address of the provider's login page, and the cookie for the way back.
async fn begin(
    state: &AppState,
    jar: CookieJar,
    link: Option<(Uuid, Uuid)>,
) -> ApiResult<(CookieJar, String)> {
    let provider = provider(state)?;
    let random = || {
        token::generate(TokenKind::Csrf)
            .map(|t| t.plaintext)
            .map_err(|e| ApiError::Internal(e.into()))
    };
    let flow = Flow {
        state: random()?,
        nonce: random()?,
        verifier: random()?,
        expires: OffsetDateTime::now_utc().unix_timestamp() + FLOW_SECS,
        link,
        previous: previous_session(state, &jar),
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(flow.verifier.as_bytes()));
    let url = provider
        .authorization_url(&flow.state, &flow.nonce, &challenge)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "single sign-on is not available");
            ApiError::Unavailable("single sign-on is not available at the moment".into())
        })?;
    let json = serde_json::to_string(&flow).map_err(|e| ApiError::Internal(e.into()))?;
    let sealed = state
        .secrets
        .seal(SEAL_CONTEXT, &json)
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok((jar.add(flow_cookie(state, sealed, FLOW_SECS)), url.into()))
}

/// Send the browser to the identity provider.
#[utoipa::path(get, path = "/api/v1/auth/oidc/login", tag = "auth",
    responses((status = 303), (status = 404, body = crate::error::ErrorBody)))]
pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
) -> ApiResult<(CookieJar, Redirect)> {
    provider(&state)?;
    Ok(match begin(&state, jar.clone(), None).await {
        Ok((jar, url)) => (jar, Redirect::to(&url)),
        Err(_) => (jar, Redirect::to("/?login_error=sso_failed")),
    })
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct PasswordRequest {
    pub password: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct LinkResponse {
    /// Send the browser here to sign in at the provider.
    pub url: String,
}

fn own_session(principal: &Principal) -> ApiResult<Uuid> {
    principal
        .session_id()
        .ok_or_else(|| ApiError::Forbidden("interactive session".into()))
}

/// Connect your account with the identity provider.
#[utoipa::path(post, path = "/api/v1/auth/oidc/link", tag = "auth", request_body = PasswordRequest,
    responses((status = 200, body = LinkResponse), (status = 401, body = crate::error::ErrorBody),
              (status = 404, body = crate::error::ErrorBody)))]
pub async fn link(
    State(state): State<AppState>,
    principal: Principal,
    jar: CookieJar,
    Json(req): Json<PasswordRequest>,
) -> ApiResult<(CookieJar, Json<LinkResponse>)> {
    let session = own_session(&principal)?;
    provider(&state)?;
    confirm_password(&state, &principal, &req.password, "auth.sso_link").await?;
    let (jar, url) = begin(&state, jar, Some((principal.user.id, session))).await?;
    Ok((jar, Json(LinkResponse { url })))
}

/// Disconnect your account from the identity provider.
#[utoipa::path(post, path = "/api/v1/auth/oidc/unlink", tag = "auth", request_body = PasswordRequest,
    responses((status = 204), (status = 401, body = crate::error::ErrorBody),
              (status = 404, body = crate::error::ErrorBody)))]
pub async fn unlink(
    State(state): State<AppState>,
    principal: Principal,
    Json(req): Json<PasswordRequest>,
) -> ApiResult<StatusCode> {
    own_session(&principal)?;
    let issuer = &provider(&state)?.config().issuer;
    confirm_password(&state, &principal, &req.password, "auth.sso_unlink").await?;
    let mut tx = state.pool.begin().await?;
    if !identities::unlink(&mut *tx, issuer, principal.user.id).await? {
        return Err(ApiError::NotFound);
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("auth.sso_unlink").target("user", principal.user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SsoStatus {
    pub name: Option<String>,
    pub linked: bool,
}

/// Whether your account is connected with the identity provider.
#[utoipa::path(get, path = "/api/v1/auth/oidc", tag = "auth",
    responses((status = 200, body = SsoStatus)))]
pub async fn status(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<SsoStatus>> {
    own_session(&principal)?;
    let Some(p) = &state.oidc else {
        return Ok(Json(SsoStatus {
            name: None,
            linked: false,
        }));
    };
    Ok(Json(SsoStatus {
        name: Some(p.config().display_name.clone()),
        linked: identities::is_linked(&state.pool, &p.config().issuer, principal.user.id).await?,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// The identity provider sends the browser back here.
#[utoipa::path(get, path = "/api/v1/auth/oidc/callback", tag = "auth", params(CallbackQuery),
    responses((status = 303), (status = 404, body = crate::error::ErrorBody)))]
pub async fn callback(
    State(state): State<AppState>,
    ctx: RequestContext,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> ApiResult<(CookieJar, Redirect)> {
    let provider = provider(&state)?;
    let sealed = jar
        .get(flow_cookie_name(&state))
        .map(|c| c.value().to_owned());
    // Used once, whatever happens next.
    let jar = jar.add(flow_cookie(&state, String::new(), 0));
    let flow = sealed
        .and_then(|s| state.secrets.open(SEAL_CONTEXT, &s).ok())
        .and_then(|s| serde_json::from_str::<Flow>(&s).ok());
    let linking = flow.as_ref().is_some_and(|f| f.link.is_some());
    let page = if linking { "/account" } else { "/" };
    match finish(&state, provider, &ctx, jar.clone(), flow, q).await {
        Ok(jar) if linking => Ok((jar, Redirect::to("/account?sso=linked"))),
        Ok(jar) => Ok((jar, Redirect::to("/"))),
        Err(Refused(code)) => {
            invoker_audit::record_detached(
                &state.pool,
                &ctx.anonymous_actor(None),
                &AuditEvent::new(if linking {
                    "auth.sso_link"
                } else {
                    "auth.login"
                })
                .outcome(Outcome::Failure)
                .details(serde_json::json!({ "method": "sso", "reason": code })),
            )
            .await;
            Ok((jar, Redirect::to(&format!("{page}?login_error={code}"))))
        }
    }
}

async fn finish(
    state: &AppState,
    provider: &Provider,
    ctx: &RequestContext,
    jar: CookieJar,
    flow: Option<Flow>,
    q: CallbackQuery,
) -> Result<CookieJar, Refused> {
    let flow = flow
        .filter(|f| f.expires > OffsetDateTime::now_utc().unix_timestamp())
        .filter(|f| {
            q.state
                .as_deref()
                .is_some_and(|s| token::constant_time_eq(s, &f.state))
        })
        .ok_or(Refused("sso_expired"))?;
    if let Some(e) = q.error {
        let short: String = e.chars().filter(char::is_ascii_graphic).take(60).collect();
        tracing::warn!(error = %short, "the identity provider refused a login");
        return Err(Refused("sso_denied"));
    }
    let code = q.code.ok_or(Refused("sso_denied"))?;
    let claims = provider
        .exchange(&code, &flow.verifier, &flow.nonce)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "single sign-on failed");
            Refused("sso_failed")
        })?;
    let cfg = provider.config();
    if let Some((user, session)) = flow.link {
        connect(state, ctx, cfg, &claims, user, session).await?;
        return Ok(jar);
    }
    let user = resolve(state, ctx, cfg, &claims).await?;
    let (jar, _) = start_session(state, ctx, jar, user, LoginMethod::Sso, flow.previous).await?;
    Ok(jar)
}

fn actor(ctx: &RequestContext, user: &users::User) -> Actor {
    let mut a = ctx.anonymous_actor(Some(user.username.clone()));
    a.id = Some(user.id);
    a
}

async fn connect(
    state: &AppState,
    ctx: &RequestContext,
    cfg: &OidcConfig,
    claims: &Claims,
    user: Uuid,
    session: Uuid,
) -> Result<(), Refused> {
    // The session that asked for it must still be signed in.
    let live = sessions::list_active(&state.pool, user).await?;
    let user = users::get(&state.pool, user).await?;
    scope::enter(user.tenant_id);
    if !user.may_sign_in() || !live.iter().any(|s| s.id == session) {
        return Err(Refused("sso_expired"));
    }
    let mut tx = state.pool.begin().await?;
    match identities::link(&mut *tx, &cfg.issuer, &claims.subject, user.id, false).await {
        Err(DbError::Conflict(_)) => return Err(Refused("sso_in_use")),
        other => other?,
    }
    invoker_audit::record(
        &mut *tx,
        &actor(ctx, &user),
        &AuditEvent::new("auth.sso_link")
            .target("user", user.id)
            .details(serde_json::json!({ "subject": claims.subject })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The user an identity signs in as; created on the first login if allowed.
async fn resolve(
    state: &AppState,
    ctx: &RequestContext,
    cfg: &OidcConfig,
    claims: &Claims,
) -> Result<users::User, Refused> {
    let Some(identity) = identities::find(&state.pool, &cfg.issuer, &claims.subject).await? else {
        // New accounts belong to the operator of the installation, whose
        // provider this is; so do the roles that the configuration names.
        let wanted = scope::tenant(scope::DEFAULT_TENANT, role_ids(state, cfg, claims)).await?;
        return create(state, ctx, cfg, claims, &wanted).await;
    };
    let user = users::get(&state.pool, identity.user_id).await?;
    scope::enter(user.tenant_id);
    let wanted = role_ids(state, cfg, claims).await?;
    if !user.may_sign_in() {
        return Err(Refused("sso_disabled"));
    }
    let mut tx = state.pool.begin().await?;
    // Without a role map the roles are set by administrators here.
    if identity.managed && !cfg.role_map.is_empty() {
        let before = users::role_names(&mut *tx, user.id).await?;
        users::set_roles(&mut tx, user.id, &wanted, None).await?;
        let after = users::role_names(&mut *tx, user.id).await?;
        if before != after {
            invoker_audit::record(
                &mut *tx,
                &actor(ctx, &user),
                &AuditEvent::new("users.sso_roles")
                    .target("user", user.id)
                    .details(serde_json::json!({ "before": before, "after": after })),
            )
            .await?;
        }
        if wanted.is_empty() {
            sessions::revoke_all_for_user(&mut *tx, user.id, None).await?;
            tx.commit().await?;
            return Err(Refused("sso_no_access"));
        }
    }
    identities::record_login(&mut *tx, &cfg.issuer, &claims.subject).await?;
    tx.commit().await?;
    Ok(user)
}

/// Roles of the groups, or the default role when no group matches.
async fn role_ids(
    state: &AppState,
    cfg: &OidcConfig,
    claims: &Claims,
) -> Result<Vec<Uuid>, Refused> {
    let mut names: Vec<&str> = cfg
        .role_pairs()
        .filter(|(group, _)| claims.groups.contains(*group))
        .map(|(_, role)| role)
        .collect();
    if names.is_empty() && !cfg.default_role.is_empty() {
        names.push(&cfg.default_role);
    }
    names.sort_unstable();
    names.dedup();
    let mut ids = Vec::new();
    for name in names {
        match roles::get_by_name(&state.pool, name).await {
            Ok(r) => ids.push(r.id),
            Err(DbError::NotFound) => {
                tracing::warn!(role = name, "the oidc configuration names an unknown role");
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(ids)
}

/// A valid username from the claim: `Jane.Doe@example.com` gives `jane.doe`.
fn username_from(claim: &str) -> Option<String> {
    let name: String = claim
        .split('@')
        .next()?
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') => c,
            _ => '_',
        })
        .take(64)
        .collect();
    let name = name.trim_start_matches(['.', '_', '-']);
    (name.len() >= 3).then(|| name.to_owned())
}

async fn create(
    state: &AppState,
    ctx: &RequestContext,
    cfg: &OidcConfig,
    claims: &Claims,
    wanted: &[Uuid],
) -> Result<users::User, Refused> {
    if !cfg.create_users || wanted.is_empty() {
        return Err(Refused("sso_no_access"));
    }
    let username = claims
        .username
        .as_deref()
        .and_then(username_from)
        .ok_or_else(|| {
            tracing::error!(
                claim = cfg.username_claim,
                "the provider sent no usable username"
            );
            Refused("sso_failed")
        })?;
    // Never signs in to an account that merely has the same name: its owner
    // connects it under My account.
    if users::find_for_login(&state.pool, &username)
        .await?
        .is_some()
    {
        return Err(Refused("sso_name_taken"));
    }
    let email = match claims.email.as_deref() {
        Some(e) if e.len() <= 254 && !users::email_in_use(&state.pool, e).await? => Some(e),
        _ => None,
    };
    let display: Option<String> = claims
        .name
        .as_deref()
        .map(|n| n.chars().filter(|c| !c.is_control()).take(128).collect());
    let random = token::generate(TokenKind::Csrf).map_err(|e| ApiError::Internal(e.into()))?;
    let hash = hashing::hash(state, random.plaintext).await?;
    let mut tx = state.pool.begin().await?;
    let user = users::create(
        &mut tx,
        &users::NewUser {
            username: &username,
            email,
            display_name: display.as_deref(),
            password_hash: &hash,
            must_change_password: false,
        },
    )
    .await?;
    users::clear_password(&mut *tx, user.id).await?;
    users::set_roles(&mut tx, user.id, wanted, None).await?;
    identities::link(&mut *tx, &cfg.issuer, &claims.subject, user.id, true).await?;
    identities::record_login(&mut *tx, &cfg.issuer, &claims.subject).await?;
    invoker_audit::record(
        &mut *tx,
        &actor(ctx, &user),
        &AuditEvent::new("users.create")
            .target("user", user.id)
            .details(serde_json::json!({
                "username": user.username, "role_ids": wanted, "source": "sso",
                "subject": claims.subject,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(users::get(&state.pool, user.id).await?)
}

#[cfg(test)]
mod tests {
    use super::username_from;

    #[test]
    fn usernames_are_made_valid() {
        for (claim, expected) in [
            ("jane", Some("jane")),
            ("Jane.Doe@example.com", Some("jane.doe")),
            ("jane doe", Some("jane_doe")),
            ("_ops", Some("ops")),
            ("ab", None),
            ("@example.com", None),
        ] {
            assert_eq!(username_from(claim).as_deref(), expected, "{claim}");
        }
        assert_eq!(username_from(&"x".repeat(99)).map(|n| n.len()), Some(64));
    }
}
