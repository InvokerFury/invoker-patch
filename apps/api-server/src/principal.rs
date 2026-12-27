//! Request authentication. Every protected handler takes a [`Principal`],
//! which is resolved server-side from a session cookie or a bearer API token.
//! Permission checks happen here and in handlers, never only in the UI.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use axum::extract::{ConnectInfo, FromRequestParts, OriginalUri};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum_extra::extract::CookieJar;
use invoker_audit::{Actor, ActorType};
use invoker_auth::token::{self, TokenKind};
use invoker_database::repo::{api_tokens, sessions, users};
use invoker_database::scope;
use invoker_rbac::{Permission, PermissionSet};
use time::Duration;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

/// Name of the session cookie. Browsers accept `__Host-` only from this very
/// host over HTTPS, so another host of the domain cannot plant a session.
pub const SESSION_COOKIE: &str = "__Host-invoker_session";
/// The name without HTTPS (`auth.cookie_secure = false`).
const SESSION_COOKIE_PLAIN: &str = "invoker_session";
pub const CSRF_HEADER: &str = "x-csrf-token";

pub fn session_cookie(state: &AppState) -> &'static str {
    if state.cfg.auth.cookie_secure {
        SESSION_COOKIE
    } else {
        SESSION_COOKIE_PLAIN
    }
}

/// Where a request notes who sent it, for [`crate::middleware::refusals`].
#[derive(Clone, Default)]
pub struct Caller(pub Arc<OnceLock<Principal>>);

#[derive(Clone, Debug)]
pub enum AuthMethod {
    Session {
        session_id: Uuid,
        csrf_token: String,
        /// Started by single sign-on: password and second factor are the
        /// business of the identity provider.
        sso: bool,
    },
    ApiToken {
        token_id: Uuid,
    },
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub user: users::User,
    pub method: AuthMethod,
    pub permissions: PermissionSet,
    /// The only hosts this user may see; `None` for all hosts.
    pub allowed_hosts: Option<Vec<Uuid>>,
    pub ctx: RequestContext,
}

/// Shown to a user limited to host groups for anything that covers all hosts.
const WHOLE_FLEET: &str = "your account is limited to some host groups";

impl Principal {
    /// Require a permission for something that is not about single hosts.
    /// Users limited to host groups are refused, so a handler that forgets
    /// the limit shows them nothing. Handlers that respect it call
    /// [`Self::require_hosts`] or [`Self::require_host`]. CVE intelligence
    /// is the same for everybody and says nothing about hosts.
    pub fn require(&self, p: Permission) -> Result<(), ApiError> {
        self.permissions.require(p)?;
        if self.allowed_hosts.is_some() && p != Permission::CvesRead {
            return Err(ApiError::Denied(WHOLE_FLEET.into()));
        }
        Ok(())
    }

    /// Require `p` for something that all customers of the installation share.
    /// Only users of the first customer, who run it, may change that.
    pub fn require_platform(&self, p: Permission) -> Result<(), ApiError> {
        self.require(p)?;
        if self.user.tenant_id != scope::DEFAULT_TENANT {
            return Err(ApiError::Denied(
                "this setting belongs to the operator of the installation".into(),
            ));
        }
        Ok(())
    }

    /// Require a permission and get the hosts it is limited to (`None`: all
    /// hosts). The caller must apply the limit to everything it returns or
    /// changes.
    pub fn require_hosts(&self, p: Permission) -> Result<Option<&[Uuid]>, ApiError> {
        self.permissions.require(p)?;
        Ok(self.allowed_hosts.as_deref())
    }

    /// Require a permission for one host. A host outside the limit looks
    /// like one that does not exist.
    pub fn require_host(&self, p: Permission, host: Uuid) -> Result<(), ApiError> {
        match self.require_hosts(p)? {
            Some(allowed) if !allowed.contains(&host) => Err(ApiError::NotFound),
            _ => Ok(()),
        }
    }

    /// Whoever asked for something does not decide it, unless the
    /// configuration allows that.
    pub fn require_second_person(
        &self,
        state: &AppState,
        requested_by: Option<Uuid>,
        refusal: &str,
    ) -> Result<(), ApiError> {
        if requested_by == Some(self.user.id) && !state.cfg.patching.allow_self_approval {
            return Err(ApiError::Denied(refusal.into()));
        }
        Ok(())
    }

    /// Whether a group is visible to this user.
    pub fn sees_group(&self, group: Uuid) -> bool {
        self.allowed_hosts.is_none() || self.user.host_group_ids.contains(&group)
    }

    pub fn actor(&self) -> Actor {
        let (kind, name) = match &self.method {
            AuthMethod::Session { .. } => (ActorType::User, self.user.username.clone()),
            AuthMethod::ApiToken { token_id } => (
                ActorType::ApiToken,
                format!("{} (token {token_id})", self.user.username),
            ),
        };
        Actor {
            kind,
            id: Some(self.user.id),
            name: Some(name),
            client_ip: self.ctx.client_ip,
            request_id: self.ctx.request_id.clone(),
        }
    }

    pub fn is_sso(&self) -> bool {
        matches!(self.method, AuthMethod::Session { sso: true, .. })
    }

    pub fn session_id(&self) -> Option<Uuid> {
        match &self.method {
            AuthMethod::Session { session_id, .. } => Some(*session_id),
            AuthMethod::ApiToken { .. } => None,
        }
    }
}

/// Client address and request id, available to every handler.
#[derive(Clone, Debug, Default)]
pub struct RequestContext {
    pub client_ip: Option<IpAddr>,
    pub request_id: Option<String>,
    pub user_agent: Option<String>,
}

impl RequestContext {
    pub fn from_parts(parts: &Parts, trusted_proxy_hops: usize) -> Self {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        Self {
            client_ip: client_ip(&parts.headers, peer, trusted_proxy_hops),
            request_id: parts
                .headers
                .get("x-request-id")
                // Agents send theirs past the layer that replaces others.
                .filter(|v| is_plain_id(v))
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            user_agent: parts
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.chars().take(512).collect()),
        }
    }

    pub fn anonymous_actor(&self, name: Option<String>) -> Actor {
        Actor {
            kind: ActorType::User,
            id: None,
            name,
            client_ip: self.client_ip,
            request_id: self.request_id.clone(),
        }
    }
}

/// Resolve the client IP. `X-Forwarded-For` is only honoured for the number
/// of proxy hops the operator configured, counted from the right.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>, trusted_hops: usize) -> Option<IpAddr> {
    if trusted_hops == 0 {
        return peer;
    }
    let chain: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if chain.len() >= trusted_hops {
        chain.get(chain.len() - trusted_hops).copied().or(peer)
    } else {
        peer
    }
}

impl FromRequestParts<AppState> for RequestContext {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(RequestContext::from_parts(
            parts,
            state.cfg.server.trusted_proxy_hops,
        ))
    }
}

/// Paths a user who must change their password may still reach.
const PASSWORD_CHANGE_ALLOWED: &[&str] = &[
    "/api/v1/auth/me",
    "/api/v1/auth/password",
    "/api/v1/auth/logout",
];

/// Paths a user who must still set up two-factor login may reach.
const TWO_FACTOR_SETUP_ALLOWED: &[&str] = &[
    "/api/v1/auth/two-factor",
    "/api/v1/auth/two-factor/setup",
    "/api/v1/auth/two-factor/enable",
];

/// Whether a session is held back until its user has set up two-factor
/// login. API tokens are for programs and are not affected.
pub fn needs_two_factor_setup(state: &AppState, p: &Principal) -> bool {
    state.cfg.auth.require_two_factor
        && !p.user.two_factor_enabled
        && p.session_id().is_some()
        && !p.is_sso()
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        if let Some(p) = parts.extensions.get::<Principal>() {
            return Ok(p.clone());
        }
        let ctx = RequestContext::from_parts(parts, state.cfg.server.trusted_proxy_hops);
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);

        let principal = if let Some(tok) = bearer {
            let p = scope::platform(authenticate_token(state, tok, ctx)).await?;
            note_caller(parts, &p);
            p
        } else {
            let jar = CookieJar::from_headers(&parts.headers);
            let cookie = jar
                .get(session_cookie(state))
                .ok_or(ApiError::Unauthenticated)?;
            let p = scope::platform(authenticate_session(state, cookie.value(), ctx)).await?;
            note_caller(parts, &p);
            if !is_safe(&parts.method) {
                let AuthMethod::Session { csrf_token, .. } = &p.method else {
                    return Err(ApiError::Unauthenticated);
                };
                let presented = parts
                    .headers
                    .get(CSRF_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(ApiError::Csrf)?;
                if !token::constant_time_eq(presented, csrf_token) {
                    return Err(ApiError::Csrf);
                }
            }
            p
        };

        // From here on the request reaches only the data of its customer.
        scope::enter(principal.user.tenant_id);

        // Inside nested routers `parts.uri` is stripped of its prefix; use the original.
        let path = parts
            .extensions
            .get::<OriginalUri>()
            .map(|u| u.0.path().to_owned())
            .unwrap_or_else(|| parts.uri.path().to_owned());
        if principal.user.must_change_password
            && !principal.is_sso()
            && !PASSWORD_CHANGE_ALLOWED.contains(&path.as_str())
        {
            return Err(ApiError::PasswordChangeRequired);
        }
        if needs_two_factor_setup(state, &principal)
            && !PASSWORD_CHANGE_ALLOWED.contains(&path.as_str())
            && !TWO_FACTOR_SETUP_ALLOWED.contains(&path.as_str())
        {
            return Err(ApiError::TwoFactorSetupRequired);
        }
        parts.extensions.insert(principal.clone());
        Ok(principal)
    }
}

fn note_caller(parts: &Parts, p: &Principal) {
    if let Some(caller) = parts.extensions.get::<Caller>() {
        let _ = caller.0.set(p.clone());
    }
}

async fn allowed_hosts(
    state: &AppState,
    user: &users::User,
) -> Result<Option<Vec<Uuid>>, ApiError> {
    if !user.restricted_to_groups {
        return Ok(None);
    }
    Ok(Some(users::allowed_hosts(&state.pool, user.id).await?))
}

/// A request id from outside ends up in logs and audit records.
pub fn is_plain_id(v: &HeaderValue) -> bool {
    (1..=64).contains(&v.len())
        && v.as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
}

pub fn is_safe(m: &Method) -> bool {
    matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

async fn authenticate_session(
    state: &AppState,
    raw: &str,
    ctx: RequestContext,
) -> Result<Principal, ApiError> {
    if !token::looks_valid(TokenKind::Session, raw) {
        return Err(ApiError::Unauthenticated);
    }
    let idle = Duration::minutes(state.cfg.auth.session_idle_minutes);
    let session = sessions::touch_valid(&state.pool, &token::hash_token(raw), idle)
        .await?
        .ok_or(ApiError::Unauthenticated)?;
    let user = users::get(&state.pool, session.user_id).await?;
    let permissions =
        PermissionSet::from_codes(users::permission_codes(&state.pool, user.id).await?);
    let allowed_hosts = allowed_hosts(state, &user).await?;
    Ok(Principal {
        user,
        allowed_hosts,
        method: AuthMethod::Session {
            session_id: session.id,
            csrf_token: session.csrf_token,
            sso: session.auth_method == "sso",
        },
        permissions,
        ctx,
    })
}

async fn authenticate_token(
    state: &AppState,
    raw: &str,
    ctx: RequestContext,
) -> Result<Principal, ApiError> {
    if !token::looks_valid(TokenKind::ApiToken, raw) {
        return Err(ApiError::Unauthenticated);
    }
    let tok = api_tokens::touch_valid(&state.pool, &token::hash_token(raw))
        .await?
        .ok_or(ApiError::Unauthenticated)?;
    let user = users::get(&state.pool, tok.user_id).await?;
    // Effective permissions: the token's scope intersected with what the
    // owner currently holds, so demoting a user also narrows their tokens.
    let owner = PermissionSet::from_codes(users::permission_codes(&state.pool, user.id).await?);
    let scoped = PermissionSet::from_codes(&tok.permissions);
    let permissions = scoped.iter().filter(|p| owner.contains(*p)).collect();
    let allowed_hosts = allowed_hosts(state, &user).await?;
    Ok(Principal {
        user,
        allowed_hosts,
        method: AuthMethod::ApiToken { token_id: tok.id },
        permissions,
        ctx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_request_ids_are_left_out() {
        let id = |v: &str| {
            let r = axum::http::Request::builder()
                .header("x-request-id", v)
                .body(())
                .expect("request");
            RequestContext::from_parts(&r.into_parts().0, 0).request_id
        };
        assert_eq!(id("a-1.b_2").as_deref(), Some("a-1.b_2"));
        assert_eq!(id("x\" outcome=success"), None);
        assert_eq!(id(&"a".repeat(65)), None);
    }

    #[test]
    fn xff_ignored_without_trusted_hops() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        let peer = Some("10.0.0.1".parse().expect("ip"));
        assert_eq!(client_ip(&h, peer, 0), peer);
    }

    #[test]
    fn xff_uses_rightmost_trusted_hop() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 2.2.2.2"),
        );
        let peer = Some("10.0.0.1".parse().expect("ip"));
        assert_eq!(client_ip(&h, peer, 1), Some("2.2.2.2".parse().expect("ip")));
        assert_eq!(client_ip(&h, peer, 2), Some("6.6.6.6".parse().expect("ip")));
        assert_eq!(client_ip(&h, peer, 3), peer);
    }
}
