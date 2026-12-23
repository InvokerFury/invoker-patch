//! Thin JSON client for `/api/v1`. Cookies are same-origin; the CSRF token
//! from `/auth/me` or login is attached to every state-changing request.

use std::cell::RefCell;

use gloo_net::http::{Request, RequestBuilder};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::types::Me;

/// What this tab knows about its session. Other tabs share the cookie, so a
/// login there replaces the session, and with it the CSRF token.
#[derive(Clone, Default)]
struct Current {
    username: Option<String>,
    csrf: Option<String>,
}

thread_local! {
    static CURRENT: RefCell<Current> = RefCell::default();
}

pub fn set_session(me: Option<&Me>) {
    CURRENT.with(|c| {
        *c.borrow_mut() = Current {
            username: me.map(|m| m.user.username.clone()),
            csrf: me.and_then(|m| m.csrf_token.clone()),
        }
    });
}

#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn network(e: impl std::fmt::Display) -> ApiError {
    ApiError {
        status: 0,
        code: "network".into(),
        message: format!("Network error: {e}"),
    }
}

const BASE: &str = "/api/v1";

async fn finish<T: DeserializeOwned>(
    builder: RequestBuilder,
    body: Option<&serde_json::Value>,
) -> Result<T, ApiError> {
    let builder = builder.header("Accept", "application/json");
    let resp = match body {
        Some(b) => builder.json(b).map_err(network)?.send().await,
        None => builder.send().await,
    }
    .map_err(network)?;
    let status = resp.status();
    if (200..300).contains(&status) {
        // 204, and 202 for queued work, have no body.
        let text = resp.text().await.map_err(network)?;
        let json = if text.is_empty() { "null" } else { &text };
        return serde_json::from_str(json).map_err(network);
    }
    let parsed: Option<serde_json::Value> = resp.json().await.ok();
    let err = parsed.as_ref().map(|v| &v["error"]);
    Err(ApiError {
        status,
        code: err
            .and_then(|e| e["code"].as_str())
            .unwrap_or("error")
            .to_owned(),
        message: err
            .and_then(|e| e["message"].as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Request failed ({status})")),
    })
}

fn with_csrf(b: RequestBuilder) -> RequestBuilder {
    match CURRENT.with(|c| c.borrow().csrf.clone()) {
        Some(t) => b.header("X-CSRF-Token", &t),
        None => b,
    }
}

pub async fn get<T: DeserializeOwned>(path: &str) -> Result<T, ApiError> {
    finish(Request::get(&format!("{BASE}{path}")), None).await
}

pub async fn send<T: DeserializeOwned, B: Serialize>(
    method: &str,
    path: &str,
    body: Option<&B>,
) -> Result<T, ApiError> {
    let url = format!("{BASE}{path}");
    let request = || match method {
        "POST" => Ok(Request::post(&url)),
        "PUT" => Ok(Request::put(&url)),
        "PATCH" => Ok(Request::patch(&url)),
        "DELETE" => Ok(Request::delete(&url)),
        other => Err(network(format!("unsupported method {other}"))),
    };
    let body = body
        .map(serde_json::to_value)
        .transpose()
        .map_err(network)?;
    match finish(with_csrf(request()?), body.as_ref()).await {
        Err(e) if e.code == "csrf_failed" => {
            renew_csrf().await?;
            finish(with_csrf(request()?), body.as_ref()).await
        }
        result => result,
    }
}

/// Takes over the CSRF token after a new login in another tab. The server
/// refused the request before doing anything, so it can be sent again, but
/// only as the person this tab shows: never in the name of someone else.
async fn renew_csrf() -> Result<(), ApiError> {
    let me: Me = get("/auth/me").await?;
    let shown = CURRENT.with(|c| c.borrow().username.clone());
    if shown.as_deref() == Some(me.user.username.as_str()) {
        set_session(Some(&me));
        return Ok(());
    }
    Err(ApiError {
        status: 403,
        code: "session_changed".into(),
        message: format!(
            "Nothing was changed: this browser is now signed in as {}, from another tab. Reload \
             the page, or use a private window for a second account.",
            me.user.username
        ),
    })
}

pub async fn post<T: DeserializeOwned, B: Serialize>(path: &str, body: &B) -> Result<T, ApiError> {
    send("POST", path, Some(body)).await
}

pub async fn delete(path: &str) -> Result<(), ApiError> {
    send::<(), ()>("DELETE", path, None).await
}

pub async fn health() -> Result<crate::types::Health, ApiError> {
    finish(Request::get("/health/ready"), None).await
}

pub fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}
