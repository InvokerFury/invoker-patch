//! Thin JSON client for `/api/v1`. Cookies are same-origin; the CSRF token
//! from `/auth/me` or login is attached to every state-changing request.

use std::cell::RefCell;

use gloo_net::http::{Request, RequestBuilder};
use serde::Serialize;
use serde::de::DeserializeOwned;

thread_local! {
    static CSRF: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub fn set_csrf(token: Option<String>) {
    CSRF.with(|c| *c.borrow_mut() = token);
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
        if status == 204 {
            return serde_json::from_value(serde_json::Value::Null).map_err(network);
        }
        return resp.json::<T>().await.map_err(network);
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
    match CSRF.with(|c| c.borrow().clone()) {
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
    let builder = match method {
        "POST" => Request::post(&url),
        "PUT" => Request::put(&url),
        "PATCH" => Request::patch(&url),
        "DELETE" => Request::delete(&url),
        other => return Err(network(format!("unsupported method {other}"))),
    };
    let body = body
        .map(serde_json::to_value)
        .transpose()
        .map_err(network)?;
    finish(with_csrf(builder), body.as_ref()).await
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
