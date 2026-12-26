//! HTTP client for integrations: rustls, an optional private CA, timeouts
//! and a cap on response size. Certificates are always verified; to talk to
//! a server with a private CA, configure that CA instead of turning
//! verification off.

use std::time::Duration;

use invoker_egress::Reach;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::IntegrationError;

/// Largest response body accepted (32 MiB).
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// A client that verifies certificates, follows no redirects and uses the
/// outbound proxy. Call [`invoker_egress::check`] before each request.
pub fn connector(
    ca_pem: Option<&str>,
    timeout: Duration,
    reach: Reach,
) -> Result<reqwest::Client, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut b = reqwest::Client::builder()
        .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .proxy(invoker_egress::proxy())
        .tls_backend_rustls();
    if reach == Reach::Public {
        b = b.dns_resolver(std::sync::Arc::new(invoker_egress::PublicDns));
    }
    if let Some(pem) = ca_pem.map(str::trim).filter(|p| !p.is_empty()) {
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
            .map_err(|e| format!("the CA certificate is not valid PEM: {e}"))?;
        if certs.is_empty() {
            return Err("the CA certificate field holds no certificate".into());
        }
        for c in certs {
            b = b.add_root_certificate(c);
        }
    }
    b.build().map_err(|e| e.to_string())
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    reach: Reach,
    max_body: usize,
}

impl Client {
    /// `ca_pem`: extra trusted CA certificate(s) in PEM form.
    pub fn new(ca_pem: Option<&str>, timeout: Duration, reach: Reach) -> Result<Self, String> {
        Ok(Self {
            http: connector(ca_pem, timeout, reach)?,
            reach,
            max_body: MAX_BODY_BYTES,
        })
    }

    /// POST a JSON body and decode a JSON answer.
    pub async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: &reqwest::Url,
        bearer: Option<&str>,
        body: &B,
    ) -> Result<T, IntegrationError> {
        let mut req = self.http.post(url.clone()).json(body);
        if let Some(t) = bearer {
            req = req.bearer_auth(t);
        }
        self.send(req).await
    }

    /// GET with optional bearer or basic credentials and decode JSON.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        url: &reqwest::Url,
        auth: Auth<'_>,
    ) -> Result<T, IntegrationError> {
        self.send(auth.apply(self.http.get(url.clone()))).await
    }

    /// POST without a body (e.g. a login endpoint) and return the text.
    pub async fn post_text(
        &self,
        url: &reqwest::Url,
        auth: Auth<'_>,
    ) -> Result<String, IntegrationError> {
        let bytes = self.body(auth.apply(self.http.post(url.clone()))).await?;
        String::from_utf8(bytes)
            .map_err(|_| IntegrationError::Protocol("response is not UTF-8".into()))
    }

    /// POST JSON with optional credentials and decode JSON.
    pub async fn post_json_auth<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: &reqwest::Url,
        auth: Auth<'_>,
        body: &B,
    ) -> Result<T, IntegrationError> {
        self.send(auth.apply(self.http.post(url.clone()).json(body)))
            .await
    }

    async fn send<T: DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, IntegrationError> {
        let bytes = self.body(req).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| IntegrationError::Protocol(format!("invalid JSON: {e}")))
    }

    async fn body(&self, req: reqwest::RequestBuilder) -> Result<Vec<u8>, IntegrationError> {
        let failed =
            |e: reqwest::Error| IntegrationError::Connect(crate::clean(&without_url(&e), 300));
        let (http, req) = req.build_split();
        let req = req.map_err(failed)?;
        invoker_egress::check(self.reach, req.url())
            .await
            .map_err(IntegrationError::Connect)?;
        let mut resp = http.execute(req).await.map_err(failed)?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(IntegrationError::Auth(format!("HTTP {}", status.as_u16())));
        }
        if !status.is_success() {
            return Err(IntegrationError::Protocol(format!(
                "HTTP {}",
                status.as_u16()
            )));
        }
        if resp
            .content_length()
            .is_some_and(|n| n > self.max_body as u64)
        {
            return Err(IntegrationError::Protocol("response too large".into()));
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| IntegrationError::Connect(crate::clean(&without_url(&e), 300)))?
        {
            if out.len() + chunk.len() > self.max_body {
                return Err(IntegrationError::Protocol("response too large".into()));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

#[derive(Clone, Copy)]
pub enum Auth<'a> {
    None,
    Bearer(&'a str),
    Basic(&'a str, &'a str),
}

impl Auth<'_> {
    fn apply(self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self {
            Auth::None => req,
            Auth::Bearer(t) => req.bearer_auth(t),
            Auth::Basic(u, p) => req.basic_auth(u, Some(p)),
        }
    }
}

/// reqwest errors embed the URL; drop it so query strings never reach logs.
pub fn without_url(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut msg = if e.is_timeout() {
        "timed out".to_owned()
    } else if e.is_connect() {
        "could not connect".to_owned()
    } else {
        "request failed".to_owned()
    };
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    msg
}
