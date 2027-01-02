//! mTLS client for the agent channel.
//!
//! The client trusts only the agent CA received at enrollment, presents the
//! agent certificate, and adds the protocol, timestamp and nonce headers the
//! server uses for replay protection.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, bail};
use invoker_agent_protocol::{PROTOCOL_VERSION, headers};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::state::State;

use invoker_agent_protocol::identity::IDENTITY_IN_USE;

/// Outcome classes the daemon reacts to differently.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// Server rejected our certificate (revoked, expired or unknown).
    #[error("server rejected the agent certificate (HTTP {0}); the agent may have been revoked")]
    Rejected(u16),
    /// Another machine reports with the same certificate.
    #[error(
        "another machine reports with the identity of this host. If this machine is a clone, enroll it \
         as its own host (install-agent.sh --reenroll with a new token)"
    )]
    Copied,
    /// Server refused the payload; retrying the same body will not help.
    #[error("server refused the request (HTTP {status}): {message}")]
    Refused { status: u16, message: String },
    /// Network problem or server error: worth retrying later.
    #[error("temporary failure: {0}")]
    Transient(String),
}

pub struct AgentClient {
    http: reqwest::Client,
    base: String,
}

impl AgentClient {
    pub fn new(state: &State, proxy: Option<invoker_egress::Proxy>) -> anyhow::Result<Self> {
        let identity = reqwest::Identity::from_pem(
            format!("{}\n{}", state.cert_pem, state.key_pem).as_bytes(),
        )
        .context("loading agent certificate and key")?;
        let ca =
            reqwest::Certificate::from_pem(state.ca_pem.as_bytes()).context("loading agent CA")?;
        let mut http = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only([ca])
            .identity(identity)
            .https_only(true)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            // Drop pooled connections before the server's idle timeout (30 s by
            // default) closes them, so a request never races a closing socket.
            .pool_idle_timeout(Duration::from_secs(20))
            .user_agent(concat!("invoker-agent/", env!("CARGO_PKG_VERSION")));
        if let Some(p) = proxy {
            http = http.proxy(p.into_reqwest());
        }
        let http = http.build().context("building mTLS client")?;
        Ok(Self {
            http,
            base: state
                .identity
                .agent_endpoint
                .trim_end_matches('/')
                .to_owned(),
        })
    }

    pub async fn post_json<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, SendError> {
        let bytes = serde_json::to_vec(body).map_err(|e| SendError::Transient(e.to_string()))?;
        self.post_raw(path, bytes, false).await
    }

    /// POST a body that is already gzip-compressed JSON.
    pub async fn post_gzip_json<R: DeserializeOwned>(
        &self,
        path: &str,
        gz: Vec<u8>,
    ) -> Result<R, SendError> {
        self.post_raw(path, gz, true).await
    }

    /// GET a binary body of at most `max` bytes.
    pub async fn get_bytes(&self, path: &str, max: u64) -> Result<Vec<u8>, SendError> {
        let mut resp = self
            .http
            .get(format!("{}{path}", self.base))
            .headers(instance_header())
            .header(headers::PROTOCOL, PROTOCOL_VERSION.to_string())
            .header(headers::TIMESTAMP, now_unix().to_string())
            .header(
                headers::NONCE,
                nonce().map_err(|e| SendError::Transient(e.to_string()))?,
            )
            .send()
            .await
            .map_err(|e| SendError::Transient(error_chain(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let code = status.as_u16();
            return Err(match code {
                401 => SendError::Rejected(code),
                408 | 429 => SendError::Transient(format!("HTTP {code}")),
                c if c >= 500 => SendError::Transient(format!("HTTP {code}")),
                _ => SendError::Refused {
                    status: code,
                    message: String::new(),
                },
            });
        }
        if resp.content_length().is_some_and(|n| n > max) {
            return Err(SendError::Refused {
                status: status.as_u16(),
                message: format!("body larger than {max} bytes"),
            });
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| SendError::Transient(error_chain(&e)))?
        {
            if out.len() as u64 + chunk.len() as u64 > max {
                return Err(SendError::Refused {
                    status: status.as_u16(),
                    message: format!("body larger than {max} bytes"),
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn post_raw<R: DeserializeOwned>(
        &self,
        path: &str,
        body: Vec<u8>,
        gzip: bool,
    ) -> Result<R, SendError> {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .headers(instance_header())
            .header(headers::PROTOCOL, PROTOCOL_VERSION.to_string())
            .header(headers::TIMESTAMP, now_unix().to_string())
            .header(
                headers::NONCE,
                nonce().map_err(|e| SendError::Transient(e.to_string()))?,
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        if gzip {
            req = req.header(reqwest::header::CONTENT_ENCODING, "gzip");
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SendError::Transient(error_chain(&e)))?;
        let status = resp.status();
        if status.is_success() {
            return resp
                .json::<R>()
                .await
                .map_err(|e| SendError::Transient(format!("bad response: {e}")));
        }
        let code = status.as_u16();
        let message = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(500)
            .collect::<String>();
        Err(match code {
            401 => SendError::Rejected(code),
            408 | 429 => SendError::Transient(format!("HTTP {code}")),
            409 if message.contains(IDENTITY_IN_USE) => SendError::Copied,
            c if c >= 500 => SendError::Transient(format!("HTTP {code}: {message}")),
            _ => SendError::Refused {
                status: code,
                message,
            },
        })
    }
}

/// Tells the server which running system this is. Read for every request, so
/// that a changed host name or machine-id shows at once.
fn instance_header() -> reqwest::header::HeaderMap {
    let mut map = reqwest::header::HeaderMap::new();
    if let Some(i) = crate::collect::system::instance()
        && let Ok(v) = i.to_header().parse()
    {
        map.insert(headers::INSTANCE, v);
    }
    map
}

pub fn gzip(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(bytes)?;
    Ok(enc.finish()?)
}

pub fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn nonce() -> anyhow::Result<String> {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        bail!("system random number generator unavailable");
    }
    Ok(hex::encode(b))
}

/// Flatten an error and its sources into one line for logs and health.
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_matches_server_format() {
        let n = nonce().expect("nonce");
        assert!(invoker_agent_protocol::replay::check_nonce_format(Some(&n)).is_ok());
        assert_ne!(n, nonce().expect("nonce"));
    }

    #[test]
    fn gzip_round_trips() {
        use std::io::Read;
        let gz = gzip(b"hello inventory").expect("gz");
        let mut out = String::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_string(&mut out)
            .expect("gunzip");
        assert_eq!(out, "hello inventory");
    }
}
