//! OpenID Connect client: discovery, the authorization code flow with PKCE,
//! and verification of ID tokens. Everything a provider sends is untrusted
//! until its signature, issuer, audience, expiry and nonce were checked.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use invoker_auth::token::constant_time_eq;
use invoker_config::OidcConfig;
use reqwest::Url;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::sync::Mutex;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 1024 * 1024;
/// How long discovery document and keys are used before they are read again.
const CACHE: Duration = Duration::from_secs(3600);
/// Keys are read again for an unknown key id, but not more often than this.
const KEY_REFRESH: Duration = Duration::from_secs(30);
/// Accepted clock difference to the provider, in seconds.
const LEEWAY: i64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("the provider cannot be reached: {0}")]
    Unreachable(String),
    #[error("the provider sent an unexpected answer: {0}")]
    Provider(String),
    #[error("the ID token was refused: {0}")]
    Token(&'static str),
}

#[derive(Clone, Debug, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Jwk {
    #[serde(default)]
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

struct Cached {
    at: Instant,
    keys_at: Instant,
    meta: Arc<Metadata>,
    keys: Arc<Vec<Jwk>>,
}

/// Who signed in, as far as the application needs to know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub subject: String,
    pub username: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub groups: BTreeSet<String>,
}

pub struct Provider {
    cfg: OidcConfig,
    redirect_url: String,
    http: reqwest::Client,
    cache: Mutex<Option<Cached>>,
}

impl Provider {
    /// `None` when single sign-on is not configured.
    pub fn new(cfg: &OidcConfig, redirect_url: String) -> anyhow::Result<Option<Self>> {
        if !cfg.is_enabled() {
            return Ok(None);
        }
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut b = reqwest::Client::builder()
            .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .proxy(invoker_egress::proxy())
            // An open connection keeps its way out: a new one each time.
            .pool_max_idle_per_host(0)
            .tls_backend_rustls();
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("oidc.ca_file {}: {e}", path.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)?;
            anyhow::ensure!(!certs.is_empty(), "oidc.ca_file holds no certificate");
            for c in certs {
                b = b.add_root_certificate(c);
            }
        }
        Ok(Some(Self {
            cfg: cfg.clone(),
            redirect_url,
            http: b.build()?,
            cache: Mutex::new(None),
        }))
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// Where to send the browser to sign in.
    pub async fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> Result<Url, OidcError> {
        let (meta, _) = self.discover().await?;
        let mut url = Url::parse(&meta.authorization_endpoint)
            .map_err(|e| OidcError::Provider(format!("authorization_endpoint: {e}")))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.redirect_url)
            .append_pair("scope", &self.cfg.scopes.join(" "))
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url)
    }

    /// Exchange the code of the callback and verify who signed in.
    pub async fn exchange(
        &self,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<Claims, OidcError> {
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
            access_token: Option<String>,
        }
        let (meta, _) = self.discover().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_url.as_str()),
            ("code_verifier", verifier),
        ];
        let methods = &meta.token_endpoint_auth_methods_supported;
        let has = |m: &str| methods.iter().any(|x| x == m);
        // The default of the specification is HTTP Basic.
        let basic = has("client_secret_basic") || !has("client_secret_post");
        let mut req = self.http.post(&meta.token_endpoint);
        if basic {
            let credentials = format!(
                "{}:{}",
                encode(&self.cfg.client_id),
                encode(&self.cfg.client_secret)
            );
            req = req.header(
                "authorization",
                format!("Basic {}", STANDARD.encode(credentials)),
            );
        } else {
            form.push(("client_id", &self.cfg.client_id));
            form.push(("client_secret", &self.cfg.client_secret));
        }
        let body: Vec<String> = form
            .iter()
            .map(|(k, v)| format!("{k}={}", encode(v)))
            .collect();
        let req = req
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body.join("&"));
        let tokens: Tokens = json(req).await?;

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut claims = self.verify(&tokens.id_token, nonce, now).await?;
        let complete = claims.contains_key(&self.cfg.username_claim)
            && (self.cfg.role_map.is_empty() || claims.contains_key(&self.cfg.groups_claim));
        if !complete
            && let (Some(url), Some(token)) = (&meta.userinfo_endpoint, &tokens.access_token)
        {
            let more: Map<String, Value> = json(self.http.get(url).bearer_auth(token)).await?;
            if more.get("sub") != claims.get("sub") {
                return Err(OidcError::Token("userinfo is about someone else"));
            }
            for (k, v) in more {
                claims.entry(k).or_insert(v);
            }
        }
        self.claims(&claims)
    }

    fn claims(&self, c: &Map<String, Value>) -> Result<Claims, OidcError> {
        let text = |k: &str| {
            c.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let subject = text("sub")
            .filter(|s| s.len() <= 255)
            .ok_or(OidcError::Token("no usable subject"))?;
        let groups = match c.get(&self.cfg.groups_claim) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(Value::String(s)) => BTreeSet::from([s.clone()]),
            _ => BTreeSet::new(),
        };
        // Some providers send this as text.
        let unverified = c
            .get("email_verified")
            .is_some_and(|v| v == false || v == "false");
        Ok(Claims {
            subject,
            username: text(&self.cfg.username_claim),
            email: text("email").filter(|_| !unverified),
            name: text("name"),
            groups,
        })
    }

    async fn verify(
        &self,
        token: &str,
        nonce: &str,
        now: i64,
    ) -> Result<Map<String, Value>, OidcError> {
        #[derive(Deserialize)]
        struct Header {
            alg: String,
            kid: Option<String>,
        }
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(OidcError::Token("not a signed token"));
        };
        let header: Header = decode_json(h)?;
        let signature = decode(s).ok_or(OidcError::Token("malformed"))?;
        let signed = &token.as_bytes()[..h.len() + 1 + p.len()];

        let (meta, mut keys) = self.discover().await?;
        if header.kid.is_some() && !keys.iter().any(|k| k.kid == header.kid) {
            keys = self.refresh_keys().await?;
        }
        let candidates = keys.iter().filter(|k| {
            k.usage.as_deref() != Some("enc") && (header.kid.is_none() || k.kid == header.kid)
        });
        let mut valid = false;
        for key in candidates {
            valid |= signature_valid(&header.alg, key, signed, &signature)?;
        }
        if !valid {
            return Err(OidcError::Token("the signature does not match"));
        }
        let claims: Map<String, Value> = decode_json(p)?;
        check_claims(&claims, &meta.issuer, &self.cfg.client_id, nonce, now)?;
        Ok(claims)
    }

    async fn discover(&self) -> Result<(Arc<Metadata>, Arc<Vec<Jwk>>), OidcError> {
        let mut cache = self.cache.lock().await;
        if let Some(c) = cache.as_ref().filter(|c| c.at.elapsed() < CACHE) {
            return Ok((c.meta.clone(), c.keys.clone()));
        }
        let fresh = async {
            let base = self.cfg.issuer.trim_end_matches('/');
            let url = format!("{base}/.well-known/openid-configuration");
            let meta: Metadata = json(self.http.get(url)).await?;
            if meta.issuer != self.cfg.issuer {
                return Err(OidcError::Provider(format!(
                    "it calls itself {:?}, but oidc.issuer is {:?}",
                    meta.issuer, self.cfg.issuer
                )));
            }
            let endpoints = [
                Some(&meta.authorization_endpoint),
                Some(&meta.token_endpoint),
                Some(&meta.jwks_uri),
                meta.userinfo_endpoint.as_ref(),
            ];
            if endpoints
                .into_iter()
                .flatten()
                .any(|u| !invoker_config::is_https_or_loopback(u))
            {
                return Err(OidcError::Provider("an endpoint does not use https".into()));
            }
            let keys: Jwks = json(self.http.get(&meta.jwks_uri)).await?;
            Ok((Arc::new(meta), Arc::new(keys.keys)))
        }
        .await;
        let (meta, keys): (Arc<Metadata>, Arc<Vec<Jwk>>) = fresh?;
        let now = Instant::now();
        *cache = Some(Cached {
            at: now,
            keys_at: now,
            meta: meta.clone(),
            keys: keys.clone(),
        });
        Ok((meta, keys))
    }

    async fn refresh_keys(&self) -> Result<Arc<Vec<Jwk>>, OidcError> {
        let mut cache = self.cache.lock().await;
        let Some(c) = cache.as_mut() else {
            return Ok(Arc::default());
        };
        if c.keys_at.elapsed() >= KEY_REFRESH {
            c.keys_at = Instant::now();
            let keys: Jwks = json(self.http.get(&c.meta.jwks_uri)).await?;
            c.keys = Arc::new(keys.keys);
        }
        Ok(c.keys.clone())
    }
}

/// `false` for a wrong signature, an error for an algorithm that is not
/// accepted (above all `none` and the symmetric ones).
fn signature_valid(
    alg: &str,
    key: &Jwk,
    signed: &[u8],
    signature: &[u8],
) -> Result<bool, OidcError> {
    let part = |v: &Option<String>| v.as_deref().and_then(decode);
    match alg {
        "RS256" => {
            let (true, Some(n), Some(e)) = (key.kty == "RSA", part(&key.n), part(&key.e)) else {
                return Ok(false);
            };
            // ring refuses numbers with leading zeros.
            let start = n.iter().position(|b| *b != 0).unwrap_or(n.len());
            Ok(RsaPublicKeyComponents {
                n: &n[start..],
                e: &e,
            }
            .verify(&RSA_PKCS1_2048_8192_SHA256, signed, signature)
            .is_ok())
        }
        "ES256" => {
            let (true, Some("P-256"), Some(x), Some(y)) = (
                key.kty == "EC",
                key.crv.as_deref(),
                part(&key.x),
                part(&key.y),
            ) else {
                return Ok(false);
            };
            let point = [&[4u8][..], &x, &y].concat();
            Ok(UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(signed, signature)
                .is_ok())
        }
        _ => Err(OidcError::Token(
            "its signature algorithm is not RS256 or ES256",
        )),
    }
}

fn check_claims(
    c: &Map<String, Value>,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<(), OidcError> {
    let text = |k: &str| c.get(k).and_then(Value::as_str);
    // NumericDate may have a fraction.
    #[allow(clippy::cast_possible_truncation)]
    let date = |k: &str| c.get(k).and_then(Value::as_f64).map(|f| f as i64);
    if text("iss") != Some(issuer) {
        return Err(OidcError::Token("wrong issuer"));
    }
    let audiences: Vec<&str> = match c.get("aud") {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    let azp = text("azp");
    if !audiences.contains(&client_id)
        || azp.is_some_and(|a| a != client_id)
        || (audiences.len() > 1 && azp.is_none())
    {
        return Err(OidcError::Token("it is for another application"));
    }
    if date("exp").is_none_or(|t| t <= now - LEEWAY) {
        return Err(OidcError::Token("expired"));
    }
    if date("iat").is_none_or(|t| t > now + LEEWAY) || date("nbf").is_some_and(|t| t > now + LEEWAY)
    {
        return Err(OidcError::Token("not valid yet: check the server clocks"));
    }
    if !text("nonce").is_some_and(|n| constant_time_eq(n, nonce)) {
        return Err(OidcError::Token("it belongs to another login"));
    }
    Ok(())
}

fn decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

fn decode_json<T: DeserializeOwned>(part: &str) -> Result<T, OidcError> {
    decode(part)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(OidcError::Token("malformed"))
}

/// `application/x-www-form-urlencoded` of one value.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn json<T: DeserializeOwned>(req: reqwest::RequestBuilder) -> Result<T, OidcError> {
    // The address of a request may hold no secret, but its body can.
    let unreachable = |e: reqwest::Error| OidcError::Unreachable(e.without_url().to_string());
    let mut resp = req
        .header("accept", "application/json")
        .send()
        .await
        .map_err(unreachable)?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(OidcError::Provider("the answer is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        // RFC 6749: `error` is a short code such as `invalid_client`.
        let code: String = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(60)
            .collect();
        return Err(OidcError::Provider(format!("HTTP {status} {code}")));
    }
    serde_json::from_slice(&body).map_err(|e| OidcError::Provider(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// RFC 7515, appendix A.2.
    #[test]
    fn rs256_matches_the_rfc_example() {
        let key = Jwk {
            kty: "RSA".into(),
            n: Some("ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ".into()),
            e: Some("AQAB".into()),
            ..Jwk::default()
        };
        let signed = b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let sig = decode("cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw").expect("sig");
        assert!(signature_valid("RS256", &key, signed, &sig).expect("alg"));
        assert!(!signature_valid("RS256", &key, b"other", &sig).expect("alg"));
        assert!(!signature_valid("ES256", &key, signed, &sig).expect("alg"));
        for alg in ["none", "HS256", "None", ""] {
            assert!(signature_valid(alg, &key, signed, &sig).is_err());
        }
    }

    #[test]
    fn claims_must_fit_this_login() {
        let now = 1_000_000;
        let good = json!({"iss": "https://id", "aud": "app", "exp": now + 300, "iat": now,
            "nonce": "n", "sub": "1"});
        let check = |patch: Value| {
            let mut c = good.as_object().expect("object").clone();
            for (k, v) in patch.as_object().expect("object") {
                if v.is_null() {
                    c.remove(k);
                } else {
                    c.insert(k.clone(), v.clone());
                }
            }
            check_claims(&c, "https://id", "app", "n", now)
        };
        for ok in [
            json!({}),
            json!({"aud": ["app"]}),
            json!({"aud": ["app", "x"], "azp": "app"}),
            json!({"exp": now - 30}),
        ] {
            assert!(check(ok.clone()).is_ok(), "{ok}");
        }
        for bad in [
            json!({"iss": "https://id/"}),
            json!({"aud": "other"}),
            json!({"aud": ["app", "x"]}),
            json!({"azp": "x"}),
            json!({"aud": null}),
            json!({"exp": now - 61}),
            json!({"exp": null}),
            json!({"exp": "9999999999"}),
            json!({"iat": now + 120}),
            json!({"nbf": now + 120}),
            json!({"nonce": "m"}),
            json!({"nonce": null}),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }
}
