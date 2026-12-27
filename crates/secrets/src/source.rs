//! Where the master key comes from.
//!
//! Order: the environment (`secrets.master_key`), then OpenBao when it is
//! enabled, then a key file that is created on first start. OpenBao is
//! optional: without it the key file just works. When OpenBao is enabled
//! and cannot be read, startup fails rather than silently using another
//! key, because values sealed with the OpenBao key would not open.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use invoker_config::{OpenBaoConfig, SecretsConfig};
use serde_json::Value;

use crate::SecretBox;

/// Which source supplied the master key. Safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    Environment,
    OpenBao,
    /// An existing key file.
    KeyFile(String),
    /// A key file written on this start.
    CreatedKeyFile(String),
    /// No key: credentials cannot be stored.
    None,
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Environment => f.write_str("environment"),
            Self::OpenBao => f.write_str("openbao"),
            Self::KeyFile(p) => write!(f, "key file {p}"),
            Self::CreatedKeyFile(p) => write!(f, "new key file {p}"),
            Self::None => f.write_str("none"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeySourceError {
    #[error("key file {path}: {reason}")]
    KeyFile { path: String, reason: String },
    #[error("openbao: {0}")]
    OpenBao(String),
    #[error(transparent)]
    Key(#[from] crate::SecretError),
}

/// Resolve the master key and build the [`SecretBox`].
pub async fn load(cfg: &SecretsConfig) -> Result<(SecretBox, KeySource), KeySourceError> {
    let (key, source) = resolve(cfg).await?;
    let secrets = SecretBox::new(key.as_deref(), &cfg.previous_keys)?;
    Ok((secrets, source))
}

/// Whether the key comes from a file, as no other source is configured.
fn from_file(cfg: &SecretsConfig) -> bool {
    let given = cfg
        .master_key
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());
    !given && !cfg.openbao.enabled
}

/// Whether [`load`] would write a new key file.
pub fn would_create(cfg: &SecretsConfig) -> bool {
    from_file(cfg) && !is_off(cfg) && !cfg.key_file.exists()
}

/// Whether no key is configured at all.
pub fn is_off(cfg: &SecretsConfig) -> bool {
    from_file(cfg) && cfg.key_file.as_os_str().is_empty()
}

async fn resolve(cfg: &SecretsConfig) -> Result<(Option<String>, KeySource), KeySourceError> {
    if let Some(k) = cfg.master_key.as_deref().filter(|k| !k.trim().is_empty()) {
        return Ok((Some(k.trim().to_owned()), KeySource::Environment));
    }
    if cfg.openbao.enabled {
        let key = read_openbao(&cfg.openbao).await?;
        return Ok((Some(key), KeySource::OpenBao));
    }
    if cfg.key_file.as_os_str().is_empty() {
        return Ok((None, KeySource::None));
    }
    let (key, created) = key_file(&cfg.key_file)?;
    let shown = cfg.key_file.display().to_string();
    Ok((
        Some(key),
        if created {
            KeySource::CreatedKeyFile(shown)
        } else {
            KeySource::KeyFile(shown)
        },
    ))
}

/// Read the key file, or create it with a new random key. Safe when the API
/// and worker start at the same moment: the file appears atomically (hard
/// link of a fully written temporary file) and the loser reads the winner's.
fn key_file(path: &Path) -> Result<(String, bool), KeySourceError> {
    let err = |reason: String| KeySourceError::KeyFile {
        path: path.display().to_string(),
        reason,
    };
    match read_key_file(path) {
        Ok(k) => return Ok((k, false)),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(err(e.to_string())),
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| err(format!("creating directory: {e}")))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| err(format!("restricting directory: {e}")))?;
    }
    let key = SecretBox::generate_key()?;
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| crate::SecretError::Random)?;
    let tmp = dir.join(format!(".master.key.{}.tmp", hex::encode(nonce)));
    let written = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(key.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        fs::hard_link(&tmp, path)
    })();
    let _ = fs::remove_file(&tmp);
    match written {
        Ok(()) => Ok((key, true)),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => read_key_file(path)
            .map(|k| (k, false))
            .map_err(|e| err(e.to_string())),
        Err(e) => Err(err(format!("writing: {e}"))),
    }
}

fn read_key_file(path: &Path) -> std::io::Result<String> {
    let meta = fs::metadata(path)?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::other(
            "readable by group or others; run chmod 600 on it",
        ));
    }
    let text = fs::read_to_string(path)?;
    let key = text.trim();
    if key.is_empty() {
        return Err(std::io::Error::other("file is empty"));
    }
    Ok(key.to_owned())
}

fn read_secret_file(path: &Path) -> Result<String, KeySourceError> {
    let s = fs::read_to_string(path)
        .map_err(|e| KeySourceError::OpenBao(format!("reading {}: {e}", path.display())))?;
    let s = s.trim();
    if s.is_empty() {
        return Err(KeySourceError::OpenBao(format!(
            "{} is empty",
            path.display()
        )));
    }
    Ok(s.to_owned())
}

/// Read the key from a KV v2 secret. Tokens and the key are never logged or
/// put into error messages.
async fn read_openbao(cfg: &OpenBaoConfig) -> Result<String, KeySourceError> {
    let fail = |m: String| KeySourceError::OpenBao(m);
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(cfg.timeout_secs))
        .tls_backend_rustls();
    if let Some(ca) = &cfg.ca_file {
        let pem = fs::read(ca).map_err(|e| fail(format!("reading {}: {e}", ca.display())))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| fail(format!("parsing {}: {e}", ca.display())))?;
        builder = builder.add_root_certificate(cert);
    }
    let http = builder.build().map_err(|e| fail(e.to_string()))?;
    let base = cfg.address.trim_end_matches('/');
    let with_ns = |rb: reqwest::RequestBuilder| match &cfg.namespace {
        Some(ns) if !ns.is_empty() => rb.header("X-Vault-Namespace", ns),
        _ => rb,
    };

    let token = if let Some(t) = cfg.token.as_deref().filter(|t| !t.is_empty()) {
        t.to_owned()
    } else if let Some(p) = &cfg.token_file {
        read_secret_file(p)?
    } else {
        let role_id = cfg.role_id.clone().unwrap_or_default();
        let secret_id = match (&cfg.secret_id, &cfg.secret_id_file) {
            (Some(s), _) if !s.is_empty() => s.clone(),
            (_, Some(p)) => read_secret_file(p)?,
            _ => return Err(fail("no token or AppRole secret_id configured".into())),
        };
        let url = format!(
            "{base}/v1/auth/{}/login",
            cfg.approle_mount.trim_matches('/')
        );
        let body = serde_json::json!({ "role_id": role_id, "secret_id": secret_id });
        let resp = with_ns(http.post(&url).json(&body))
            .send()
            .await
            .map_err(|e| fail(format!("AppRole login: {}", e.without_url())))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(fail(format!("AppRole login refused (HTTP {status})")));
        }
        let v: Value = resp
            .json()
            .await
            .map_err(|_| fail("AppRole login: response is not JSON".into()))?;
        v.pointer("/auth/client_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| fail("AppRole login: no client token in response".into()))?
            .to_owned()
    };

    let url = format!(
        "{base}/v1/{}/data/{}",
        cfg.mount.trim_matches('/'),
        cfg.path.trim_matches('/')
    );
    let resp = with_ns(http.get(&url).header("X-Vault-Token", &token))
        .send()
        .await
        .map_err(|e| fail(format!("reading secret: {}", e.without_url())))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(fail(format!(
            "reading {}/{} refused (HTTP {status})",
            cfg.mount, cfg.path
        )));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|_| fail("secret response is not JSON".into()))?;
    let key = v
        .pointer("/data/data")
        .and_then(|d| d.get(&cfg.field))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            fail(format!(
                "field '{}' missing in {}/{} (KV v2)",
                cfg.field, cfg.mount, cfg.path
            ))
        })?;
    Ok(key.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_file(path: &Path) -> SecretsConfig {
        SecretsConfig {
            key_file: path.to_owned(),
            ..SecretsConfig::default()
        }
    }

    #[tokio::test]
    async fn key_file_is_created_private_and_reused() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("nested/master.key");
        let (a, src) = load(&cfg_with_file(&path)).await.expect("first");
        assert!(a.is_enabled());
        assert!(matches!(src, KeySource::CreatedKeyFile(_)));
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = fs::metadata(path.parent().expect("dir"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
        let (b, src) = load(&cfg_with_file(&path)).await.expect("second");
        assert!(matches!(src, KeySource::KeyFile(_)));
        assert_eq!(a.key_id(), b.key_id());
        let sealed = a.seal("ctx", "hello").expect("seal");
        assert_eq!(b.open("ctx", &sealed).expect("open"), "hello");
        assert_eq!(
            fs::read_dir(path.parent().expect("dir"))
                .expect("ls")
                .count(),
            1
        );
    }

    #[test]
    fn concurrent_starts_agree_on_one_key() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("master.key");
        let mut handles = vec![];
        for _ in 0..8 {
            let p = path.clone();
            handles.push(std::thread::spawn(move || key_file(&p).expect("key").0));
        }
        let keys: Vec<String> = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect();
        assert!(keys.iter().all(|k| k == &keys[0]));
    }

    #[tokio::test]
    async fn environment_wins_and_skips_the_file() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("master.key");
        let key = SecretBox::generate_key().expect("key");
        let mut cfg = cfg_with_file(&path);
        cfg.master_key = Some(key);
        let (b, src) = load(&cfg).await.expect("load");
        assert_eq!(src, KeySource::Environment);
        assert!(b.is_enabled());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn world_readable_or_empty_key_file_is_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("master.key");
        fs::write(&path, SecretBox::generate_key().expect("key")).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(load(&cfg_with_file(&path)).await.is_err());
        fs::write(&path, "").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(load(&cfg_with_file(&path)).await.is_err());
    }

    #[tokio::test]
    async fn no_file_configured_means_disabled() {
        let cfg = cfg_with_file(Path::new(""));
        let (b, src) = load(&cfg).await.expect("load");
        assert_eq!(src, KeySource::None);
        assert!(!b.is_enabled());
    }

    mod openbao {
        use super::*;
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::sync::Arc;

        struct Mock {
            key: String,
            token: String,
        }

        async fn read(
            State(m): State<Arc<Mock>>,
            headers: HeaderMap,
        ) -> Result<Json<Value>, StatusCode> {
            if headers.get("X-Vault-Token").and_then(|v| v.to_str().ok()) != Some(&m.token) {
                return Err(StatusCode::FORBIDDEN);
            }
            if headers
                .get("X-Vault-Namespace")
                .and_then(|v| v.to_str().ok())
                != Some("ops")
            {
                return Err(StatusCode::NOT_FOUND);
            }
            Ok(Json(serde_json::json!({
                "data": { "data": { "master_key": m.key }, "metadata": { "version": 3 } }
            })))
        }

        async fn login(
            State(m): State<Arc<Mock>>,
            Json(b): Json<Value>,
        ) -> Result<Json<Value>, StatusCode> {
            if b["role_id"] == "role-1" && b["secret_id"] == "sid-1" {
                Ok(Json(
                    serde_json::json!({ "auth": { "client_token": m.token } }),
                ))
            } else {
                Err(StatusCode::BAD_REQUEST)
            }
        }

        async fn serve(key: &str) -> String {
            let mock = Arc::new(Mock {
                key: key.into(),
                token: "s.test-token".into(),
            });
            let app = Router::new()
                .route("/v1/secret/data/invoker-patch", get(read))
                .route("/v1/auth/approle/login", post(login))
                .with_state(mock);
            let l = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = l.local_addr().expect("addr");
            tokio::spawn(async move { axum::serve(l, app).await });
            format!("http://127.0.0.1:{}", addr.port())
        }

        fn bao(address: String) -> SecretsConfig {
            let mut c = SecretsConfig {
                key_file: "/nonexistent-dir/should-not-be-used".into(),
                ..SecretsConfig::default()
            };
            c.openbao.enabled = true;
            c.openbao.address = address;
            c.openbao.namespace = Some("ops".into());
            c
        }

        #[tokio::test]
        async fn reads_key_with_token_and_with_approle() {
            let key = SecretBox::generate_key().expect("key");
            let addr = serve(&key).await;

            let mut c = bao(addr.clone());
            c.openbao.token = Some("s.test-token".into());
            let (b, src) = load(&c).await.expect("token");
            assert_eq!(src, KeySource::OpenBao);
            let expected = SecretBox::new(Some(&key), &[]).expect("box");
            assert_eq!(b.key_id(), expected.key_id());

            let dir = tempfile::tempdir().expect("tmp");
            let sid = dir.path().join("secret_id");
            fs::write(&sid, "sid-1\n").expect("write");
            let mut c = bao(addr);
            c.openbao.role_id = Some("role-1".into());
            c.openbao.secret_id_file = Some(sid);
            let (b, src) = load(&c).await.expect("approle");
            assert_eq!(src, KeySource::OpenBao);
            assert_eq!(b.key_id(), expected.key_id());
        }

        #[tokio::test]
        async fn failures_stop_startup_without_leaking_the_token() {
            let key = SecretBox::generate_key().expect("key");
            let addr = serve(&key).await;

            let mut c = bao(addr.clone());
            c.openbao.token = Some("s.wrong-token".into());
            let e = load(&c).await.expect_err("bad token").to_string();
            assert!(e.contains("403"), "{e}");
            assert!(!e.contains("wrong-token"), "{e}");

            let mut c = bao(addr.clone());
            c.openbao.token = Some("s.test-token".into());
            c.openbao.field = "other".into();
            let e = load(&c).await.expect_err("missing field").to_string();
            assert!(e.contains("field 'other' missing"), "{e}");

            let mut c = bao(addr);
            c.openbao.role_id = Some("role-1".into());
            c.openbao.secret_id = Some("sid-wrong".into());
            let e = load(&c).await.expect_err("bad approle").to_string();
            assert!(e.contains("AppRole login refused"), "{e}");
            assert!(!e.contains("sid-wrong"), "{e}");

            let mut c = bao("http://127.0.0.1:1".into());
            c.openbao.token = Some("s.test-token".into());
            assert!(load(&c).await.is_err());
        }
    }
}
