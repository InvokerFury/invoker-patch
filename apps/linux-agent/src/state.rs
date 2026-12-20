//! On-disk agent state: identity, key, certificates and the offline spool.
//!
//! Everything lives in `state_dir` (mode 0700). Secret files are written
//! with mode 0600 to a temporary name and renamed into place so a crash never
//! leaves a half-written key or certificate behind.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use invoker_agent_protocol::AgentConfig;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

const IDENTITY: &str = "identity.json";
const KEY: &str = "agent.key";
const CERT: &str = "agent.crt";
const CA: &str = "agent-ca.crt";
const SPOOL: &str = "spool-inventory.json.gz";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    pub agent_id: Uuid,
    /// mTLS endpoint, e.g. `https://patch.example.com:8443`.
    pub agent_endpoint: String,
    /// Public API URL used at enrollment (informational).
    pub server_url: String,
    /// Last configuration received from the server.
    pub config: AgentConfig,
}

#[derive(Clone)]
pub struct State {
    pub dir: PathBuf,
    pub identity: Identity,
    pub key_pem: String,
    pub cert_pem: String,
    pub ca_pem: String,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("dir", &self.dir)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl State {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        let read = |name: &str| {
            fs::read_to_string(dir.join(name))
                .with_context(|| format!("reading {}", dir.join(name).display()))
        };
        let identity: Identity =
            serde_json::from_str(&read(IDENTITY)?).context("parsing identity.json")?;
        Ok(Self {
            dir: dir.to_owned(),
            identity,
            key_pem: read(KEY)?,
            cert_pem: read(CERT)?,
            ca_pem: read(CA)?,
        })
    }

    pub fn exists(dir: &Path) -> bool {
        dir.join(IDENTITY).is_file()
    }

    /// Write every file of a fresh enrollment.
    pub fn save(&self) -> anyhow::Result<()> {
        ensure_private_dir(&self.dir)?;
        write_private(&self.dir.join(KEY), self.key_pem.as_bytes())?;
        write_private(&self.dir.join(CERT), self.cert_pem.as_bytes())?;
        write_private(&self.dir.join(CA), self.ca_pem.as_bytes())?;
        self.save_identity()
    }

    pub fn save_identity(&self) -> anyhow::Result<()> {
        write_private(
            &self.dir.join(IDENTITY),
            &serde_json::to_vec_pretty(&self.identity)?,
        )
    }

    /// Replace the client certificate (and key, when rotated) after renewal.
    pub fn save_certificate(
        &mut self,
        cert_pem: String,
        key_pem: Option<String>,
    ) -> anyhow::Result<()> {
        if let Some(key) = key_pem {
            write_private(&self.dir.join(KEY), key.as_bytes())?;
            self.key_pem = key;
        }
        write_private(&self.dir.join(CERT), cert_pem.as_bytes())?;
        self.cert_pem = cert_pem;
        Ok(())
    }

    pub fn cert_not_after(&self) -> anyhow::Result<OffsetDateTime> {
        Ok(invoker_pki::not_after(&self.cert_pem)?)
    }

    pub fn spool_path(&self) -> PathBuf {
        self.dir.join(SPOOL)
    }
}

/// The offline spool keeps only the newest undelivered inventory report.
/// Older ones are superseded, so there is nothing to gain from queueing them.
pub mod spool {
    use super::*;

    pub fn store(path: &Path, gz_report: &[u8]) -> anyhow::Result<()> {
        write_private(path, gz_report)
    }

    pub fn take(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn clear(path: &Path) -> anyhow::Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn exists(path: &Path) -> bool {
        path.is_file()
    }
}

pub fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("securing {}", dir.display()))?;
    }
    Ok(())
}

fn write_private(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let Some(parent) = path.parent() else {
        bail!("bad path {}", path.display())
    };
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(dir: &Path) -> State {
        State {
            dir: dir.to_owned(),
            identity: Identity {
                agent_id: Uuid::nil(),
                agent_endpoint: "https://patch.example.com:8443".into(),
                server_url: "https://patch.example.com".into(),
                config: AgentConfig::default(),
            },
            key_pem: "KEY".into(),
            cert_pem: "CERT".into(),
            ca_pem: "CA".into(),
        }
    }

    #[test]
    fn save_and_load_round_trip_with_private_modes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("state");
        let st = sample(&dir);
        st.save().expect("save");
        assert!(State::exists(&dir));
        let back = State::load(&dir).expect("load");
        assert_eq!(back.key_pem, "KEY");
        assert_eq!(back.identity.agent_endpoint, st.identity.agent_endpoint);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&dir.join(KEY)), 0o600);
            assert_eq!(mode(&dir.join(IDENTITY)), 0o600);
        }
    }

    #[test]
    fn spool_keeps_latest_only() {
        let tmp = tempfile::tempdir().expect("tmp");
        let p = tmp.path().join(SPOOL);
        assert!(spool::take(&p).expect("take").is_none());
        spool::store(&p, b"one").expect("store");
        spool::store(&p, b"two").expect("store");
        assert_eq!(spool::take(&p).expect("take").as_deref(), Some(&b"two"[..]));
        spool::clear(&p).expect("clear");
        assert!(!spool::exists(&p));
    }
}
