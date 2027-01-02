//! Signed self-update with automatic rollback.
//!
//! 1. The agent service receives a signed `UpdateAgent` job, downloads the
//!    binary over mTLS into its state directory and verifies it against the
//!    release keys in the local `agent.toml` (signature, target, newer
//!    version, size, SHA-256).
//! 2. The privileged exec unit verifies everything again, runs the new
//!    binary's `--version` as a smoke test, keeps the running binary as
//!    `<binary>.previous`, swaps the new one in with an atomic rename,
//!    writes a marker and restarts the agent service.
//! 3. The new agent is on probation until its first accepted heartbeat,
//!    which completes the job. If that does not happen within
//!    [`PROBATION`], or the service keeps crashing (systemd start limit ->
//!    `OnFailure=`), `invoker-agent-rollback.service` runs the previous
//!    binary's `rollback` command, which restores it and restarts the
//!    service; the job then reports failure with the reason.
//!
//! Nothing here takes a path, URL or command from the server: the download
//! path is derived from the release id, files live under fixed paths, and
//! only literal `systemctl` arguments are used.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use ed25519_dalek::VerifyingKey;
use invoker_agent_protocol::release::{self, MAX_BINARY_BYTES, SignedRelease};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::AgentConfigFile;

/// How long a freshly installed agent may take to reach the server.
pub const PROBATION: Duration = Duration::from_secs(600);

pub const RUNNING_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerState {
    /// New binary installed; waiting for its first accepted heartbeat.
    Installed,
    /// Probation failed; the rollback unit was asked to restore the old one.
    RollbackRequested,
    /// The previous binary is back in place.
    RolledBack,
}

/// State of an update across restarts (`<state_dir>/update.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub job_id: Uuid,
    pub from_version: String,
    pub to_version: String,
    pub installed_at: i64,
    pub state: MarkerState,
    #[serde(default)]
    pub reason: Option<String>,
    /// The server answered the new version, though it takes this machine for
    /// a copy of another. The old version would not be told.
    #[serde(default)]
    pub reached_server: bool,
}

fn marker_path(state_dir: &Path) -> PathBuf {
    state_dir.join("update.json")
}

fn staging_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("updates")
}

fn staged_path(state_dir: &Path, release_id: Uuid) -> PathBuf {
    staging_dir(state_dir).join(format!("{release_id}.bin"))
}

pub fn previous_path(binary: &Path) -> PathBuf {
    let mut s = binary.as_os_str().to_owned();
    s.push(".previous");
    PathBuf::from(s)
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    let dir = path.parent().context("path has no parent directory")?;
    let name = path
        .file_name()
        .context("path has no file name")?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

impl Marker {
    pub fn load(state_dir: &Path) -> Option<Marker> {
        let text = std::fs::read_to_string(marker_path(state_dir)).ok()?;
        match serde_json::from_str(&text) {
            Ok(m) => Some(m),
            Err(e) => {
                tracing::warn!(error = %e, "ignoring unreadable update marker");
                None
            }
        }
    }

    pub fn save(&self, state_dir: &Path) -> anyhow::Result<()> {
        write_atomic(&marker_path(state_dir), &serde_json::to_vec(self)?, 0o600)
    }

    pub fn clear(state_dir: &Path) {
        let _ = std::fs::remove_file(marker_path(state_dir));
        if let Ok(entries) = std::fs::read_dir(staging_dir(state_dir)) {
            for e in entries.filter_map(|e| e.ok()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    pub fn probation_over(&self, now: i64) -> bool {
        !self.reached_server && now > self.installed_at + PROBATION.as_secs() as i64
    }
}

/// Release keys from the local configuration.
pub fn trusted_keys(cfg: &AgentConfigFile) -> anyhow::Result<Vec<VerifyingKey>> {
    cfg.release_keys
        .iter()
        .map(|k| release::parse_key(k).map_err(|e| anyhow::anyhow!("release_keys: {e}")))
        .collect()
}

/// Verify a release offered in a job against this agent (no binary yet).
pub fn verify_offer(cfg: &AgentConfigFile, signed: &SignedRelease) -> Result<(), String> {
    let keys = trusted_keys(cfg).map_err(|e| format!("{e:#}"))?;
    signed
        .verify_for_install(&keys, RUNNING_VERSION, &release::current_target())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Store a downloaded binary after checking it against the manifest.
pub fn stage(
    state_dir: &Path,
    release_id: Uuid,
    signed: &SignedRelease,
    binary: &[u8],
) -> Result<PathBuf, String> {
    signed
        .manifest
        .check_binary(binary)
        .map_err(|e| e.to_string())?;
    let dir = staging_dir(state_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let path = staged_path(state_dir, release_id);
    write_atomic(&path, binary, 0o600).map_err(|e| format!("{e:#}"))?;
    Ok(path)
}

/// Exec-unit side: verify again, smoke-test, swap the binary, write the
/// marker. The caller restarts the agent service afterwards.
pub async fn install(
    cfg: &AgentConfigFile,
    state_dir: &Path,
    job_id: Uuid,
    release_id: Uuid,
    signed: &SignedRelease,
    now: i64,
) -> anyhow::Result<Marker> {
    let keys = trusted_keys(cfg)?;
    let manifest = signed
        .verify_for_install(&keys, RUNNING_VERSION, &release::current_target())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let staged = staged_path(state_dir, release_id);
    let meta = std::fs::metadata(&staged).context("downloaded binary missing")?;
    if meta.len() > MAX_BINARY_BYTES {
        bail!("downloaded binary too large");
    }
    let binary = std::fs::read(&staged).context("reading downloaded binary")?;
    manifest
        .check_binary(&binary)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let target = &cfg.binary_path;
    let dir = target
        .parent()
        .context("binary_path has no parent directory")?;
    let candidate = dir.join(format!(".invoker-agent.candidate-{job_id}"));
    let _ = std::fs::remove_file(&candidate);
    write_atomic(&candidate, &binary, 0o755)?;
    let smoke = smoke_test(&candidate, &manifest.version).await;
    if let Err(e) = smoke {
        let _ = std::fs::remove_file(&candidate);
        return Err(e.context("new binary failed its smoke test; nothing was changed"));
    }

    // Keep the running binary for rollback, then swap atomically.
    let current = std::fs::read(target)
        .with_context(|| format!("reading the running binary {}", target.display()))?;
    write_atomic(&previous_path(target), &current, 0o755)?;
    let marker = Marker {
        job_id,
        from_version: RUNNING_VERSION.to_owned(),
        to_version: manifest.version.clone(),
        installed_at: now,
        state: MarkerState::Installed,
        reason: None,
        reached_server: false,
    };
    // The marker goes first: if we die between the two steps, the old
    // binary starts, sees a marker for another version and reports failure.
    marker.save(state_dir)?;
    std::fs::rename(&candidate, target)
        .with_context(|| format!("replacing {}", target.display()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(marker)
}

/// `<binary> --version` must print `invoker-agent <version>`.
async fn smoke_test(binary: &Path, version: &str) -> anyhow::Result<()> {
    let child = tokio::process::Command::new(binary)
        .arg("--version")
        .env_clear()
        .env("PATH", crate::exec::SEARCH_PATH)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("starting the new binary")?;
    let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .context("new binary did not answer --version within 15s")??;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || stdout.trim() != format!("invoker-agent {version}") {
        bail!(
            "new binary reported {:?} (exit {:?}), expected invoker-agent {version}",
            stdout.trim(),
            out.status.code()
        );
    }
    Ok(())
}

/// Rollback-unit side: restore `<binary>.previous` if an update is pending.
/// Returns whether anything was restored.
pub fn rollback(cfg: &AgentConfigFile, now: i64) -> anyhow::Result<bool> {
    let Some(mut marker) = Marker::load(&cfg.state_dir) else {
        tracing::info!("no update in progress; nothing to roll back");
        return Ok(false);
    };
    if marker.state == MarkerState::RolledBack {
        return Ok(false);
    }
    let previous = previous_path(&cfg.binary_path);
    let bytes =
        std::fs::read(&previous).with_context(|| format!("reading {}", previous.display()))?;
    write_atomic(&cfg.binary_path, &bytes, 0o755)?;
    let reason = match marker.state {
        MarkerState::RollbackRequested => marker
            .reason
            .take()
            .unwrap_or_else(|| "new agent did not reach the server".into()),
        _ => "new agent kept failing to start (systemd start limit reached)".into(),
    };
    tracing::warn!(from = %marker.to_version, to = %marker.from_version, %reason, "rolled back agent binary");
    marker.state = MarkerState::RolledBack;
    marker.reason = Some(format!("rolled back to {}: {reason}", marker.from_version));
    marker.installed_at = marker.installed_at.min(now);
    marker.save(&cfg.state_dir)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use invoker_agent_protocol::release::{ReleaseManifest, sha256_hex};

    fn cfg(dir: &Path, key: &SigningKey) -> AgentConfigFile {
        use base64::Engine;
        AgentConfigFile {
            state_dir: dir.join("state"),
            release_keys: vec![
                base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()),
            ],
            binary_path: dir.join("bin/invoker-agent"),
            ..Default::default()
        }
    }

    fn script(version: &str) -> Vec<u8> {
        format!("#!/bin/sh\necho invoker-agent {version}\n").into_bytes()
    }

    fn signed(bin: &[u8], version: &str, key: &SigningKey) -> SignedRelease {
        release::sign(
            ReleaseManifest {
                version: version.into(),
                target: release::current_target(),
                sha256: sha256_hex(bin),
                size: bin.len() as u64,
                signed_at: 0,
            },
            key,
        )
        .expect("test step")
    }

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("invoker-update-{}", Uuid::new_v4()));
        std::fs::create_dir_all(d.join("bin")).expect("test step");
        std::fs::create_dir_all(d.join("state")).expect("test step");
        d
    }

    #[tokio::test]
    async fn install_swaps_binary_and_rollback_restores_it() {
        let d = tempdir();
        let key = SigningKey::from_bytes(&[7; 32]);
        let c = cfg(&d, &key);
        std::fs::write(&c.binary_path, b"old binary").expect("test step");
        let bin = script("99.0.0");
        let rel = signed(&bin, "99.0.0", &key);
        let rid = Uuid::new_v4();
        verify_offer(&c, &rel).expect("test step");
        stage(&c.state_dir, rid, &rel, &bin).expect("test step");
        let job = Uuid::new_v4();
        let m = install(&c, &c.state_dir, job, rid, &rel, 100)
            .await
            .expect("test step");
        assert_eq!(m.to_version, "99.0.0");
        assert_eq!(std::fs::read(&c.binary_path).expect("test step"), bin);
        assert_eq!(
            std::fs::read(previous_path(&c.binary_path)).expect("test step"),
            b"old binary"
        );
        assert_eq!(
            Marker::load(&c.state_dir).expect("test step").state,
            MarkerState::Installed
        );
        assert!(!m.probation_over(100 + 599));
        assert!(m.probation_over(100 + 601));
        let mut answered = m.clone();
        answered.reached_server = true;
        assert!(!answered.probation_over(100 + 601));

        assert!(rollback(&c, 200).expect("test step"));
        assert_eq!(
            std::fs::read(&c.binary_path).expect("test step"),
            b"old binary"
        );
        let m = Marker::load(&c.state_dir).expect("test step");
        assert_eq!(m.state, MarkerState::RolledBack);
        assert!(m.reason.expect("test step").contains("start limit"));
        // A second run is a no-op.
        assert!(!rollback(&c, 300).expect("test step"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn untrusted_tampered_or_broken_releases_change_nothing() {
        let d = tempdir();
        let key = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let c = cfg(&d, &key);
        std::fs::write(&c.binary_path, b"old binary").expect("test step");
        let bin = script("99.0.0");

        // Signed by a key the agent does not trust.
        let rel = signed(&bin, "99.0.0", &other);
        assert!(
            verify_offer(&c, &rel)
                .expect_err("should fail")
                .contains("signature")
        );

        // No keys configured: self-update disabled.
        let mut none = c.clone();
        none.release_keys.clear();
        let rel = signed(&bin, "99.0.0", &key);
        assert!(
            verify_offer(&none, &rel)
                .expect_err("should fail")
                .contains("disabled")
        );

        // Downgrade / same version.
        let rel_old = signed(&bin, "0.0.1", &key);
        assert!(
            verify_offer(&c, &rel_old)
                .expect_err("should fail")
                .contains("not newer")
        );

        // Binary swapped after signing.
        let rid = Uuid::new_v4();
        assert!(stage(&c.state_dir, rid, &rel, b"evil").is_err());
        std::fs::create_dir_all(staging_dir(&c.state_dir)).expect("test step");
        std::fs::write(staged_path(&c.state_dir, rid), script("66.6.6")).expect("test step");
        assert!(
            install(&c, &c.state_dir, Uuid::new_v4(), rid, &rel, 0)
                .await
                .is_err()
        );

        // Signed and matching, but the binary reports another version.
        let liar = script("1.0.0");
        let rel = signed(&liar, "99.0.0", &key);
        let rid = Uuid::new_v4();
        stage(&c.state_dir, rid, &rel, &liar).expect("test step");
        let err = install(&c, &c.state_dir, Uuid::new_v4(), rid, &rel, 0)
            .await
            .expect_err("should fail");
        assert!(format!("{err:#}").contains("smoke test"), "{err:#}");

        assert_eq!(
            std::fs::read(&c.binary_path).expect("test step"),
            b"old binary"
        );
        assert!(!previous_path(&c.binary_path).exists());
        assert!(Marker::load(&c.state_dir).is_none());
        let _ = std::fs::remove_dir_all(d);
    }
}
