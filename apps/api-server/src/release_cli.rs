//! Offline release signing (`invoker-api agent-release ...`).
//!
//! Run these on a machine that holds the release key, not on the server.
//! The key file holds the base64 Ed25519 seed and is created with mode 0600.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use invoker_agent_protocol::release::{self, ReleaseManifest, SigningKey};

/// Create a new release key file; returns the public key (base64).
pub fn keygen(out: &Path) -> anyhow::Result<String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| anyhow::anyhow!("system RNG unavailable"))?;
    let key = SigningKey::from_bytes(&seed);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .with_context(|| format!("creating {} (it must not exist yet)", out.display()))?;
    writeln!(f, "{}", STANDARD.encode(seed))?;
    f.sync_all()?;
    Ok(STANDARD.encode(key.verifying_key().as_bytes()))
}

pub fn load_key(path: &Path) -> anyhow::Result<SigningKey> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        bail!(
            "{} is readable by other users; chmod 600 it first",
            path.display()
        );
    }
    let text = std::fs::read_to_string(path)?;
    let raw = STANDARD
        .decode(text.trim())
        .context("key file is not base64")?;
    let seed: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("key file must hold a 32-byte seed"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The release target an agent binary was built for, from its ELF header.
pub fn binary_target(binary: &[u8]) -> anyhow::Result<&'static str> {
    // 64-bit little-endian ELF; `e_machine` is at offset 18.
    if binary.len() < 20 || !binary.starts_with(b"\x7fELF\x02\x01") {
        bail!("not a 64-bit Linux (ELF) binary");
    }
    match u16::from_le_bytes([binary[18], binary[19]]) {
        62 => Ok("x86_64-linux"),
        183 => Ok("aarch64-linux"),
        other => bail!("unsupported processor type {other} in the ELF header"),
    }
}

/// Sign `binary` and return the upload body for `POST /api/v1/agent-releases`.
pub fn sign(
    key: &SigningKey,
    binary: &[u8],
    version: &str,
    target: &str,
    now: i64,
) -> anyhow::Result<serde_json::Value> {
    let manifest = ReleaseManifest {
        version: version.to_owned(),
        target: target.to_owned(),
        sha256: release::sha256_hex(binary),
        size: binary.len() as u64,
        signed_at: now,
    };
    let signed = release::sign(manifest, key).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(serde_json::json!({
        "release": signed,
        "binary_base64": STANDARD.encode(binary),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_comes_from_the_elf_header() {
        let elf = |machine: u16| {
            let mut b = b"\x7fELF\x02\x01\x01".to_vec();
            b.resize(18, 0);
            b.extend(machine.to_le_bytes());
            b
        };
        assert_eq!(binary_target(&elf(62)).expect("x86"), "x86_64-linux");
        assert_eq!(binary_target(&elf(183)).expect("arm"), "aarch64-linux");
        assert!(binary_target(&elf(243)).is_err());
        assert!(binary_target(b"#!/bin/sh\n").is_err());
        assert!(binary_target(b"").is_err());
    }

    #[test]
    fn keygen_sign_and_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("release.key");
        let public = keygen(&path).expect("keygen");
        assert!(keygen(&path).is_err(), "must not overwrite a key");
        let key = load_key(&path).expect("load");
        let body = sign(&key, b"binary", "1.2.3", "x86_64-linux", 0).expect("sign");
        let signed: release::SignedRelease =
            serde_json::from_value(body["release"].clone()).expect("signed");
        let trusted = [release::parse_key(&public).expect("public")];
        assert!(signed.verify(&trusted).is_ok());
        assert!(sign(&key, b"binary", "1.2", "x86_64-linux", 0).is_err());

        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(load_key(&path).is_err(), "world-readable key refused");
    }
}
