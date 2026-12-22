//! Signed agent releases (self-update).
//!
//! A release is an agent binary plus a [`ReleaseManifest`] signed with an
//! Ed25519 **release key**. The release key is not the server's job key:
//! it is kept offline by the operator, and agents trust only the public
//! release keys written to their local `agent.toml` by the installer. A
//! compromised server can therefore queue an update job, but cannot make an
//! agent run a binary that the operator did not sign (ADR-0004).
//!
//! Agents verify the manifest signature, the binary's SHA-256 and size,
//! the target, and that the version is newer than the running one, both
//! when they download the binary and again in the privileged exec unit
//! that installs it.

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, Verifier};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ValidationError, invalid};

/// Largest agent binary the server accepts and agents download.
pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// What a release key signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    /// `MAJOR.MINOR.PATCH`.
    pub version: String,
    /// `<arch>-linux`, e.g. `x86_64-linux` (see [`current_target`]).
    pub target: String,
    /// Lower-case hex SHA-256 of the binary.
    pub sha256: String,
    pub size: u64,
    /// Unix time the release was signed.
    pub signed_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRelease {
    pub manifest: ReleaseManifest,
    /// Base64 Ed25519 signature over the canonical JSON of `manifest`.
    pub signature: String,
    /// [`key_id`] of the key that signed it, so operators can rotate keys.
    pub key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    #[error("no release keys are configured on this agent; self-update is disabled")]
    NoTrustedKeys,
    #[error("release signature does not match any trusted release key")]
    BadSignature,
    #[error("release is for {got}, this host is {expected}")]
    WrongTarget { expected: String, got: String },
    #[error("release {offered} is not newer than the running agent {running}")]
    NotNewer { running: String, offered: String },
    #[error("binary does not match the signed manifest: {0}")]
    BinaryMismatch(String),
    #[error(transparent)]
    Invalid(#[from] ValidationError),
}

/// The target string of the running build.
pub fn current_target() -> String {
    format!("{}-linux", std::env::consts::ARCH)
}

/// Parse `MAJOR.MINOR.PATCH` (no pre-release or build suffix).
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.');
    let parse = |s: Option<&str>| -> Option<u64> {
        let s = s?;
        if s.is_empty() || s.len() > 9 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if s.len() > 1 && s.starts_with('0') {
            return None;
        }
        s.parse().ok()
    };
    let r = (parse(it.next())?, parse(it.next())?, parse(it.next())?);
    it.next().is_none().then_some(r)
}

/// Short identifier of a public key: first 16 hex chars of its SHA-256.
pub fn key_id(key: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

/// Parse a base64 public release key.
pub fn parse_key(b64: &str) -> Result<VerifyingKey, ValidationError> {
    let raw = STANDARD
        .decode(b64.trim())
        .map_err(|_| invalid("release_key", "not base64"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| invalid("release_key", "must be 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| invalid("release_key", "not an Ed25519 key"))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

impl ReleaseManifest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if parse_version(&self.version).is_none() {
            return Err(invalid("version", "must be MAJOR.MINOR.PATCH"));
        }
        let arch_ok = self.target.strip_suffix("-linux").is_some_and(|a| {
            !a.is_empty()
                && a.len() <= 16
                && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        if !arch_ok {
            return Err(invalid("target", "must look like x86_64-linux"));
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("sha256", "must be 64 lower-case hex characters"));
        }
        if self.size == 0 || self.size > MAX_BINARY_BYTES {
            return Err(invalid("size", "out of range"));
        }
        Ok(())
    }

    fn canonical(&self) -> Vec<u8> {
        // Field order is fixed by the struct declaration.
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Whether `binary` is exactly the file this manifest describes.
    pub fn check_binary(&self, binary: &[u8]) -> Result<(), ReleaseError> {
        if binary.len() as u64 != self.size {
            return Err(ReleaseError::BinaryMismatch(format!(
                "size {} != {}",
                binary.len(),
                self.size
            )));
        }
        if sha256_hex(binary) != self.sha256 {
            return Err(ReleaseError::BinaryMismatch("sha256 differs".into()));
        }
        Ok(())
    }
}

pub fn sign(manifest: ReleaseManifest, key: &SigningKey) -> Result<SignedRelease, ReleaseError> {
    manifest.validate()?;
    let sig = key.sign(&manifest.canonical());
    Ok(SignedRelease {
        key_id: key_id(&key.verifying_key()),
        signature: STANDARD.encode(sig.to_bytes()),
        manifest,
    })
}

impl SignedRelease {
    /// Verify the manifest against trusted keys. Does not look at a binary.
    pub fn verify(&self, trusted: &[VerifyingKey]) -> Result<&ReleaseManifest, ReleaseError> {
        if trusted.is_empty() {
            return Err(ReleaseError::NoTrustedKeys);
        }
        self.manifest.validate()?;
        crate::check_text("key_id", &self.key_id, 64)?;
        let raw = STANDARD
            .decode(&self.signature)
            .map_err(|_| ReleaseError::BadSignature)?;
        let sig = Signature::from_slice(&raw).map_err(|_| ReleaseError::BadSignature)?;
        let msg = self.manifest.canonical();
        if trusted.iter().any(|k| k.verify(&msg, &sig).is_ok()) {
            Ok(&self.manifest)
        } else {
            Err(ReleaseError::BadSignature)
        }
    }

    /// Everything an agent checks before installing: signature, target,
    /// version strictly newer than `running`.
    pub fn verify_for_install(
        &self,
        trusted: &[VerifyingKey],
        running: &str,
        target: &str,
    ) -> Result<&ReleaseManifest, ReleaseError> {
        let m = self.verify(trusted)?;
        if m.target != target {
            return Err(ReleaseError::WrongTarget {
                expected: target.into(),
                got: m.target.clone(),
            });
        }
        let newer = match (parse_version(&m.version), parse_version(running)) {
            (Some(offered), Some(cur)) => offered > cur,
            _ => false,
        };
        if !newer {
            return Err(ReleaseError::NotNewer {
                running: running.into(),
                offered: m.version.clone(),
            });
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn manifest(binary: &[u8], version: &str) -> ReleaseManifest {
        ReleaseManifest {
            version: version.into(),
            target: "x86_64-linux".into(),
            sha256: sha256_hex(binary),
            size: binary.len() as u64,
            signed_at: 1_800_000_000,
        }
    }

    #[test]
    fn versions_parse_strictly() {
        assert_eq!(parse_version("1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.10.0"), Some((0, 10, 0)));
        for bad in [
            "1.2",
            "1.2.3.4",
            "1.02.3",
            "1.2.x",
            "",
            "1..3",
            "1.2.3-rc1",
            " 1.2.3",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert!(parse_version("0.10.0") > parse_version("0.9.9"));
    }

    #[test]
    fn signed_release_verifies_only_with_a_trusted_key() {
        let bin = b"agent-binary";
        let signed = sign(manifest(bin, "0.2.0"), &key(1)).expect("test step");
        let trusted = [key(1).verifying_key()];
        assert!(signed.verify(&trusted).is_ok());
        assert_eq!(signed.key_id, key_id(&key(1).verifying_key()));
        assert_eq!(
            signed.verify(&[key(2).verifying_key()]),
            Err(ReleaseError::BadSignature)
        );
        assert_eq!(signed.verify(&[]), Err(ReleaseError::NoTrustedKeys));
        // Rotation: any trusted key may have signed it.
        assert!(
            signed
                .verify(&[key(2).verifying_key(), key(1).verifying_key()])
                .is_ok()
        );
    }

    #[test]
    fn tampered_manifest_is_refused() {
        let bin = b"agent-binary";
        let trusted = [key(1).verifying_key()];
        let signed = sign(manifest(bin, "0.2.0"), &key(1)).expect("test step");
        let mut t = signed.clone();
        t.manifest.version = "9.0.0".into();
        assert_eq!(t.verify(&trusted), Err(ReleaseError::BadSignature));
        let mut t = signed.clone();
        t.manifest.sha256 = sha256_hex(b"evil");
        assert_eq!(t.verify(&trusted), Err(ReleaseError::BadSignature));
        let mut t = signed;
        t.signature = "AAAA".into();
        assert_eq!(t.verify(&trusted), Err(ReleaseError::BadSignature));
    }

    #[test]
    fn install_checks_target_version_and_binary() {
        let bin = b"agent-binary";
        let trusted = [key(1).verifying_key()];
        let signed = sign(manifest(bin, "0.2.0"), &key(1)).expect("test step");
        assert!(
            signed
                .verify_for_install(&trusted, "0.1.9", "x86_64-linux")
                .is_ok()
        );
        assert!(matches!(
            signed.verify_for_install(&trusted, "0.2.0", "x86_64-linux"),
            Err(ReleaseError::NotNewer { .. })
        ));
        assert!(matches!(
            signed.verify_for_install(&trusted, "0.3.0", "x86_64-linux"),
            Err(ReleaseError::NotNewer { .. })
        ));
        assert!(matches!(
            signed.verify_for_install(&trusted, "0.1.0", "aarch64-linux"),
            Err(ReleaseError::WrongTarget { .. })
        ));
        assert!(signed.manifest.check_binary(bin).is_ok());
        assert!(signed.manifest.check_binary(b"agent-binarY").is_err());
        assert!(signed.manifest.check_binary(b"short").is_err());
    }

    #[test]
    fn invalid_manifests_are_not_signed() {
        let mut m = manifest(b"x", "0.2.0");
        m.target = "x86_64-linux; rm -rf /".into();
        assert!(sign(m, &key(1)).is_err());
        let mut m = manifest(b"x", "0.2.0");
        m.size = MAX_BINARY_BYTES + 1;
        assert!(sign(m, &key(1)).is_err());
        let mut m = manifest(b"x", "0.2.0");
        m.sha256 = m.sha256.to_uppercase();
        assert!(sign(m, &key(1)).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let bin = b"agent-binary";
        let signed = sign(manifest(bin, "0.2.0"), &key(1)).expect("test step");
        let mut v = serde_json::to_value(&signed).expect("test step");
        v["manifest"]["url"] = "http://evil".into();
        assert!(serde_json::from_value::<SignedRelease>(v).is_err());
    }
}
