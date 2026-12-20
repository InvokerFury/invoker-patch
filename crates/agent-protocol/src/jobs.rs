//! Typed, signed agent jobs. Execution arrives in Sprint 6; the types and
//! signature checks are defined now so the protocol is fixed early.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ValidationError, invalid};

/// A package name safe to pass as a single argv element to dnf/yum/apt.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageName(String);

impl PackageName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PackageName {
    type Error = ValidationError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let ok = !s.is_empty()
            && s.len() <= 200
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'_' | b'-' | b':')
            });
        if ok {
            Ok(Self(s))
        } else {
            Err(invalid("package_name", "not a valid package name"))
        }
    }
}

impl From<PackageName> for String {
    fn from(p: PackageName) -> String {
        p.0
    }
}

/// A vendor advisory id: RHSA/RHBA/RHEA, ALSA, RLSA, ELSA, USN, DSA, DLA.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AdvisoryId(String);

impl AdvisoryId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AdvisoryId {
    type Error = ValidationError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        let ok = s.len() <= 32
            && match s.split_once('-') {
                Some((
                    "RHSA" | "RHBA" | "RHEA" | "ALSA" | "ALBA" | "RLSA" | "RLBA" | "ELSA" | "ELBA",
                    rest,
                )) => rest
                    .split_once(':')
                    .is_some_and(|(y, n)| y.len() == 4 && digits(y) && digits(n)),
                Some(("USN" | "DSA" | "DLA", rest)) => rest
                    .split_once('-')
                    .is_some_and(|(n, r)| digits(n) && digits(r)),
                _ => false,
            };
        if ok {
            Ok(Self(s))
        } else {
            Err(invalid("advisory_id", "not a recognised advisory id"))
        }
    }
}

impl From<AdvisoryId> for String {
    fn from(a: AdvisoryId) -> String {
        a.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageSelection {
    All,
    SecurityOnly,
    Packages { names: Vec<PackageName> },
    Advisories { ids: Vec<AdvisoryId> },
}

/// The complete set of things an agent can be asked to do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Operation {
    CollectInventory,
    RefreshMetadata,
    DryRun {
        selection: PackageSelection,
    },
    Apply {
        selection: PackageSelection,
    },
    /// Requires a separate reboot authorization on the server.
    Reboot {
        delay_secs: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub operation: Operation,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedJob {
    pub job: Job,
    /// Base64 Ed25519 signature over the canonical JSON of `job`.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    #[error("signature invalid")]
    BadSignature,
    #[error("job addressed to another agent")]
    WrongAgent,
    #[error("job expired or not yet valid")]
    Expired,
    #[error("serialization failed")]
    Encoding,
}

fn canonical(job: &Job) -> Result<Vec<u8>, JobError> {
    // serde_json emits struct fields in declaration order: deterministic.
    serde_json::to_vec(job).map_err(|_| JobError::Encoding)
}

pub fn sign(job: Job, key: &SigningKey) -> Result<SignedJob, JobError> {
    let sig = key.sign(&canonical(&job)?);
    Ok(SignedJob {
        job,
        signature: STANDARD.encode(sig.to_bytes()),
    })
}

/// Verify a job before execution: signature, addressee and validity window.
pub fn verify(
    signed: &SignedJob,
    key: &VerifyingKey,
    agent_id: Uuid,
    now: i64,
) -> Result<(), JobError> {
    let raw = STANDARD
        .decode(&signed.signature)
        .map_err(|_| JobError::BadSignature)?;
    let sig = Signature::from_slice(&raw).map_err(|_| JobError::BadSignature)?;
    key.verify(&canonical(&signed.job)?, &sig)
        .map_err(|_| JobError::BadSignature)?;
    if signed.job.agent_id != agent_id {
        return Err(JobError::WrongAgent);
    }
    if now < signed.job.issued_at - crate::replay::MAX_SKEW_SECS || now > signed.job.expires_at {
        return Err(JobError::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("rng");
        SigningKey::from_bytes(&seed)
    }

    #[test]
    fn package_names() {
        assert!(PackageName::try_from("openssl-libs".to_string()).is_ok());
        assert!(PackageName::try_from("libstdc++6".to_string()).is_ok());
        for bad in ["-y", "", "a b", "a;rm", "$(x)", "pkg\n", "*"] {
            assert!(PackageName::try_from(bad.to_string()).is_err(), "{bad:?}");
        }
        assert!(serde_json::from_str::<PackageName>("\"--reinstall\"").is_err());
    }

    #[test]
    fn advisory_ids() {
        for ok in [
            "RHSA-2024:1234",
            "ALSA-2023:7712",
            "USN-6543-1",
            "DSA-5555-1",
            "ELSA-2024:0001",
        ] {
            assert!(AdvisoryId::try_from(ok.to_string()).is_ok(), "{ok}");
        }
        for bad in ["RHSA-24:1", "USN-1", "CVE-2024-1234", "RHSA-2024:1;id"] {
            assert!(AdvisoryId::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn job_signature_round_trip_and_tampering() {
        let k = key();
        let agent = Uuid::new_v4();
        let job = Job {
            id: Uuid::new_v4(),
            agent_id: agent,
            operation: Operation::DryRun {
                selection: PackageSelection::SecurityOnly,
            },
            issued_at: 1000,
            expires_at: 2000,
        };
        let signed = sign(job, &k).expect("sign");
        let vk = k.verifying_key();
        assert_eq!(verify(&signed, &vk, agent, 1500), Ok(()));
        assert_eq!(
            verify(&signed, &vk, Uuid::new_v4(), 1500),
            Err(JobError::WrongAgent)
        );
        assert_eq!(verify(&signed, &vk, agent, 2001), Err(JobError::Expired));

        let mut tampered = signed.clone();
        tampered.job.operation = Operation::Apply {
            selection: PackageSelection::All,
        };
        assert_eq!(
            verify(&tampered, &vk, agent, 1500),
            Err(JobError::BadSignature)
        );
        assert_eq!(
            verify(&signed, &key().verifying_key(), agent, 1500),
            Err(JobError::BadSignature)
        );
    }

    #[test]
    fn operations_have_no_free_form_command() {
        let json = r#"{"op":"shell","command":"rm -rf /"}"#;
        assert!(serde_json::from_str::<Operation>(json).is_err());
    }
}
