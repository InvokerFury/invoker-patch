//! Typed, signed agent jobs and their results.
//!
//! There is no free-form command: an agent can only be asked for one of the
//! [`Operation`]s below, every package or advisory argument is validated by
//! type, and each job is signed by the server's job key, addressed to one
//! agent and valid for a limited time.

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
            // APT reads a trailing `-` as "remove this package".
            && !s.ends_with('-')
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
    Packages {
        names: Vec<PackageName>,
    },
    Advisories {
        ids: Vec<AdvisoryId>,
    },
    /// The installed kernel packages.
    Kernel,
    /// Install packages that may not be present yet (exact names).
    Install {
        names: Vec<PackageName>,
    },
    /// Remove installed packages. The agent refuses to remove packages the
    /// host needs to boot, be managed or be reached.
    Remove {
        names: Vec<PackageName>,
    },
}

/// The complete set of things an agent can be asked to do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Operation {
    CollectInventory,
    RefreshMetadata,
    /// Simulate the transaction and report it as a [`Plan`]. Changes nothing
    /// on the host except package-manager metadata caches.
    DryRun {
        selection: PackageSelection,
    },
    /// Apply updates. The agent simulates again first and refuses when the
    /// transaction differs from the approved plan (`expected_plan`), or when
    /// it would remove packages and `allow_removals` is false.
    Apply {
        selection: PackageSelection,
        /// Digest of the approved [`Plan`].
        expected_plan: String,
        #[serde(default)]
        allow_removals: bool,
        /// Run before anything changes, to know afterwards what the update
        /// broke. Left out when empty: older agents would see a wrong
        /// signature.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        health_checks: Vec<crate::health::HealthCheck>,
    },
    /// Requires a separate reboot authorization on the server.
    Reboot {
        delay_secs: u32,
    },
    /// Replace the agent binary with a release signed by an operator-held
    /// release key (see [`crate::release`]). The agent downloads the binary
    /// from the server and refuses it unless the signature verifies with a
    /// key from its local configuration, the hash and size match, and the
    /// version is newer than its own.
    UpdateAgent {
        release_id: Uuid,
        release: crate::release::SignedRelease,
    },
    /// Check the host against a CIS profile with the OpenSCAP content that
    /// is installed on it. Changes nothing.
    BenchmarkScan {
        profile: crate::benchmark::BenchmarkProfile,
    },
    /// Restart those of the named services that still use files an update
    /// replaced. The agent checks that itself and skips the others.
    RestartServices {
        services: Vec<crate::services::ServiceName>,
    },
    /// Check services and ports after patching. Changes nothing.
    CheckHealth {
        checks: Vec<crate::health::HealthCheck>,
    },
    /// Carry out the steps of a runbook in order.
    RunSteps {
        steps: Vec<crate::runbook::Step>,
    },
}

impl Operation {
    /// Stable name, as stored in the server's job queue.
    pub fn kind(&self) -> &'static str {
        match self {
            Operation::CollectInventory => "collect_inventory",
            Operation::RefreshMetadata => "refresh_metadata",
            Operation::DryRun { .. } => "dry_run",
            Operation::Apply { .. } => "apply",
            Operation::Reboot { .. } => "reboot",
            Operation::UpdateAgent { .. } => "update_agent",
            Operation::BenchmarkScan { .. } => "benchmark_scan",
            Operation::RestartServices { .. } => "restart_services",
            Operation::CheckHealth { .. } => "check_health",
            Operation::RunSteps { .. } => "run_steps",
        }
    }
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

/// What a package transaction does to one package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Install,
    Upgrade,
    Downgrade,
    Reinstall,
    Remove,
}

impl ChangeAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeAction::Install => "install",
            ChangeAction::Upgrade => "upgrade",
            ChangeAction::Downgrade => "downgrade",
            ChangeAction::Reinstall => "reinstall",
            ChangeAction::Remove => "remove",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PackageChange {
    pub action: ChangeAction,
    pub name: String,
    pub arch: String,
    /// Installed build before the change (none for installs).
    pub from: Option<String>,
    /// Build after the change (none for removals).
    pub to: Option<String>,
}

/// A simulated transaction. The digest identifies it exactly, so an approval
/// covers this set of changes and nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub changes: Vec<PackageChange>,
    pub digest: String,
}

impl Plan {
    pub fn new(mut changes: Vec<PackageChange>) -> Self {
        changes.sort();
        changes.dedup();
        let digest = plan_digest(&changes);
        Self { changes, digest }
    }

    pub fn removals(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.action == ChangeAction::Remove)
            .count()
    }
}

/// SHA-256 over one line per change (`action name arch to`), sorted, so the
/// same transaction always has the same digest. `from` is left out: it is
/// the host's state, already covered by the inventory.
pub fn plan_digest(changes: &[PackageChange]) -> String {
    use sha2::{Digest, Sha256};
    let mut lines: Vec<String> = changes
        .iter()
        .map(|c| {
            format!(
                "{} {} {} {}",
                c.action.as_str(),
                c.name,
                c.arch,
                c.to.as_deref().unwrap_or("-")
            )
        })
        .collect();
    lines.sort();
    let mut h = Sha256::new();
    for l in &lines {
        h.update(l.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobOutcome {
    /// The operation completed. For `Apply` this says only that the package
    /// manager succeeded; the server verifies the result separately.
    Succeeded,
    /// The operation ran and failed.
    Failed,
    /// The agent refused before changing anything (bad signature, replay,
    /// expired, removals not allowed, too little disk space, …).
    Rejected,
    /// `Apply` refused because the fresh simulation differs from the plan.
    PlanChanged,
}

impl JobOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            JobOutcome::Succeeded => "succeeded",
            JobOutcome::Failed => "failed",
            JobOutcome::Rejected => "rejected",
            JobOutcome::PlanChanged => "plan_changed",
        }
    }
}

/// Most output kept from a package manager run (the tail is kept).
pub const MAX_OUTPUT: usize = 64 * 1024;
/// Most changes in one plan or transaction.
pub const MAX_CHANGES: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobResult {
    pub job_id: Uuid,
    pub outcome: JobOutcome,
    pub started_at: i64,
    pub finished_at: i64,
    pub exit_code: Option<i32>,
    /// The simulated transaction (`DryRun`, and `Apply` when the plan changed).
    pub plan: Option<Plan>,
    /// What actually changed, from the package database before and after.
    #[serde(default)]
    pub transaction: Vec<PackageChange>,
    pub reboot_required: bool,
    /// Tail of the package manager's output, control characters removed.
    #[serde(default)]
    pub output: String,
    pub error: Option<String>,
    /// What a `BenchmarkScan` found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<crate::benchmark::ScanReport>,
    /// What `RestartServices` did, one entry per named service.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restarts: Vec<crate::services::ServiceRestart>,
    /// The checks of `CheckHealth`, or those before an `Apply`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health: Vec<crate::health::HealthResult>,
    /// What the steps of `RunSteps` found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<crate::runbook::StepResult>,
}

impl JobResult {
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_output("output", &self.output, MAX_OUTPUT)?;
        if let Some(e) = &self.error {
            crate::check_text("error", e, 4096)?;
        }
        if let Some(s) = &self.scan {
            s.validate()?;
        }
        if self.restarts.len() > crate::services::MAX_RESTARTS {
            return Err(invalid("restarts", "too many"));
        }
        for r in &self.restarts {
            r.validate()?;
        }
        if self.health.len() > crate::health::MAX_CHECKS {
            return Err(invalid("health", "too many"));
        }
        for h in &self.health {
            h.validate()?;
        }
        if self.steps.len() > crate::runbook::MAX_STEPS {
            return Err(invalid("steps", "too many"));
        }
        for s in &self.steps {
            s.validate()?;
        }
        if self.finished_at < self.started_at {
            return Err(invalid("finished_at", "before started_at"));
        }
        let plan_changes = self.plan.as_ref().map_or(&[][..], |p| &p.changes[..]);
        if plan_changes.len() > MAX_CHANGES || self.transaction.len() > MAX_CHANGES {
            return Err(invalid("changes", "too many"));
        }
        for c in plan_changes.iter().chain(&self.transaction) {
            crate::check_text("change.name", &c.name, 200)?;
            crate::check_text("change.arch", &c.arch, 32)?;
            for v in [&c.from, &c.to].into_iter().flatten() {
                crate::check_text("change.version", v, 200)?;
            }
        }
        if let Some(p) = &self.plan
            && p.digest != plan_digest(&p.changes)
        {
            return Err(invalid("plan.digest", "does not match the changes"));
        }
        Ok(())
    }
}

/// Output that went through [`tail`] with the same limit.
pub(crate) fn check_output(
    field: &'static str,
    text: &str,
    max: usize,
) -> Result<(), ValidationError> {
    if text.len() > max + 1024 {
        return Err(invalid(field, "too long"));
    }
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(field, "contains control characters"));
    }
    Ok(())
}

/// Keep the last `MAX_OUTPUT` bytes of text.
pub fn output_tail(text: &str) -> String {
    tail(text, MAX_OUTPUT)
}

/// Keep the last `max` bytes of text, on a character boundary, with control
/// characters other than newline and tab removed.
pub fn tail(text: &str, max: usize) -> String {
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    if clean.len() <= max {
        return clean;
    }
    let mut start = clean.len() - max;
    while !clean.is_char_boundary(start) {
        start += 1;
    }
    format!("[… earlier output truncated]\n{}", &clean[start..])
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
            expected_plan: String::new(),
            allow_removals: true,
            health_checks: vec![],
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

    fn change(action: ChangeAction, name: &str, to: Option<&str>) -> PackageChange {
        PackageChange {
            action,
            name: name.into(),
            arch: "x86_64".into(),
            from: Some("1".into()),
            to: to.map(Into::into),
        }
    }

    #[test]
    fn plan_digest_is_order_independent_and_detects_changes() {
        let a = change(ChangeAction::Upgrade, "openssl", Some("3.0.7-28.el9"));
        let b = change(ChangeAction::Install, "kernel-core", Some("5.14.0-503.el9"));
        let p1 = Plan::new(vec![a.clone(), b.clone()]);
        let p2 = Plan::new(vec![b.clone(), a.clone(), a.clone()]);
        assert_eq!(p1, p2);
        assert_eq!(p1.digest.len(), 64);
        let other = Plan::new(vec![
            a.clone(),
            change(ChangeAction::Install, "kernel-core", Some("5.14.0-504.el9")),
        ]);
        assert_ne!(p1.digest, other.digest);
        let removal = Plan::new(vec![a, change(ChangeAction::Remove, "foo", None)]);
        assert_eq!(removal.removals(), 1);
        assert_eq!(Plan::new(vec![]).digest, plan_digest(&[]));
    }

    #[test]
    fn job_results_are_validated() {
        let ok = JobResult {
            job_id: Uuid::nil(),
            outcome: JobOutcome::Succeeded,
            started_at: 10,
            finished_at: 20,
            exit_code: Some(0),
            plan: Some(Plan::new(vec![change(
                ChangeAction::Upgrade,
                "bash",
                Some("5.2"),
            )])),
            transaction: vec![],
            reboot_required: false,
            output: "line\n\tindented".into(),
            error: None,
            scan: None,
            restarts: vec![],
            health: vec![],
            steps: vec![],
        };
        assert_eq!(ok.validate(), Ok(()));
        let mut bad = ok.clone();
        bad.plan.as_mut().expect("plan").digest = "0".repeat(64);
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.output = "\u{1b}[31mred".into();
        assert!(bad.validate().is_err());
        let mut bad = ok;
        bad.finished_at = 0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn output_tail_keeps_the_end() {
        let long = "x".repeat(MAX_OUTPUT) + "\u{1b}END";
        let t = output_tail(&long);
        assert!(t.starts_with("[… earlier output truncated]"));
        assert!(t.ends_with("END"));
        assert!(!t.contains('\u{1b}'));
        assert_eq!(output_tail("a\r\nb"), "a\nb");
    }

    #[test]
    fn operations_have_no_free_form_command() {
        let json = r#"{"op":"shell","command":"rm -rf /"}"#;
        assert!(serde_json::from_str::<Operation>(json).is_err());
    }
}
