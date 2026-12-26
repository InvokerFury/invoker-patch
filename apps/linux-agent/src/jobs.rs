//! Signed job handling: verification, the replay guard, execution and the
//! durable hand-off of results.
//!
//! A job runs only when its Ed25519 signature verifies against the key the
//! agent pinned at enrollment, it is addressed to this agent, it is inside
//! its validity window, and its id has never been seen before. The id is
//! recorded *before* execution, so a crash during an apply can never make
//! the same job run twice.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use base64::Engine;
use invoker_agent_protocol::jobs::{self, JobOutcome, JobResult, Operation, SignedJob};
use uuid::Uuid;

use crate::collect::{self, system};
use crate::patch::{self, Host, Outcome};

const EXECUTED: &str = "executed-jobs.json";
const JOBS_DIR: &str = "jobs";
const PENDING_RESULT: &str = "job-result.json";
/// Ids are kept until well after their job expired, then dropped.
const KEEP_AFTER_EXPIRY_SECS: i64 = 7 * 86_400;

/// Decode the pinned job-signing key.
pub fn verifying_key(b64: &str) -> anyhow::Result<ed25519_dalek::VerifyingKey> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("job signing key is not base64")?;
    let bytes: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("job signing key has the wrong length"))?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).context("job signing key is invalid")
}

/// Job ids already accepted, with their expiry.
pub struct Executed {
    path: PathBuf,
    ids: BTreeMap<Uuid, i64>,
}

impl Executed {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(EXECUTED);
        let ids = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self { path, ids }
    }

    pub fn contains(&self, id: Uuid) -> bool {
        self.ids.contains_key(&id)
    }

    /// Record an id durably. Fails closed: if the record cannot be written
    /// the job must not run.
    pub fn record(&mut self, id: Uuid, expires_at: i64, now: i64) -> anyhow::Result<()> {
        self.ids
            .retain(|_, exp| *exp + KEEP_AFTER_EXPIRY_SECS > now);
        self.ids.insert(id, expires_at);
        write_private(&self.path, &serde_json::to_vec(&self.ids)?)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// A result waiting to be delivered survives restarts.
pub mod pending {
    use super::*;

    pub fn save(dir: &Path, r: &JobResult) -> anyhow::Result<()> {
        write_private(&dir.join(PENDING_RESULT), &serde_json::to_vec(r)?)
    }

    pub fn load(dir: &Path) -> Option<JobResult> {
        let text = std::fs::read_to_string(dir.join(PENDING_RESULT)).ok()?;
        serde_json::from_str(&text).ok()
    }

    pub fn clear(dir: &Path) {
        let _ = std::fs::remove_file(dir.join(PENDING_RESULT));
    }
}

/// How verified jobs are executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runner {
    /// In the agent process (containers, development, the local CLI).
    Inline,
    /// In a transient `invoker-agent-exec@<id>` systemd unit. The agent
    /// service itself stays sandboxed (read-only system, minimal
    /// capabilities); only the exec unit can change packages, and only for
    /// the one signed job named by its instance.
    Systemd,
}

impl Runner {
    pub fn from_env() -> Self {
        match std::env::var("INVOKER_AGENT_JOB_RUNNER").as_deref() {
            Ok("systemd") => Runner::Systemd,
            _ => Runner::Inline,
        }
    }
}

fn jobs_dir(dir: &Path) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let d = dir.join(JOBS_DIR);
    std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    Ok(d)
}

fn job_file(dir: &Path, id: Uuid) -> anyhow::Result<PathBuf> {
    Ok(jobs_dir(dir)?.join(format!("{id}.job.json")))
}

fn result_file(dir: &Path, id: Uuid) -> anyhow::Result<PathBuf> {
    Ok(jobs_dir(dir)?.join(format!("{id}.result.json")))
}

/// Execute a verified job (its id already recorded) and return its result.
pub async fn run(signed: SignedJob, dir: PathBuf, runner: Runner, timeout: Duration) -> JobResult {
    let id = signed.job.id;
    let started = crate::client::now_unix();
    match runner {
        Runner::Inline => {
            let out = execute(&signed.job.operation, timeout).await;
            let reboot = reboot_required_now(timeout).await;
            into_result(id, started, crate::client::now_unix(), out, reboot)
        }
        Runner::Systemd => match run_in_unit(&signed, &dir).await {
            Ok(r) => r,
            Err(e) => into_result(
                id,
                started,
                crate::client::now_unix(),
                Outcome {
                    outcome: Some(JobOutcome::Failed),
                    error: Some(format!("{e:#}")),
                    ..Default::default()
                },
                false,
            ),
        },
    }
}

/// Longest time the agent waits for an exec unit before reporting failure.
const UNIT_MAX_WAIT: Duration = Duration::from_secs(6 * 3600);

async fn run_in_unit(signed: &SignedJob, dir: &Path) -> anyhow::Result<JobResult> {
    let id = signed.job.id;
    write_private(&job_file(dir, id)?, &serde_json::to_vec(signed)?)?;
    let start = crate::exec::run_typed(
        "systemctl",
        &[
            crate::exec::Arg::Lit("start"),
            crate::exec::Arg::Lit("--no-block"),
            crate::exec::Arg::ExecUnit(id),
        ],
        &[],
        Some(Duration::from_secs(60)),
    )
    .await?;
    if start.status != 0 {
        anyhow::bail!(
            "systemctl start exited with {}: {}",
            start.status,
            start.stderr.trim()
        );
    }
    wait_for_unit(id, dir).await
}

/// Jobs handed to an exec unit whose result the agent has not collected
/// (the agent restarted while the unit ran).
pub fn handed_over(dir: &Path) -> Vec<Uuid> {
    let Ok(d) = jobs_dir(dir) else {
        return vec![];
    };
    let Ok(entries) = std::fs::read_dir(d) else {
        return vec![];
    };
    entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_suffix(".job.json")
                .and_then(|id| Uuid::parse_str(id).ok())
        })
        .collect()
}

/// How long systemd may give no usable answer about an exec unit. A patch
/// job can replace systemd or glibc, and `systemctl` then fails for a moment
/// while the job goes on.
const UNIT_MAX_SILENCE: Duration = Duration::from_secs(15 * 60);

/// What `systemctl is-active` says about an exec unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnitState {
    Running,
    Ended,
    /// No answer: this says nothing about the unit.
    Unknown,
}

fn unit_state(answer: &str) -> UnitState {
    match answer.trim() {
        "active" | "activating" | "reloading" | "deactivating" => UnitState::Running,
        "inactive" | "failed" => UnitState::Ended,
        _ => UnitState::Unknown,
    }
}

/// Wait for an exec unit's result file.
pub async fn wait_for_unit(id: Uuid, dir: &Path) -> anyhow::Result<JobResult> {
    let result_path = result_file(dir, id)?;
    let deadline = tokio::time::Instant::now() + UNIT_MAX_WAIT;
    let mut answered = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if let Ok(text) = std::fs::read_to_string(&result_path) {
            let r: JobResult = serde_json::from_str(&text).context("reading job result")?;
            let _ = std::fs::remove_file(&result_path);
            let _ = std::fs::remove_file(job_file(dir, id)?);
            return Ok(r);
        }
        let active = crate::exec::run_typed(
            "systemctl",
            &[
                crate::exec::Arg::Lit("is-active"),
                crate::exec::Arg::ExecUnit(id),
            ],
            &[],
            Some(Duration::from_secs(30)),
        )
        .await;
        let state = match &active {
            Ok(out) => unit_state(&out.stdout),
            Err(_) => UnitState::Unknown,
        };
        if state != UnitState::Unknown {
            answered = tokio::time::Instant::now();
        } else {
            let reason = match &active {
                Ok(out) => out.stderr.trim().to_owned(),
                Err(e) => format!("{e:#}"),
            };
            tracing::warn!(job = %id, reason, "systemd does not say if the job still runs; asking again");
        }
        // A self-update ends its unit without a result and restarts this
        // service; the restarted agent reports the outcome.
        let updating = crate::update::Marker::load(dir).is_some_and(|m| m.job_id == id);
        if !updating && state == UnitState::Ended && !result_path.exists() {
            anyhow::bail!(
                "exec unit ended without a result; check `journalctl -u invoker-agent-exec@{id}`"
            );
        }
        if answered.elapsed() > UNIT_MAX_SILENCE && !result_path.exists() {
            anyhow::bail!(
                "systemd did not say for {} minutes if the job still runs; check `journalctl -u invoker-agent-exec@{id}`",
                UNIT_MAX_SILENCE.as_secs() / 60
            );
        }
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!(
                "exec unit still running after {}h",
                UNIT_MAX_WAIT.as_secs() / 3600
            );
        }
    }
}

/// Entry point of the exec unit: verify the job again (the unit runs as a
/// separate process with more privileges), refuse a second start, execute,
/// and write the result for the agent.
pub async fn exec_unit(
    cfg: &crate::config::AgentConfigFile,
    dir: &Path,
    id: Uuid,
    key_b64: Option<&str>,
    agent_id: Uuid,
    timeout: Duration,
) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let text = std::fs::read_to_string(job_file(dir, id)?).context("job file missing")?;
    let signed: SignedJob = serde_json::from_str(&text).context("job file unreadable")?;
    if signed.job.id != id {
        anyhow::bail!("job file does not match unit instance");
    }
    let key = verifying_key(key_b64.context("no job signing key pinned")?)?;
    jobs::verify(&signed, &key, agent_id, crate::client::now_unix())
        .map_err(|e| anyhow::anyhow!("job verification failed: {e}"))?;
    // One start per job, even if the unit is started again by hand.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(jobs_dir(dir)?.join(format!("{id}.started")))
        .context("this job was already started once")?;
    let started = crate::client::now_unix();
    if let Operation::UpdateAgent {
        release_id,
        release,
    } = &signed.job.operation
    {
        return match crate::update::install(cfg, dir, id, *release_id, release, started).await {
            Ok(marker) => {
                // No result file: the restarted agent reports the outcome
                // once it has reached the server (or was rolled back).
                tracing::info!(from = %marker.from_version, to = %marker.to_version, "agent binary replaced; restarting the agent service");
                restart_agent_service().await
            }
            Err(e) => {
                let out = Outcome {
                    outcome: Some(JobOutcome::Failed),
                    error: Some(format!("{e:#}")),
                    ..Default::default()
                };
                let result = into_result(id, started, crate::client::now_unix(), out, false);
                write_private(&result_file(dir, id)?, &serde_json::to_vec(&result)?)
            }
        };
    }
    let out = execute(&signed.job.operation, timeout).await;
    let reboot = reboot_required_now(timeout).await;
    let result = into_result(id, started, crate::client::now_unix(), out, reboot);
    write_private(&result_file(dir, id)?, &serde_json::to_vec(&result)?)
}

/// `systemctl <verb> --no-block <unit>` with literal arguments only.
async fn systemctl_no_block(verb: &'static str, unit: &'static str) -> anyhow::Result<()> {
    let out = crate::exec::run_typed(
        "systemctl",
        &[
            crate::exec::Arg::Lit(verb),
            crate::exec::Arg::Lit("--no-block"),
            crate::exec::Arg::Lit(unit),
        ],
        &[],
        Some(Duration::from_secs(60)),
    )
    .await?;
    if out.status != 0 {
        anyhow::bail!(
            "systemctl {verb} {unit} exited with {}: {}",
            out.status,
            out.stderr.trim()
        );
    }
    Ok(())
}

pub async fn restart_agent_service() -> anyhow::Result<()> {
    systemctl_no_block("restart", "invoker-agent.service").await
}

pub async fn start_rollback_unit() -> anyhow::Result<()> {
    systemctl_no_block("start", "invoker-agent-rollback.service").await
}

/// After a rollback the service may be in the failed state (start limit).
pub async fn restart_agent_after_rollback() -> anyhow::Result<()> {
    let _ = crate::exec::run_typed(
        "systemctl",
        &[
            crate::exec::Arg::Lit("reset-failed"),
            crate::exec::Arg::Lit("invoker-agent.service"),
        ],
        &[],
        Some(Duration::from_secs(60)),
    )
    .await;
    systemctl_no_block("start", "invoker-agent.service").await
}

/// Forget a handed-over job whose outcome the update marker now carries.
pub fn forget_handed_over(dir: &Path, id: Uuid) {
    if let Ok(p) = job_file(dir, id) {
        let _ = std::fs::remove_file(p);
    }
}

/// Remove start markers older than a week.
pub fn prune(dir: &Path) {
    let Ok(d) = jobs_dir(dir) else { return };
    let Ok(entries) = std::fs::read_dir(d) else {
        return;
    };
    let week = std::time::SystemTime::now() - Duration::from_secs(7 * 86_400);
    for e in entries.filter_map(|e| e.ok()) {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t < week);
        if old && e.file_name().to_string_lossy().ends_with(".started") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Why a delivered job was refused before execution.
pub fn check(
    signed: &SignedJob,
    key_b64: Option<&str>,
    agent_id: Uuid,
    executed: &Executed,
    now: i64,
) -> Result<(), String> {
    let Some(key_b64) = key_b64 else {
        return Err("no job signing key pinned at enrollment; re-enroll this agent".into());
    };
    let key = verifying_key(key_b64).map_err(|e| format!("{e:#}"))?;
    jobs::verify(signed, &key, agent_id, now).map_err(|e| e.to_string())?;
    if executed.contains(signed.job.id) {
        return Err("job was already received once; refusing to run it again".into());
    }
    Ok(())
}

/// A refusal reported back to the server.
pub fn rejected(job_id: Uuid, reason: String, now: i64) -> JobResult {
    JobResult {
        job_id,
        outcome: JobOutcome::Rejected,
        started_at: now,
        finished_at: now,
        exit_code: None,
        plan: None,
        transaction: vec![],
        reboot_required: false,
        output: String::new(),
        error: Some(reason),
        scan: None,
        restarts: vec![],
        health: vec![],
        steps: vec![],
    }
}

/// A job that was accepted but could not be carried out.
pub fn failed(job_id: Uuid, reason: String, started_at: i64, now: i64) -> JobResult {
    JobResult {
        outcome: JobOutcome::Failed,
        started_at,
        finished_at: now.max(started_at),
        ..rejected(job_id, reason, now)
    }
}

/// Run one verified operation.
pub async fn execute(op: &Operation, timeout: Duration) -> Outcome {
    let host = match Host::detect() {
        Ok(h) => h,
        Err(e) => {
            return Outcome {
                outcome: Some(JobOutcome::Rejected),
                error: Some(format!("{e:#}")),
                ..Default::default()
            };
        }
    };
    match op {
        Operation::CollectInventory => Outcome {
            // The daemon sends a fresh inventory after every job.
            outcome: Some(JobOutcome::Succeeded),
            ..Default::default()
        },
        Operation::RefreshMetadata => patch::refresh_metadata(host).await,
        Operation::DryRun { selection } => {
            let installed = match collect::installed_packages(host.format(), timeout).await {
                Ok(p) => p,
                Err(e) => {
                    return Outcome {
                        outcome: Some(JobOutcome::Failed),
                        error: Some(format!("{e:#}")),
                        ..Default::default()
                    };
                }
            };
            match patch::simulate(host, selection, &installed).await {
                Ok((plan, log)) => Outcome {
                    outcome: Some(JobOutcome::Succeeded),
                    exit_code: Some(0),
                    plan: Some(plan),
                    output: jobs::output_tail(&log),
                    ..Default::default()
                },
                Err(e) => Outcome {
                    outcome: Some(JobOutcome::Failed),
                    error: Some(format!("{e:#}")),
                    ..Default::default()
                },
            }
        }
        Operation::Apply {
            selection,
            expected_plan,
            allow_removals,
            health_checks,
        } => {
            let before = crate::health::run(health_checks).await;
            Outcome {
                health: before,
                ..patch::apply(host, selection, expected_plan, *allow_removals, timeout).await
            }
        }
        Operation::CheckHealth { checks } => Outcome {
            outcome: Some(JobOutcome::Succeeded),
            health: crate::health::wait(checks).await,
            ..Default::default()
        },
        Operation::Reboot { delay_secs } => patch::schedule_reboot(*delay_secs).await,
        Operation::BenchmarkScan { profile } => match crate::benchmark::run(*profile).await {
            Ok(report) => Outcome {
                outcome: Some(JobOutcome::Succeeded),
                scan: Some(report),
                ..Default::default()
            },
            Err(e) => Outcome {
                outcome: Some(JobOutcome::Failed),
                error: Some(format!("{e:#}")),
                ..Default::default()
            },
        },
        Operation::RestartServices { services } => crate::restart::run(services, timeout).await,
        Operation::RunSteps { steps } => crate::runbook::run(steps).await,
        Operation::UpdateAgent { .. } => Outcome {
            outcome: Some(JobOutcome::Rejected),
            error: Some("self-update runs only through the systemd exec unit".into()),
            ..Default::default()
        },
    }
}

/// Whether the host needs a reboot now (after a job changed packages).
pub async fn reboot_required_now(timeout: Duration) -> bool {
    let Ok(host) = Host::detect() else {
        return false;
    };
    let Ok(pkgs) = collect::installed_packages(host.format(), timeout).await else {
        return false;
    };
    collect::reboot_required(host.pm, &pkgs, &system::kernel_version(), timeout).await
}

pub fn into_result(
    job_id: Uuid,
    started_at: i64,
    finished_at: i64,
    o: Outcome,
    reboot: bool,
) -> JobResult {
    JobResult {
        job_id,
        outcome: o.outcome.unwrap_or(JobOutcome::Failed),
        started_at,
        finished_at: finished_at.max(started_at),
        exit_code: o.exit_code,
        plan: o.plan,
        transaction: o.transaction,
        reboot_required: reboot,
        output: o.output,
        error: o
            .error
            .map(|e| e.chars().filter(|c| !c.is_control()).take(4000).collect()),
        scan: o.scan,
        restarts: o.restarts,
        health: o.health,
        steps: o.steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use invoker_agent_protocol::jobs::{Job, PackageSelection, sign};

    fn setup() -> (SigningKey, String, Uuid) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes());
        (key, b64, Uuid::new_v4())
    }

    fn job(agent: Uuid) -> Job {
        Job {
            id: Uuid::new_v4(),
            agent_id: agent,
            operation: Operation::DryRun {
                selection: PackageSelection::SecurityOnly,
            },
            issued_at: 1000,
            expires_at: 2000,
        }
    }

    #[test]
    fn verified_jobs_run_once_only() {
        let dir = tempfile::tempdir().expect("tmp");
        let (key, b64, agent) = setup();
        let signed = sign(job(agent), &key).expect("sign");
        let mut executed = Executed::load(dir.path());
        assert_eq!(check(&signed, Some(&b64), agent, &executed, 1500), Ok(()));
        executed
            .record(signed.job.id, signed.job.expires_at, 1500)
            .expect("record");
        // Survives a restart.
        let reloaded = Executed::load(dir.path());
        assert!(matches!(
            check(&signed, Some(&b64), agent, &reloaded, 1500),
            Err(e) if e.contains("already")
        ));
    }

    #[test]
    fn unsigned_foreign_or_expired_jobs_are_refused() {
        let dir = tempfile::tempdir().expect("tmp");
        let executed = Executed::load(dir.path());
        let (key, b64, agent) = setup();
        let signed = sign(job(agent), &key).expect("sign");
        assert!(check(&signed, None, agent, &executed, 1500).is_err());
        assert!(check(&signed, Some(&b64), Uuid::new_v4(), &executed, 1500).is_err());
        assert!(check(&signed, Some(&b64), agent, &executed, 99_999).is_err());
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let forged = sign(job(agent), &other).expect("sign");
        assert!(check(&forged, Some(&b64), agent, &executed, 1500).is_err());
    }

    /// Seen in CI: an update of the core libraries made `systemctl` answer
    /// nothing once, and the running job was reported as failed.
    #[test]
    fn no_answer_from_systemd_is_not_the_end_of_a_job() {
        for (answer, want) in [
            ("activating\n", UnitState::Running),
            ("deactivating\n", UnitState::Running),
            ("inactive\n", UnitState::Ended),
            ("failed\n", UnitState::Ended),
            ("", UnitState::Unknown),
            ("unknown\n", UnitState::Unknown),
        ] {
            assert_eq!(unit_state(answer), want, "{answer:?}");
        }
    }

    #[test]
    fn old_ids_are_pruned_but_recent_ones_kept() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut e = Executed::load(dir.path());
        let old = Uuid::new_v4();
        e.record(old, 0, 1).expect("record");
        let new = Uuid::new_v4();
        e.record(new, 10 * 86_400, 9 * 86_400).expect("record");
        assert!(!e.contains(old));
        assert!(e.contains(new));
    }
}
