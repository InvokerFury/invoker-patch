//! Patch rollout: dispatch approved apply jobs batch by batch (canary
//! first, within the maintenance window), time out silent hosts, verify
//! every host against its approved plan once a fresh inventory arrives,
//! queue a new vulnerability assessment, and close finished jobs.
//!
//! A host is never counted as patched because the package manager exited
//! with 0: it is `verified` only when its inventory shows every planned
//! build, and findings are only marked fixed by the reassessment that
//! follows.

use std::time::Duration as StdDuration;

use invoker_agent_protocol::health::broken;
use invoker_audit::{Actor, AuditEvent, Outcome};
use invoker_database::repo::patch_runs::{self, Checking, RunState};
use invoker_database::repo::patches;
use invoker_package_inventory::{Package, PackageFormat};
use invoker_patch_engine::{Decision, Installed, Verification, Window, next_step, verify_plan};
use sqlx::PgPool;
use sqlx::types::Json;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

/// How often the rollout is advanced.
pub const TICK: StdDuration = StdDuration::from_secs(15);
/// How long a host has to collect an apply job once dispatched.
const COLLECT_WITHIN: Duration = Duration::minutes(30);
/// A dry-run collected but not answered within its deadline plus this is lost.
const DRY_RUN_GRACE: Duration = Duration::minutes(30);
/// Ask for an inventory if none arrived this long after a transaction.
const INVENTORY_NUDGE_AFTER: Duration = Duration::minutes(2);
/// Give up verifying a host that sends no inventory for this long.
const VERIFY_GIVE_UP_AFTER: Duration = Duration::minutes(60);
/// A host that has not come back from its reboot by then counts as failed.
/// Physical servers can take long to start.
const BACK_WITHIN: Duration = Duration::minutes(30);
/// Time to collect the health checks. Agents may check in only once an hour.
const CHECK_WITHIN: Duration = Duration::minutes(75);
/// Time to answer them after that.
const ANSWER_WITHIN: Duration = Duration::minutes(15);
/// Delay before an authorised reboot, so the result reaches the server.
const REBOOT_DELAY_SECS: u32 = 60;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TickStats {
    pub dispatched: usize,
    pub timed_out: usize,
    pub verified: usize,
    pub verification_failed: usize,
    pub health_failed: usize,
    pub finished: usize,
}

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = stop.changed() => return,
        }
        match tick(&pool, OffsetDateTime::now_utc()).await {
            Ok(s) if s != TickStats::default() => {
                tracing::info!(
                    dispatched = s.dispatched,
                    timed_out = s.timed_out,
                    verified = s.verified,
                    verification_failed = s.verification_failed,
                    health_failed = s.health_failed,
                    finished = s.finished,
                    "patch rollout step"
                );
            }
            Ok(_) => {}
            Err(e) => {
                metrics::counter!("invoker_patch_tick_errors_total").increment(1);
                tracing::error!(error = %format!("{e:#}"), "patch rollout step failed; retrying next tick");
            }
        }
    }
}

/// One pass over all active jobs. `now` decides maintenance windows.
pub async fn tick(pool: &PgPool, now: OffsetDateTime) -> anyhow::Result<TickStats> {
    let mut stats = TickStats::default();
    {
        let mut tx = pool.begin().await?;
        patches::expire_queued(&mut tx, None).await?;
        patch_runs::time_out_dry_runs(&mut tx, DRY_RUN_GRACE).await?;
        let timed_out = patch_runs::time_out_applies(&mut tx).await?;
        for (job, target) in &timed_out {
            invoker_audit::record(
                &mut *tx,
                &Actor::system(),
                &AuditEvent::new("patch_target.timed_out")
                    .target("patch_job", job.to_string())
                    .outcome(Outcome::Failure)
                    .details(serde_json::json!({ "target": target })),
            )
            .await?;
        }
        stats.timed_out = timed_out.len();
        tx.commit().await?;
    }
    crate::patch_schedules::announce(pool).await?;
    verify_hosts(pool, now, &mut stats).await?;
    check_hosts(pool, now, &mut stats).await?;
    for job in patch_runs::active_jobs(pool).await? {
        advance(pool, job, now, &mut stats).await?;
    }
    metrics::counter!("invoker_patch_dispatched_total").increment(stats.dispatched as u64);
    metrics::counter!("invoker_patch_verified_total", "result" => "verified")
        .increment(stats.verified as u64);
    metrics::counter!("invoker_patch_health_failed_total").increment(stats.health_failed as u64);
    metrics::counter!("invoker_patch_verified_total", "result" => "failed")
        .increment(stats.verification_failed as u64);
    Ok(stats)
}

async fn window_state(
    tx: &mut sqlx::PgConnection,
    job: &RunState,
    now: OffsetDateTime,
) -> anyhow::Result<(bool, Option<OffsetDateTime>, Option<String>)> {
    let Some(id) = job.maintenance_window_id else {
        return Ok((true, None, None));
    };
    let rule = patches::window_rule(&mut *tx, id).await?;
    if !rule.enabled {
        return Ok((
            false,
            None,
            Some("Waiting: the job's maintenance window is disabled.".into()),
        ));
    }
    let w = Window {
        days: rule.days_of_week.iter().map(|d| *d as u8).collect(),
        start: rule.start_time,
        duration_minutes: rule.duration_minutes.into(),
        utc_offset_minutes: rule.utc_offset_minutes,
    };
    match w.open_until(now) {
        Some(until) => Ok((true, Some(until), None)),
        None => {
            let next = w
                .next_start(now)
                .map(|t| format!(" (next opens {t})"))
                .unwrap_or_default();
            Ok((
                false,
                None,
                Some(format!("Waiting for the maintenance window{next}.")),
            ))
        }
    }
}

async fn advance(
    pool: &PgPool,
    job_id: uuid::Uuid,
    now: OffsetDateTime,
    stats: &mut TickStats,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let Some(job) = patch_runs::try_lock(&mut tx, job_id).await? else {
        return Ok(()); // another worker has it
    };
    if job.status == "cancelled" {
        if let Some(status) = patch_runs::finish(&mut tx, &job).await? {
            crate::alerting::patch_finished(&mut tx, job.id, &status).await?;
            stats.finished += 1;
        }
        tx.commit().await?;
        return Ok(());
    }
    let progress = patch_runs::progress(&mut tx, job.id).await?;
    let (open, open_until, waiting) = window_state(&mut tx, &job, now).await?;
    let rollout = job.rollout();
    match next_step(rollout, progress, open) {
        Decision::Dispatch { batch, count } => {
            // Never hand out a job the host could start after the window closes.
            let collect_by = open_until
                .map(|u| (u - now).min(COLLECT_WITHIN))
                .unwrap_or(COLLECT_WITHIN)
                .max(Duration::minutes(1));
            let n = patch_runs::dispatch(&mut tx, &job, batch, count, collect_by).await?;
            patch_runs::set_detail(&mut tx, job.id, None).await?;
            if n > 0 {
                invoker_audit::record(
                    &mut *tx,
                    &Actor::system(),
                    &AuditEvent::new("patch_job.dispatch")
                        .target("patch_job", job.id.to_string())
                        .details(serde_json::json!({
                            "batch": batch,
                            "hosts": n,
                            "canary": batch == 0 && rollout.canary_count > 0,
                        })),
                )
                .await?;
            }
            stats.dispatched += n;
        }
        Decision::Wait => {
            if progress.in_flight == 0 {
                patch_runs::set_detail(&mut tx, job.id, waiting.as_deref()).await?;
            }
        }
        Decision::Halt => {
            let reason = format!(
                "Stopped after {} failed host(s) (allowed: {}); hosts not yet started were skipped.",
                progress.failed, rollout.max_failures
            );
            let skipped = patch_runs::halt(&mut tx, job.id, &reason).await?;
            if skipped > 0 {
                invoker_audit::record(
                    &mut *tx,
                    &Actor::system(),
                    &AuditEvent::new("patch_job.halt")
                        .target("patch_job", job.id.to_string())
                        .outcome(Outcome::Failure)
                        .details(
                            serde_json::json!({ "failed": progress.failed, "skipped": skipped }),
                        ),
                )
                .await?;
            }
        }
        Decision::Done => {
            if progress.failed > rollout.max_failures {
                let reason = format!(
                    "Stopped after {} failed host(s) (allowed: {}).",
                    progress.failed, rollout.max_failures
                );
                patch_runs::halt(&mut tx, job.id, &reason).await?;
            }
            if let Some(status) = patch_runs::finish(&mut tx, &job).await? {
                crate::alerting::patch_finished(&mut tx, job.id, &status).await?;
                invoker_audit::record(
                    &mut *tx,
                    &Actor::system(),
                    &AuditEvent::new("patch_job.finish")
                        .target("patch_job", job.id.to_string())
                        .outcome(if status == "completed" {
                            Outcome::Success
                        } else {
                            Outcome::Failure
                        })
                        .details(serde_json::json!({ "status": status })),
                )
                .await?;
                stats.finished += 1;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

fn format_of(family: Option<&str>) -> Option<PackageFormat> {
    match family {
        Some("rpm") => Some(PackageFormat::Rpm),
        Some("deb") => Some(PackageFormat::Deb),
        _ => None,
    }
}

async fn verify_hosts(
    pool: &PgPool,
    now: OffsetDateTime,
    stats: &mut TickStats,
) -> anyhow::Result<()> {
    for t in patch_runs::verifying(pool, 100).await? {
        let finished = t.finished_at.unwrap_or(now);
        let fresh = t.last_inventory_at.is_some_and(|at| at > finished);
        let mut tx = pool.begin().await?;
        let (verification, error) = match (&t.plan, format_of(t.family.as_deref())) {
            (None, _) => (
                empty(),
                Some("No approved plan is stored for this host.".to_owned()),
            ),
            (_, None) => (
                empty(),
                Some("The host's package format is unknown.".to_owned()),
            ),
            (Some(plan), Some(format)) if fresh => {
                let mut names: Vec<String> = plan.changes.iter().map(|c| c.name.clone()).collect();
                names.sort();
                names.dedup();
                let installed: Vec<Installed> = patch_runs::installed(pool, t.agent_id, &names)
                    .await?
                    .into_iter()
                    .map(|(name, arch, epoch, version, release)| {
                        let evr = Package {
                            name: name.clone(),
                            epoch: u32::try_from(epoch).ok(),
                            version,
                            release,
                            arch: arch.clone(),
                            repository: None,
                            installed_at: None,
                            source_name: None,
                            source_version: None,
                            module: None,
                        }
                        .evr(format);
                        Installed { name, arch, evr }
                    })
                    .collect();
                (verify_plan(format, &plan.changes, &installed), None)
            }
            (Some(_), Some(_)) => {
                if now - finished > VERIFY_GIVE_UP_AFTER {
                    (
                        empty(),
                        Some(format!(
                            "No inventory arrived within {} minutes of the transaction; the result cannot be confirmed.",
                            VERIFY_GIVE_UP_AFTER.whole_minutes()
                        )),
                    )
                } else {
                    if now - finished > INVENTORY_NUDGE_AFTER {
                        patch_runs::request_inventory(&mut tx, t.agent_id, t.target_id).await?;
                    }
                    tx.commit().await?;
                    continue;
                }
            }
        };
        let will_reboot = t.reboot_required == Some(true) && t.reboot_allowed;
        let verified = patch_runs::record_verification(
            &mut tx,
            t.target_id,
            t.agent_id,
            &verification,
            error.as_deref(),
            will_reboot || t.has_checks,
        )
        .await?;
        let mut reboot = None;
        if verified && will_reboot {
            reboot = Some(
                patch_runs::schedule_reboot(&mut tx, t.agent_id, t.target_id, REBOOT_DELAY_SECS)
                    .await?,
            );
        }
        invoker_audit::record(
            &mut *tx,
            &Actor::system(),
            &AuditEvent::new(if verified {
                "patch_target.verified"
            } else {
                "patch_target.verification_failed"
            })
            .target("patch_job", t.job_id.to_string())
            .outcome(if verified {
                Outcome::Success
            } else {
                Outcome::Failure
            })
            .details(serde_json::json!({
                "target": t.target_id,
                "agent": t.agent_id,
                "checked": verification.checked,
                "confirmed": verification.confirmed,
                "mismatches": verification.mismatches.len(),
                "error": error,
                "reboot_job": reboot,
            })),
        )
        .await?;
        if !verified {
            crate::alerting::verification_failed(
                &mut tx,
                t.job_id,
                t.target_id,
                t.agent_id,
                verification.mismatches.len(),
                error.as_deref(),
            )
            .await?;
        }
        if let Some(status) = patch_runs::reclose(&mut tx, t.job_id).await? {
            crate::alerting::patch_finished(&mut tx, t.job_id, &status).await?;
            tracing::info!(job = %t.job_id, %status, "job status updated after a late result");
        }
        tx.commit().await?;
        if verified {
            stats.verified += 1;
        } else {
            stats.verification_failed += 1;
        }
    }
    Ok(())
}

/// What to do about a host that is `checking`.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Wait,
    Ask,
    Healthy,
    Failed(String),
}

fn health_step(t: &Checking, now: OffsetDateTime) -> Step {
    // The checks follow the reboot, so then it is over.
    if t.health_job_id.is_none() {
        match (t.reboot_job.as_deref(), t.reboot_outcome.as_deref()) {
            // None was needed, or it was withdrawn with the job.
            (None | Some("cancelled"), _) => {}
            (Some("queued"), _) => return Step::Wait,
            (Some("expired"), _) => {
                return Step::Failed("The host did not collect its reboot (offline?).".into());
            }
            (_, Some("failed" | "rejected")) => {
                return Step::Failed(format!(
                    "The host could not reboot: {}.",
                    t.reboot_error.as_deref().unwrap_or("no reason given")
                ));
            }
            _ if t.rebooted => {}
            _ if t.reboot_job_at.is_none_or(|at| now - at > BACK_WITHIN) => {
                return Step::Failed(format!(
                    "The host did not come back within {} minutes of its reboot.",
                    BACK_WITHIN.whole_minutes()
                ));
            }
            _ => return Step::Wait,
        }
        return if t.checks.is_empty() {
            Step::Healthy
        } else {
            Step::Ask
        };
    }
    match t.health_job.as_deref() {
        Some("completed") => {
            let list = |r: &Option<_>| r.as_ref().map_or(vec![], |j: &Json<Vec<_>>| j.0.clone());
            match broken(&t.checks, &list(&t.before), &list(&t.after)) {
                None => Step::Healthy,
                Some(e) => Step::Failed(e),
            }
        }
        // Expires by itself when the host does not collect it.
        Some("queued") => Step::Wait,
        Some("delivered") if t.health_job_at.is_some_and(|at| now - at <= ANSWER_WITHIN) => {
            Step::Wait
        }
        _ => Step::Failed("The host did not answer the health checks after patching.".into()),
    }
}

async fn check_hosts(
    pool: &PgPool,
    now: OffsetDateTime,
    stats: &mut TickStats,
) -> anyhow::Result<()> {
    for t in patch_runs::checking(pool, 200).await? {
        let error = match health_step(&t, now) {
            Step::Wait => continue,
            Step::Ask => {
                let mut tx = pool.begin().await?;
                patch_runs::request_check(&mut tx, &t, CHECK_WITHIN).await?;
                tx.commit().await?;
                continue;
            }
            Step::Healthy => None,
            Step::Failed(e) => Some(e),
        };
        let mut tx = pool.begin().await?;
        if !patch_runs::record_health(&mut tx, t.target_id, error.as_deref()).await? {
            continue;
        }
        if let Some(e) = &error {
            stats.health_failed += 1;
            invoker_audit::record(
                &mut *tx,
                &Actor::system(),
                &AuditEvent::new("patch_target.health_failed")
                    .target("patch_job", t.job_id.to_string())
                    .outcome(Outcome::Failure)
                    .details(serde_json::json!({
                        "target": t.target_id, "agent": t.agent_id, "error": e,
                    })),
            )
            .await?;
            crate::alerting::health_failed(&mut tx, t.job_id, t.target_id, t.agent_id, e).await?;
        }
        if let Some(status) = patch_runs::reclose(&mut tx, t.job_id).await? {
            crate::alerting::patch_finished(&mut tx, t.job_id, &status).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

fn empty() -> Verification {
    Verification {
        checked: 0,
        confirmed: 0,
        mismatches: vec![],
    }
}
