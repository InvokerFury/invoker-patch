//! Creates patch jobs from patch schedules.
//!
//! A run creates an ordinary job for the active hosts of the group and
//! queues their dry-runs. Nothing is installed until a second person
//! approves the plans. A run replaces the previous job of the schedule when
//! that one was never approved, and is skipped when it is approved or
//! still running. Runs missed while no worker was up are made up for once.

use std::time::Duration as StdDuration;

use invoker_audit::{Actor, AuditEvent, Outcome};
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::patch_schedules::{self as repo, Schedule};
use invoker_database::repo::patches::{self, NewJob, NewTarget};
use invoker_database::repo::{tenants, users};
use invoker_database::scope;
use invoker_patch_engine::Selection;
use sqlx::{PgConnection, PgPool};
use time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

pub const TICK: StdDuration = StdDuration::from_secs(20);
/// As for jobs created by hand.
const MAX_HOSTS: usize = 5000;

/// How a run went.
enum Run {
    Planned(Uuid),
    Skipped(String),
    Failed(String),
}

pub async fn run_loop(pool: PgPool, dry_run_for: Duration, mut stop: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = stop.changed() => return,
        }
        if let Err(e) = tick(&pool, dry_run_for).await {
            tracing::error!(error = %format!("{e:#}"), "patch schedules could not be read; retrying next tick");
        }
    }
}

/// Run every schedule that is due. Returns how many jobs were created.
pub async fn tick(pool: &PgPool, dry_run_for: Duration) -> anyhow::Result<usize> {
    let mut created = 0;
    for (id, tenant) in repo::due(pool).await? {
        // One broken schedule must not hold up the others.
        match scope::tenant(tenant, run_one(pool, id, tenant, dry_run_for)).await {
            Ok(true) => created += 1,
            Ok(false) => {}
            Err(e) => {
                metrics::counter!("invoker_patch_schedule_runs_total", "status" => "error")
                    .increment(1);
                tracing::error!(schedule = %id, error = %format!("{e:#}"), "patch schedule failed; retrying next tick");
            }
        }
    }
    Ok(created)
}

async fn run_one(
    pool: &PgPool,
    id: Uuid,
    tenant: Uuid,
    dry_run_for: Duration,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let Some(s) = repo::lock_due(&mut tx, id).await? else {
        return Ok(false);
    };
    let (status, reason, job) = match create_job(&mut tx, &s, tenant, dry_run_for).await? {
        Run::Planned(job) => ("planned", None, Some(job)),
        Run::Skipped(why) => ("skipped", Some(why), None),
        Run::Failed(why) => ("failed", Some(why), None),
    };
    repo::finish(&mut tx, s.id, status, reason.as_deref()).await?;
    invoker_audit::record(
        &mut *tx,
        &Actor::system(),
        &AuditEvent::new("patch_schedule.trigger")
            .target("patch_schedule", s.id.to_string())
            .outcome(if job.is_some() {
                Outcome::Success
            } else {
                Outcome::Failure
            })
            .details(serde_json::json!({ "name": s.name, "status": status, "job": job, "reason": reason })),
    )
    .await?;
    if let Some(why) = &reason {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "patch.schedule_missed".into(),
                severity: if status == "failed" { "high" } else { "medium" }.into(),
                dedup_key: format!("patch.schedule_missed:{}", s.id),
                title: format!("Patch schedule \"{}\" did not create a job", s.name),
                summary: why.clone(),
                details: serde_json::json!({ "schedule": s.name, "group": s.group_name }),
                informational: true,
                ..NewEvent::default()
            },
        )
        .await?;
    }
    tx.commit().await?;
    metrics::counter!("invoker_patch_schedule_runs_total", "status" => status).increment(1);
    tracing::info!(schedule = %s.name, status, reason = reason.as_deref().unwrap_or(""), "patch schedule ran");
    Ok(job.is_some())
}

async fn create_job(
    tx: &mut PgConnection,
    s: &Schedule,
    tenant: Uuid,
    dry_run_for: Duration,
) -> anyhow::Result<Run> {
    if !tenants::is_active(&mut *tx, tenant).await? {
        return Ok(Run::Skipped("The customer is paused.".to_owned()));
    }
    // The schedule acts with the rights of the user who saved it.
    let rights = users::permission_codes(&mut *tx, s.owner_id).await?;
    if !["patches.plan", "maintenance.write"]
        .iter()
        .all(|p| rights.iter().any(|r| r == p))
    {
        return Ok(Run::Failed(format!(
            "{} may no longer plan patches. Someone who may must save the schedule again.",
            s.owner_name
        )));
    }
    let open = repo::open_jobs(tx, s.id).await?;
    if let Some((_, status)) = open
        .iter()
        .find(|(_, st)| st == "approved" || st == "running")
    {
        return Ok(Run::Skipped(format!(
            "The previous job is still {status}. Finish or cancel it."
        )));
    }
    let (ready, waiting): (Vec<_>, Vec<_>) = repo::members(tx, s.group_id)
        .await?
        .into_iter()
        .partition(|(_, reported)| *reported);
    if ready.is_empty() {
        return Ok(Run::Failed(format!(
            "The group {} has no active host that can be patched.",
            s.group_name
        )));
    }
    if ready.len() > MAX_HOSTS {
        return Ok(Run::Failed(format!(
            "The group has {} hosts; one job covers at most {MAX_HOSTS}. Split the group.",
            ready.len()
        )));
    }
    for (job, _) in &open {
        patches::cancel(&mut *tx, *job, s.owner_id).await?;
        sqlx::query("UPDATE patch_jobs SET status_detail = $2 WHERE id = $1")
            .bind(job)
            .bind("Not approved in time: replaced by the next run of its schedule.")
            .execute(&mut *tx)
            .await?;
        invoker_audit::record(
            &mut *tx,
            &Actor::system(),
            &AuditEvent::new("patch_job.cancel")
                .target("patch_job", job.to_string())
                .details(serde_json::json!({ "replaced_by_schedule": s.id })),
        )
        .await?;
    }
    let selection: Selection =
        serde_json::from_value(serde_json::json!({ "kind": s.selection.as_str() }))?;
    let targets: Vec<NewTarget> = ready
        .iter()
        .map(|(agent_id, _)| NewTarget {
            agent_id: *agent_id,
            selection: selection.direct(),
        })
        .collect();
    let mut description = format!("Created by the patch schedule \"{}\".", s.name);
    if !waiting.is_empty() {
        description.push_str(&format!(
            " Left out: {} host(s) that have not reported an inventory yet.",
            waiting.len()
        ));
    }
    let name = format!("{} {}", s.name, repo::local_date(tx, &s.timezone).await?);
    let json = serde_json::to_value(&selection)?;
    let id = patches::create(
        &mut *tx,
        &NewJob {
            name: &name,
            description: Some(&description),
            selection: json.clone(),
            allow_removals: s.allow_removals,
            reboot: &s.reboot,
            maintenance_window_id: s.maintenance_window_id,
            canary_count: s.canary_count,
            batch_size: s.batch_size,
            max_parallel: s.max_parallel,
            max_failures: s.max_failures,
            apply_timeout_minutes: s.apply_timeout_minutes,
            idempotency_key: None,
            created_by: s.owner_id,
        },
        &targets,
        dry_run_for,
    )
    .await?;
    repo::attach(tx, id, s.id, s.auto_start).await?;
    invoker_audit::record(
        &mut *tx,
        &Actor::system(),
        &AuditEvent::new("patch_job.create")
            .target("patch_job", id.to_string())
            .details(serde_json::json!({
                "name": name, "hosts": targets.len(), "selection": json, "schedule": s.id,
                "allow_removals": s.allow_removals, "reboot": s.reboot,
            })),
    )
    .await?;
    Ok(Run::Planned(id))
}

/// Tell approvers about jobs whose plans are ready, once per planning.
pub async fn announce(pool: &PgPool) -> anyhow::Result<usize> {
    let mut tx = pool.begin().await?;
    let jobs = repo::take_unannounced(&mut tx).await?;
    for (id, name, hosts, creator) in &jobs {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "patch.approval_needed".into(),
                severity: "info".into(),
                dedup_key: format!("patch.approval_needed:{id}"),
                title: format!("Patch job \"{name}\" waits for approval"),
                summary: format!(
                    "{hosts} host(s) have a plan. Someone other than {creator} must review and approve it."
                ),
                details: serde_json::json!({ "job": name, "hosts": hosts }),
                patch_job_id: Some(*id),
                informational: true,
                ..NewEvent::default()
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(jobs.len())
}
