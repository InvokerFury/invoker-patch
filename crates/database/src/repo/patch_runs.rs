//! Running patch jobs: dispatching apply jobs batch by batch, time-outs,
//! post-patch verification and closing jobs. Called by the worker; every
//! step works on locked rows so several worker replicas can run.

use invoker_agent_protocol::jobs::{Operation, PackageSelection, Plan};
use invoker_patch_engine::{Progress, Verification};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::DbResult;
use crate::repo::patches::{enqueue, refresh_planning};

/// Failed target states, as counted against `max_failures`.
const FAILED: &str = "('failed', 'timed_out', 'rejected', 'plan_changed', 'verification_failed')";
/// Dispatched and not finished.
const IN_FLIGHT: &str = "('queued', 'running', 'verifying')";

/// Jobs the worker must look at: running ones, and cancelled ones whose
/// in-flight hosts have not finished yet.
pub async fn active_jobs(pool: &PgPool) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM patch_jobs WHERE status = 'running' \
            OR (status = 'cancelled' AND finished_at IS NULL) ORDER BY started_at NULLS LAST",
    )
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, FromRow)]
pub struct RunState {
    pub id: Uuid,
    pub status: String,
    pub allow_removals: bool,
    pub maintenance_window_id: Option<Uuid>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
}

impl RunState {
    pub fn rollout(&self) -> invoker_patch_engine::Rollout {
        invoker_patch_engine::Rollout {
            canary_count: self.canary_count.max(0) as u32,
            batch_size: self.batch_size.max(1) as u32,
            max_parallel: self.max_parallel.max(1) as u32,
            max_failures: self.max_failures.max(0) as u32,
        }
    }
}

/// Lock a job for one orchestration step; `None` when another worker holds it.
pub async fn try_lock(conn: &mut PgConnection, id: Uuid) -> DbResult<Option<RunState>> {
    Ok(sqlx::query_as(
        "SELECT id, status, allow_removals, maintenance_window_id, canary_count, batch_size, \
           max_parallel, max_failures, apply_timeout_minutes \
         FROM patch_jobs WHERE id = $1 FOR UPDATE SKIP LOCKED",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

pub async fn progress(conn: &mut PgConnection, job_id: Uuid) -> DbResult<Progress> {
    let (in_flight, failed, next_waiting, lowest_in_flight): (i64, i64, Option<i32>, Option<i32>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FILTER (WHERE status IN {IN_FLIGHT}), \
                    count(*) FILTER (WHERE status IN {FAILED}), \
                    min(batch) FILTER (WHERE status = 'planned' AND batch IS NOT NULL), \
                    min(batch) FILTER (WHERE status IN {IN_FLIGHT}) \
             FROM patch_job_targets WHERE job_id = $1"
        )))
        .bind(job_id)
        .fetch_one(conn)
        .await?;
    Ok(Progress {
        in_flight: in_flight as u32,
        failed: failed as u32,
        next_waiting_batch: next_waiting.map(|b| b as u32),
        lowest_in_flight_batch: lowest_in_flight.map(|b| b as u32),
    })
}

/// Queue apply jobs for up to `count` waiting hosts of `batch`. Each carries
/// the digest that was approved for that host. Hosts must collect the job
/// before `collect_by`.
pub async fn dispatch(
    conn: &mut PgConnection,
    job: &RunState,
    batch: u32,
    count: u32,
    collect_by: Duration,
) -> DbResult<usize> {
    let rows: Vec<(i64, Uuid, Json<PackageSelection>, String)> = sqlx::query_as(
        "SELECT t.id, t.agent_id, t.selection, t.plan_digest FROM patch_job_targets t \
         JOIN agents a ON a.id = t.agent_id \
         WHERE t.job_id = $1 AND t.batch = $2 AND t.status = 'planned' \
           AND t.selection IS NOT NULL AND t.plan_digest IS NOT NULL \
         ORDER BY t.id LIMIT $3 FOR UPDATE OF t",
    )
    .bind(job.id)
    .bind(batch as i32)
    .bind(i64::from(count))
    .fetch_all(&mut *conn)
    .await?;
    for (target, agent, selection, digest) in &rows {
        enqueue(
            &mut *conn,
            *agent,
            Some(*target),
            &Operation::Apply {
                selection: selection.0.clone(),
                expected_plan: digest.clone(),
                allow_removals: job.allow_removals,
            },
            collect_by,
        )
        .await?;
        sqlx::query(
            "UPDATE patch_job_targets SET status = 'queued', dispatched_at = now() WHERE id = $1",
        )
        .bind(target)
        .execute(&mut *conn)
        .await?;
    }
    Ok(rows.len())
}

/// Stop a rollout: hosts still waiting are skipped.
pub async fn halt(conn: &mut PgConnection, job_id: Uuid, reason: &str) -> DbResult<u64> {
    let n = sqlx::query(
        "UPDATE patch_job_targets SET status = 'skipped', error = $2, finished_at = now() \
         WHERE job_id = $1 AND status = 'planned'",
    )
    .bind(job_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query("UPDATE patch_jobs SET status_detail = $2 WHERE id = $1")
        .bind(job_id)
        .bind(reason)
        .execute(conn)
        .await?;
    Ok(n)
}

/// Close a job once nothing is in flight. Returns the final status.
pub async fn finish(conn: &mut PgConnection, job: &RunState) -> DbResult<Option<String>> {
    if job.status == "cancelled" {
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE patch_jobs SET finished_at = now() WHERE id = $1 AND finished_at IS NULL \
               AND NOT EXISTS (SELECT 1 FROM patch_job_targets WHERE job_id = $1 AND status IN {IN_FLIGHT})"
        )))
        .bind(job.id)
        .execute(conn)
        .await?
        .rows_affected();
        return Ok((done > 0).then(|| "cancelled".to_owned()));
    }
    close(conn, job.id).await.map(Some)
}

/// Set a job's final status from its targets. Safe to call again when a
/// late result changes a host after the job closed.
async fn close(conn: &mut PgConnection, job_id: Uuid) -> DbResult<String> {
    let (verified, failed, skipped): (i64, i64, i64) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FILTER (WHERE status = 'verified'), \
                count(*) FILTER (WHERE status IN {FAILED}), \
                count(*) FILTER (WHERE status = 'skipped') \
         FROM patch_job_targets WHERE job_id = $1"
        )))
        .bind(job_id)
        .fetch_one(&mut *conn)
        .await?;
    let stopped = if skipped > 0 {
        "Stopped: the failure limit was reached. "
    } else {
        ""
    };
    let (status, detail) = match (verified, failed + skipped) {
        (_, 0) => (
            "completed",
            format!("{verified} host(s) patched and verified."),
        ),
        (0, _) => (
            "failed",
            format!("{stopped}No host was patched: {failed} failed, {skipped} skipped."),
        ),
        _ => (
            "completed_with_failures",
            format!("{stopped}{verified} host(s) verified, {failed} failed, {skipped} skipped."),
        ),
    };
    sqlx::query(
        "UPDATE patch_jobs SET status = $2, status_detail = $3, \
           finished_at = COALESCE(finished_at, now()) WHERE id = $1",
    )
    .bind(job_id)
    .bind(status)
    .bind(detail)
    .execute(conn)
    .await?;
    Ok(status.to_owned())
}

/// After a late result on a closed job: recompute its final status.
/// Returns the new status when it changed.
pub async fn reclose(conn: &mut PgConnection, job_id: Uuid) -> DbResult<Option<String>> {
    let before: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT status FROM patch_jobs WHERE id = $1 AND finished_at IS NOT NULL \
           AND status IN ('completed', 'completed_with_failures', 'failed') \
           AND NOT EXISTS (SELECT 1 FROM patch_job_targets WHERE job_id = $1 AND status IN {IN_FLIGHT}) \
         FOR UPDATE"
    )))
    .bind(job_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(before) = before else {
        return Ok(None);
    };
    let after = close(conn, job_id).await?;
    Ok((after != before).then_some(after))
}

/// Mark the job as waiting for its maintenance window (shown on the job).
pub async fn set_detail(
    conn: &mut PgConnection,
    job_id: Uuid,
    detail: Option<&str>,
) -> DbResult<()> {
    sqlx::query("UPDATE patch_jobs SET status_detail = $2 WHERE id = $1 AND status_detail IS DISTINCT FROM $2")
        .bind(job_id)
        .bind(detail)
        .execute(conn)
        .await?;
    Ok(())
}

/// Targets that ran past the job's apply time-out. A late result from the
/// host still replaces the time-out (see `patches::complete`).
pub async fn time_out_applies(conn: &mut PgConnection) -> DbResult<Vec<(Uuid, i64)>> {
    Ok(sqlx::query_as(
        "UPDATE patch_job_targets t SET status = 'timed_out', finished_at = now(), \
           error = 'No result from the host within the apply time-out of ' || j.apply_timeout_minutes || ' minutes.' \
         FROM patch_jobs j \
         WHERE j.id = t.job_id AND t.status IN ('queued', 'running') AND t.dispatched_at IS NOT NULL \
           AND t.dispatched_at + make_interval(mins => j.apply_timeout_minutes) < now() \
         RETURNING t.job_id, t.id",
    )
    .fetch_all(conn)
    .await?)
}

/// Dry-runs delivered but never answered (host went away mid-run).
pub async fn time_out_dry_runs(conn: &mut PgConnection, grace: Duration) -> DbResult<u64> {
    let jobs: Vec<Uuid> = sqlx::query_scalar(
        "WITH lost AS ( \
           UPDATE agent_jobs SET status = 'expired', completed_at = now() \
           WHERE kind = 'dry_run' AND status = 'delivered' AND deadline + $1 < now() \
           RETURNING target_id) \
         UPDATE patch_job_targets t SET status = 'plan_failed', \
           error = 'The host took the dry-run but sent no result (restarted or offline?).' \
         FROM lost WHERE t.id = lost.target_id AND t.status = 'planning' RETURNING t.job_id",
    )
    .bind(grace)
    .fetch_all(&mut *conn)
    .await?;
    for job in &jobs {
        refresh_planning(&mut *conn, *job).await?;
    }
    Ok(jobs.len() as u64)
}

/// A target whose transaction succeeded and now needs checking.
#[derive(Debug, Clone, FromRow)]
pub struct Verifying {
    pub target_id: i64,
    pub job_id: Uuid,
    pub agent_id: Uuid,
    pub plan: Option<Json<Plan>>,
    pub finished_at: Option<OffsetDateTime>,
    pub last_inventory_at: Option<OffsetDateTime>,
    pub family: Option<String>,
    pub reboot_required: Option<bool>,
    pub reboot_allowed: bool,
}

pub async fn verifying(pool: &PgPool, limit: i64) -> DbResult<Vec<Verifying>> {
    Ok(sqlx::query_as(
        "SELECT t.id AS target_id, t.job_id, t.agent_id, t.plan, t.finished_at, a.last_inventory_at, \
           os.family, t.reboot_required, \
           (j.reboot = 'if_required' AND j.reboot_authorized_by IS NOT NULL AND j.status <> 'cancelled') \
             AS reboot_allowed \
         FROM patch_job_targets t JOIN patch_jobs j ON j.id = t.job_id JOIN agents a ON a.id = t.agent_id \
         LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
         WHERE t.status = 'verifying' ORDER BY t.finished_at LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// Installed builds of the named packages on a host.
pub async fn installed(
    pool: &PgPool,
    agent_id: Uuid,
    names: &[String],
) -> DbResult<Vec<(String, String, i32, String, String)>> {
    Ok(sqlx::query_as(
        "SELECT name, arch, epoch, version, release FROM package_inventory \
         WHERE agent_id = $1 AND name = ANY($2)",
    )
    .bind(agent_id)
    .bind(names)
    .fetch_all(pool)
    .await?)
}

/// Ask the host for a fresh inventory, unless one is already queued.
pub async fn request_inventory(
    conn: &mut PgConnection,
    agent_id: Uuid,
    target_id: i64,
) -> DbResult<bool> {
    let queued: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_jobs WHERE agent_id = $1 AND kind = 'collect_inventory' \
           AND status IN ('queued', 'delivered') AND deadline > now())",
    )
    .bind(agent_id)
    .fetch_one(&mut *conn)
    .await?;
    if queued {
        return Ok(false);
    }
    enqueue(
        conn,
        agent_id,
        Some(target_id),
        &Operation::CollectInventory,
        Duration::minutes(30),
    )
    .await?;
    Ok(true)
}

/// Store the verification. A verified host is queued for a new
/// vulnerability assessment, which is what marks findings as fixed.
pub async fn record_verification(
    conn: &mut PgConnection,
    target_id: i64,
    agent_id: Uuid,
    v: &Verification,
    error: Option<&str>,
) -> DbResult<bool> {
    let status = if v.passed() && error.is_none() {
        "verified"
    } else {
        "verification_failed"
    };
    let updated = sqlx::query(
        "UPDATE patch_job_targets SET status = $2, verified_at = now(), \
           verification = COALESCE(verification, '{}'::jsonb) || $3, \
           error = COALESCE($4, error) WHERE id = $1 AND status = 'verifying'",
    )
    .bind(target_id)
    .bind(status)
    .bind(Json(serde_json::json!({
        "checked": v.checked,
        "confirmed": v.confirmed,
        "mismatches": v.mismatches,
    })))
    .bind(error)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query("UPDATE agents SET assessment_requested_at = now() WHERE id = $1")
        .bind(agent_id)
        .execute(conn)
        .await?;
    Ok(updated > 0 && status == "verified")
}

/// Queue the authorised reboot for a verified host that needs one.
pub async fn schedule_reboot(
    conn: &mut PgConnection,
    agent_id: Uuid,
    target_id: i64,
    delay_secs: u32,
) -> DbResult<Uuid> {
    let id = enqueue(
        &mut *conn,
        agent_id,
        Some(target_id),
        &Operation::Reboot { delay_secs },
        Duration::hours(1),
    )
    .await?;
    sqlx::query(
        "UPDATE patch_job_targets SET verification = COALESCE(verification, '{}'::jsonb) \
           || jsonb_build_object('reboot_job', $2::text) WHERE id = $1",
    )
    .bind(target_id)
    .bind(id.to_string())
    .execute(conn)
    .await?;
    Ok(id)
}
