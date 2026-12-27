//! Patch jobs, their per-host targets, approvals, maintenance windows and
//! the signed-job queue that agents poll.
//!
//! Business rules (who may approve, which states allow what) are checked by
//! the API after [`lock`]ing the job row; this module performs the changes.

use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation, Plan};
use invoker_patch_engine::Window;
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::decisions::{self, By, NewDecision};
use crate::{DbError, DbResult, Page, PageRequest};

// ---------------------------------------------------------------- windows

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct MaintenanceWindow {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    /// ISO weekdays, 1 = Monday … 7 = Sunday.
    pub days_of_week: Vec<i16>,
    /// Local start time, `HH:MM`.
    pub start_time: String,
    pub duration_minutes: i32,
    pub utc_offset_minutes: i32,
    pub enabled: bool,
    pub jobs_using: i64,
}

#[derive(Debug, Clone)]
pub struct WindowInput<'a> {
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub days_of_week: &'a [i16],
    pub start_time: time::Time,
    pub duration_minutes: i32,
    pub utc_offset_minutes: i32,
    pub enabled: bool,
}

/// Open patch jobs that use the window `w` and that `allowed` may see.
fn jobs_using(allowed: &str) -> String {
    format!(
        "(SELECT count(*) FROM patch_jobs j WHERE j.maintenance_window_id = w.id \
           AND j.status IN ('planning', 'awaiting_approval', 'approved', 'running') AND {})",
        visible(allowed)
    )
}

const WINDOW_COLS: &str = "w.id, w.name, w.description, w.days_of_week, \
    to_char(w.start_time, 'HH24:MI') AS start_time, w.duration_minutes, w.utc_offset_minutes, w.enabled";

pub async fn list_windows(
    pool: &PgPool,
    allowed: Option<&[Uuid]>,
) -> DbResult<Vec<MaintenanceWindow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {WINDOW_COLS}, {} AS jobs_using FROM maintenance_windows w ORDER BY w.name",
        jobs_using("$1")
    )))
    .bind(allowed)
    .fetch_all(pool)
    .await?)
}

pub async fn get_window<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<MaintenanceWindow> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {WINDOW_COLS}, {} AS jobs_using FROM maintenance_windows w WHERE w.id = $1",
        jobs_using("NULL::uuid[]")
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

pub async fn create_window(
    conn: &mut PgConnection,
    w: &WindowInput<'_>,
    by: Uuid,
) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO maintenance_windows (name, description, days_of_week, start_time, \
           duration_minutes, utc_offset_minutes, enabled, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(w.name)
    .bind(w.description)
    .bind(w.days_of_week)
    .bind(w.start_time)
    .bind(w.duration_minutes)
    .bind(w.utc_offset_minutes)
    .bind(w.enabled)
    .bind(by)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

/// Change a window. Its times stay as they are while an automatic policy uses
/// it: a second person approved the policy with these times.
pub async fn update_window(conn: &mut PgConnection, id: Uuid, w: &WindowInput<'_>) -> DbResult<()> {
    let same_or_off: Option<bool> = sqlx::query_scalar(
        "SELECT days_of_week = $2 AND start_time = $3 AND duration_minutes = $4 \
           AND utc_offset_minutes = $5 AND (enabled OR NOT $6) \
         FROM maintenance_windows WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .bind(w.days_of_week)
    .bind(w.start_time)
    .bind(w.duration_minutes)
    .bind(w.utc_offset_minutes)
    .bind(w.enabled)
    .fetch_optional(&mut *conn)
    .await?;
    if same_or_off == Some(false) {
        let used: Option<String> = sqlx::query_scalar(
            "SELECT name FROM action_policies WHERE maintenance_window_id = $1 \
               AND status IN ('waiting', 'active') LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(name) = used {
            return Err(DbError::Conflict(format!(
                "the policy \"{name}\" was approved with the times of this window; turn the policy off first"
            )));
        }
    }
    let n = sqlx::query(
        "UPDATE maintenance_windows SET name = $2, description = $3, days_of_week = $4, \
           start_time = $5, duration_minutes = $6, utc_offset_minutes = $7, enabled = $8, \
           updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(w.name)
    .bind(w.description)
    .bind(w.days_of_week)
    .bind(w.start_time)
    .bind(w.duration_minutes)
    .bind(w.utc_offset_minutes)
    .bind(w.enabled)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Delete a window no job refers to (the foreign key restricts it).
pub async fn delete_window(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let used: Option<String> = sqlx::query_scalar(
        "SELECT name FROM patch_schedules WHERE maintenance_window_id = $1 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the patch schedule \"{name}\" uses this window; change or delete it first"
        )));
    }
    let used: Option<String> = sqlx::query_scalar(
        "SELECT name FROM action_policies WHERE maintenance_window_id = $1 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the policy \"{name}\" uses this window; change or delete it first"
        )));
    }
    let n = sqlx::query("DELETE FROM maintenance_windows WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await
        .map_err(DbError::classify)?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Window definition for scheduling.
#[derive(Debug, Clone, FromRow)]
pub struct WindowRule {
    pub days_of_week: Vec<i16>,
    pub start_time: time::Time,
    pub duration_minutes: i32,
    pub utc_offset_minutes: i32,
    pub enabled: bool,
}

impl WindowRule {
    pub fn window(&self) -> Window {
        Window {
            days: self.days_of_week.iter().map(|d| *d as u8).collect(),
            start: self.start_time,
            duration_minutes: self.duration_minutes.into(),
            utc_offset_minutes: self.utc_offset_minutes,
        }
    }
}

/// When a window is open next, that it is open now, or that it is off while
/// jobs wait for it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct NextWindow {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub open: bool,
    /// When it closes if it is open, otherwise when it opens. Empty when it
    /// is off.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub at: Option<OffsetDateTime>,
    /// Patch jobs that are not finished and use it, as far as the user may
    /// see them.
    pub jobs: i64,
}

/// Windows that are off and hold up jobs, then those that are open or open
/// next, the first ones first.
pub async fn next_windows(
    pool: &PgPool,
    allowed: Option<&[Uuid]>,
    now: OffsetDateTime,
    limit: usize,
) -> DbResult<Vec<NextWindow>> {
    #[derive(FromRow)]
    struct Row {
        id: Uuid,
        name: String,
        jobs: i64,
        #[sqlx(flatten)]
        rule: WindowRule,
    }
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT * FROM (SELECT w.id, w.name, w.days_of_week, w.start_time, w.duration_minutes, \
           w.utc_offset_minutes, w.enabled, {} AS jobs FROM maintenance_windows w) x WHERE enabled OR jobs > 0",
        jobs_using("$1")
    )))
    .bind(allowed)
    .fetch_all(pool)
    .await?;
    let mut all: Vec<NextWindow> = rows
        .into_iter()
        .map(|r| {
            let w = r.rule.window();
            let enabled = r.rule.enabled;
            let until = w.open_until(now).filter(|_| enabled);
            NextWindow {
                id: r.id,
                name: r.name,
                enabled,
                open: until.is_some(),
                at: until.or_else(|| w.next_start(now).filter(|_| enabled)),
                jobs: r.jobs,
            }
        })
        .collect();
    all.sort_by(|a, b| {
        (a.enabled, !a.open, a.at, &a.name).cmp(&(b.enabled, !b.open, b.at, &b.name))
    });
    all.truncate(limit);
    Ok(all)
}

pub async fn window_rule<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<WindowRule> {
    sqlx::query_as(
        "SELECT days_of_week, start_time, duration_minutes, utc_offset_minutes, enabled \
         FROM maintenance_windows WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

// ---------------------------------------------------------------- jobs

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct PatchJob {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    #[schema(value_type = Object)]
    pub selection: Json<serde_json::Value>,
    pub allow_removals: bool,
    pub reboot: String,
    pub status: String,
    pub status_detail: Option<String>,
    pub maintenance_window_id: Option<Uuid>,
    pub maintenance_window: Option<String>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    /// Name of the patch schedule that created the job.
    pub schedule: Option<String>,
    /// The approval also starts the job.
    pub auto_start: bool,
    pub created_by: Uuid,
    pub created_by_name: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    pub approved_by_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub approved_at: Option<OffsetDateTime>,
    pub reboot_authorized_by_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub cancelled_at: Option<OffsetDateTime>,
    // Target counts.
    pub target_count: i64,
    pub planning: i64,
    pub planned: i64,
    pub nothing_to_do: i64,
    pub plan_failed: i64,
    pub in_progress: i64,
    pub verified: i64,
    pub failed: i64,
    pub cancelled: i64,
    pub planned_changes: i64,
    pub planned_removals: i64,
}

/// Target states counted as failed for the rollout's failure limit.
pub const FAILED_STATES: &[&str] = &[
    "failed",
    "timed_out",
    "rejected",
    "plan_changed",
    "verification_failed",
    "health_failed",
];

const JOB_COLS: &str = "j.id, j.name, j.description, j.selection, j.allow_removals, j.reboot, j.status, \
    j.status_detail, j.maintenance_window_id, w.name AS maintenance_window, j.canary_count, j.batch_size, \
    j.max_parallel, j.max_failures, j.apply_timeout_minutes, ps.name AS schedule, j.auto_start, j.created_by, cu.username AS created_by_name, \
    j.created_at, au.username AS approved_by_name, j.approved_at, ru.username AS reboot_authorized_by_name, \
    j.started_at, j.finished_at, j.cancelled_at, \
    COALESCE(t.targets, 0) AS target_count, COALESCE(t.planning, 0) AS planning, COALESCE(t.planned, 0) AS planned, \
    COALESCE(t.nothing_to_do, 0) AS nothing_to_do, COALESCE(t.plan_failed, 0) AS plan_failed, \
    COALESCE(t.in_progress, 0) AS in_progress, COALESCE(t.verified, 0) AS verified, \
    COALESCE(t.failed, 0) AS failed, COALESCE(t.cancelled, 0) AS cancelled, \
    COALESCE(t.planned_changes, 0) AS planned_changes, COALESCE(t.planned_removals, 0) AS planned_removals \
    FROM patch_jobs j \
    LEFT JOIN maintenance_windows w ON w.id = j.maintenance_window_id \
    LEFT JOIN patch_schedules ps ON ps.id = j.schedule_id \
    LEFT JOIN users cu ON cu.id = j.created_by \
    LEFT JOIN users au ON au.id = j.approved_by \
    LEFT JOIN users ru ON ru.id = j.reboot_authorized_by \
    LEFT JOIN LATERAL (SELECT count(*) AS targets, \
        count(*) FILTER (WHERE status = 'planning') AS planning, \
        count(*) FILTER (WHERE status = 'planned') AS planned, \
        count(*) FILTER (WHERE status = 'nothing_to_do') AS nothing_to_do, \
        count(*) FILTER (WHERE status = 'plan_failed') AS plan_failed, \
        count(*) FILTER (WHERE status IN ('queued', 'running', 'verifying', 'checking')) AS in_progress, \
        count(*) FILTER (WHERE status = 'verified') AS verified, \
        count(*) FILTER (WHERE status IN ('failed', 'timed_out', 'rejected', 'plan_changed', 'verification_failed', 'health_failed')) AS failed, \
        count(*) FILTER (WHERE status IN ('cancelled', 'skipped')) AS cancelled, \
        COALESCE(sum(plan_changes), 0)::bigint AS planned_changes, \
        COALESCE(sum(plan_removals), 0)::bigint AS planned_removals \
      FROM patch_job_targets WHERE job_id = j.id) t ON TRUE";

pub async fn get<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<PatchJob> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLS} WHERE j.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

/// Jobs a user limited to some hosts may see: every target is one of them.
/// A job is reviewed and approved as a whole, so a part of it is not shown.
pub(crate) fn visible(param: &str) -> String {
    format!(
        "({param}::uuid[] IS NULL OR (EXISTS (SELECT 1 FROM patch_job_targets x WHERE x.job_id = j.id) \
          AND NOT EXISTS (SELECT 1 FROM patch_job_targets x WHERE x.job_id = j.id AND x.agent_id <> ALL({param}))))"
    )
}

/// Whether a job exists and covers only hosts in `allowed`.
pub async fn is_visible<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
    allowed: Option<&[Uuid]>,
) -> DbResult<bool> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM patch_jobs j WHERE j.id = $1 AND {})",
        visible("$2")
    )))
    .bind(id)
    .bind(allowed)
    .fetch_one(db)
    .await?)
}

pub async fn list(
    pool: &PgPool,
    status: Option<&str>,
    search: Option<&str>,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<PatchJob>> {
    let page = page.clamped();
    let pattern = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::like_pattern);
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLS} WHERE ($1::text IS NULL OR j.status = $1) \
           AND ($2::text IS NULL OR j.name ILIKE $2 OR j.id::text ILIKE $2) AND {} \
         ORDER BY j.created_at DESC LIMIT $3 OFFSET $4",
        visible("$5")
    )))
    .bind(status)
    .bind(&pattern)
    .bind(page.limit)
    .bind(page.offset)
    .bind(allowed)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM patch_jobs j WHERE ($1::text IS NULL OR status = $1) \
           AND ($2::text IS NULL OR name ILIKE $2 OR id::text ILIKE $2) AND {}",
        visible("$3")
    )))
    .bind(status)
    .bind(&pattern)
    .bind(allowed)
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

pub struct NewJob<'a> {
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub selection: serde_json::Value,
    pub allow_removals: bool,
    pub reboot: &'a str,
    pub maintenance_window_id: Option<Uuid>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    pub idempotency_key: Option<&'a str>,
    pub created_by: Uuid,
}

/// One host of a new job: the agent-level selection, or `None` when nothing
/// applies to the host (e.g. none of the CVEs affect it).
pub struct NewTarget {
    pub agent_id: Uuid,
    pub selection: Option<invoker_agent_protocol::jobs::PackageSelection>,
}

pub async fn find_idempotent<'e>(
    db: impl PgExecutor<'e>,
    user: Uuid,
    key: &str,
) -> DbResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM patch_jobs WHERE created_by = $1 AND idempotency_key = $2",
    )
    .bind(user)
    .bind(key)
    .fetch_optional(db)
    .await?)
}

/// Create a job and queue a dry-run on every host it applies to.
pub async fn create(
    conn: &mut PgConnection,
    job: &NewJob<'_>,
    targets: &[NewTarget],
    dry_run_for: Duration,
) -> DbResult<Uuid> {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO patch_jobs (name, description, selection, allow_removals, reboot, \
           maintenance_window_id, canary_count, batch_size, max_parallel, max_failures, \
           apply_timeout_minutes, idempotency_key, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id",
    )
    .bind(job.name)
    .bind(job.description)
    .bind(Json(&job.selection))
    .bind(job.allow_removals)
    .bind(job.reboot)
    .bind(job.maintenance_window_id)
    .bind(job.canary_count)
    .bind(job.batch_size)
    .bind(job.max_parallel)
    .bind(job.max_failures)
    .bind(job.apply_timeout_minutes)
    .bind(job.idempotency_key)
    .bind(job.created_by)
    .fetch_one(&mut *conn)
    .await
    .map_err(DbError::classify)?;
    for t in targets {
        let sel = t
            .selection
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DbError::Conflict(format!("selection: {e}")))?;
        let status = if sel.is_some() {
            "planning"
        } else {
            "nothing_to_do"
        };
        let target_id: i64 = sqlx::query_scalar(
            "INSERT INTO patch_job_targets (job_id, agent_id, status, selection, planned_at) \
             VALUES ($1, $2, $3, $4, CASE WHEN $3 = 'nothing_to_do' THEN now() END) RETURNING id",
        )
        .bind(id)
        .bind(t.agent_id)
        .bind(status)
        .bind(sel.as_ref().map(Json))
        .fetch_one(&mut *conn)
        .await
        .map_err(DbError::classify)?;
        if let Some(selection) = &t.selection {
            enqueue(
                &mut *conn,
                t.agent_id,
                Some(target_id),
                &Operation::DryRun {
                    selection: selection.clone(),
                },
                dry_run_for,
            )
            .await?;
        }
    }
    refresh_planning(conn, id).await?;
    Ok(id)
}

/// Queue a job that only reads, valid for `valid_for` from now. The database
/// refuses any other kind without a decision.
pub async fn enqueue(
    conn: &mut PgConnection,
    agent_id: Uuid,
    target_id: Option<i64>,
    op: &Operation,
    valid_for: Duration,
) -> DbResult<Uuid> {
    insert_job(conn, agent_id, target_id, op, valid_for, None).await
}

/// Queue a job that changes the host. The database refuses it unless the
/// decision approved exactly this for this host.
pub async fn enqueue_approved(
    conn: &mut PgConnection,
    agent_id: Uuid,
    target_id: Option<i64>,
    op: &Operation,
    valid_for: Duration,
    decision: Uuid,
) -> DbResult<Uuid> {
    insert_job(conn, agent_id, target_id, op, valid_for, Some(decision)).await
}

async fn insert_job(
    conn: &mut PgConnection,
    agent_id: Uuid,
    target_id: Option<i64>,
    op: &Operation,
    valid_for: Duration,
    decision: Option<Uuid>,
) -> DbResult<Uuid> {
    let json =
        serde_json::to_value(op).map_err(|e| DbError::Conflict(format!("operation: {e}")))?;
    Ok(sqlx::query_scalar(
        "INSERT INTO agent_jobs (agent_id, target_id, kind, operation, deadline, decision_id) \
         VALUES ($1, $2, $3, $4, now() + $5, $6) RETURNING id",
    )
    .bind(agent_id)
    .bind(target_id)
    .bind(op.kind())
    .bind(Json(json))
    .bind(valid_for)
    .bind(decision)
    .fetch_one(conn)
    .await?)
}

/// After planning changes: move a `planning` job on once no host is still
/// planning.
pub async fn refresh_planning(conn: &mut PgConnection, job_id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE patch_jobs j SET \
           status = CASE WHEN c.planned > 0 THEN 'awaiting_approval' \
                         WHEN c.failed > 0 THEN 'failed' ELSE 'completed' END, \
           status_detail = CASE WHEN c.planned > 0 THEN NULL \
                         WHEN c.failed > 0 THEN 'No host produced a plan.' \
                         ELSE 'Nothing to apply on any host.' END, \
           finished_at = CASE WHEN c.planned > 0 THEN NULL ELSE now() END \
         FROM (SELECT count(*) FILTER (WHERE status = 'planning') AS planning, \
                      count(*) FILTER (WHERE status = 'planned') AS planned, \
                      count(*) FILTER (WHERE status = 'plan_failed') AS failed \
               FROM patch_job_targets WHERE job_id = $1) c \
         WHERE j.id = $1 AND j.status = 'planning' AND c.planning = 0",
    )
    .bind(job_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// The fields business rules look at, with the row locked.
#[derive(Debug, Clone, FromRow)]
pub struct JobState {
    pub id: Uuid,
    pub status: String,
    pub created_by: Uuid,
    pub reboot: String,
    pub allow_removals: bool,
    pub maintenance_window_id: Option<Uuid>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    pub auto_start: bool,
}

pub async fn lock(conn: &mut PgConnection, id: Uuid) -> DbResult<JobState> {
    sqlx::query_as(
        "SELECT id, status, created_by, reboot, allow_removals, maintenance_window_id, canary_count, \
           batch_size, max_parallel, max_failures, apply_timeout_minutes, auto_start \
         FROM patch_jobs WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

/// Planned digests per agent, as an approval covers them.
pub async fn plan_digests(conn: &mut PgConnection, job_id: Uuid) -> DbResult<serde_json::Value> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT agent_id, plan_digest FROM patch_job_targets \
         WHERE job_id = $1 AND status = 'planned' ORDER BY agent_id",
    )
    .bind(job_id)
    .fetch_all(conn)
    .await?;
    Ok(serde_json::Value::Object(
        rows.into_iter()
            .map(|(a, d)| (a.to_string(), serde_json::Value::String(d)))
            .collect(),
    ))
}

pub async fn record_decision(
    conn: &mut PgConnection,
    job_id: Uuid,
    user: Uuid,
    approve: bool,
    comment: Option<&str>,
    reboot_authorized: bool,
) -> DbResult<()> {
    let digests = plan_digests(&mut *conn, job_id).await?;
    sqlx::query(
        "INSERT INTO patch_approvals (job_id, user_id, decision, comment, plan_digests, reboot_authorized) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(job_id)
    .bind(user)
    .bind(if approve { "approve" } else { "reject" })
    .bind(comment)
    .bind(Json(&digests))
    .bind(reboot_authorized)
    .execute(&mut *conn)
    .await?;
    let (title, creator, creator_name): (String, Uuid, String) = sqlx::query_as(
        "SELECT j.name, j.created_by, u.username FROM patch_jobs j JOIN users u ON u.id = j.created_by \
         WHERE j.id = $1",
    )
    .bind(job_id)
    .fetch_one(&mut *conn)
    .await?;
    let decider: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&mut *conn)
        .await?;
    decisions::record(
        &mut *conn,
        &NewDecision {
            action: "patch.apply",
            subject: job_id,
            title: &title,
            high_risk: true,
            approved: approve,
            by: By::Person(user, &decider),
            requested_by: Some(creator),
            requester_name: &creator_name,
            comment,
            scope: digests,
            reboot: reboot_authorized,
        },
    )
    .await?;
    if approve {
        sqlx::query(
            "UPDATE patch_jobs SET status = 'approved', approved_by = $2::uuid, approved_at = now(), \
               reboot_authorized_by = CASE WHEN $3::boolean THEN $2::uuid END, \
               reboot_authorized_at = CASE WHEN $3::boolean THEN now() END \
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(user)
        .bind(reboot_authorized)
        .execute(conn)
        .await?;
    } else {
        sqlx::query(
            "UPDATE patch_jobs SET status = 'rejected', finished_at = now(), \
               status_detail = 'Rejected by an approver.' WHERE id = $1",
        )
        .bind(job_id)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// Start an approved job: hosts without a plan are skipped, planned hosts
/// get their rollout batch (least critical hosts first, so canaries are
/// the hosts where a problem costs least).
pub async fn start(conn: &mut PgConnection, job: &JobState, user: Uuid) -> DbResult<usize> {
    sqlx::query(
        "UPDATE patch_job_targets SET status = 'skipped', \
           error = COALESCE(error, 'No plan was produced for this host.') \
         WHERE job_id = $1 AND status = 'plan_failed'",
    )
    .bind(job.id)
    .execute(&mut *conn)
    .await?;
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT t.id FROM patch_job_targets t JOIN agents a ON a.id = t.agent_id \
         WHERE t.job_id = $1 AND t.status = 'planned' \
         ORDER BY array_position(ARRAY['low','medium','high','critical'], a.criticality), a.hostname, t.id",
    )
    .bind(job.id)
    .fetch_all(&mut *conn)
    .await?;
    let batches = invoker_patch_engine::assign_batches(
        ids.len(),
        invoker_patch_engine::Rollout {
            canary_count: job.canary_count.max(0) as u32,
            batch_size: job.batch_size.max(1) as u32,
            max_parallel: job.max_parallel.max(1) as u32,
            max_failures: job.max_failures.max(0) as u32,
        },
    );
    sqlx::query(
        "UPDATE patch_job_targets t SET batch = b.batch \
         FROM unnest($1::bigint[], $2::int[]) AS b(id, batch) WHERE t.id = b.id",
    )
    .bind(&ids)
    .bind(batches.iter().map(|b| *b as i32).collect::<Vec<_>>())
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE patch_jobs SET status = 'running', started_by = $2, started_at = now() WHERE id = $1",
    )
    .bind(job.id)
    .bind(user)
    .execute(conn)
    .await?;
    Ok(ids.len())
}

/// Cancel: nothing new starts. Queued agent jobs are withdrawn; a host
/// already applying finishes (interrupting a package transaction is unsafe),
/// and its health checks still run, because they only read.
pub async fn cancel(conn: &mut PgConnection, job_id: Uuid, user: Uuid) -> DbResult<u64> {
    sqlx::query(
        "UPDATE agent_jobs SET status = 'cancelled', completed_at = now() \
         WHERE status = 'queued' AND kind <> 'check_health' \
           AND target_id IN (SELECT id FROM patch_job_targets WHERE job_id = $1)",
    )
    .bind(job_id)
    .execute(&mut *conn)
    .await?;
    let n = sqlx::query(
        "UPDATE patch_job_targets t SET status = 'cancelled', finished_at = now() \
         WHERE t.job_id = $1 AND (t.status IN ('planning', 'planned', 'plan_failed') \
           OR (t.status = 'queued' AND NOT EXISTS (SELECT 1 FROM agent_jobs aj \
                 WHERE aj.target_id = t.id AND aj.status = 'delivered')))",
    )
    .bind(job_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE patch_jobs SET status = 'cancelled', cancelled_by = $2, cancelled_at = now(), \
           finished_at = CASE WHEN EXISTS (SELECT 1 FROM patch_job_targets \
               WHERE job_id = $1 AND status IN ('queued', 'running', 'verifying', 'checking')) THEN NULL ELSE now() END, \
           status_detail = 'Cancelled by an operator.' WHERE id = $1",
    )
    .bind(job_id)
    .bind(user)
    .execute(conn)
    .await?;
    Ok(n)
}

/// Plan again (after a failed or changed plan, or a rejection): every host
/// with a selection gets a new dry-run and the job needs a new approval.
pub async fn replan(conn: &mut PgConnection, job_id: Uuid, dry_run_for: Duration) -> DbResult<u64> {
    let rows: Vec<(
        i64,
        Uuid,
        Json<invoker_agent_protocol::jobs::PackageSelection>,
    )> = sqlx::query_as(
        "UPDATE patch_job_targets SET status = 'planning', plan = NULL, plan_digest = NULL, \
               plan_changes = NULL, plan_removals = NULL, planned_at = NULL, error = NULL, \
               output = NULL, batch = NULL \
             WHERE job_id = $1 AND selection IS NOT NULL \
               AND status IN ('planned', 'plan_failed', 'nothing_to_do') \
             RETURNING id, agent_id, selection",
    )
    .bind(job_id)
    .fetch_all(&mut *conn)
    .await?;
    for (target, agent, sel) in &rows {
        enqueue(
            &mut *conn,
            *agent,
            Some(*target),
            &Operation::DryRun {
                selection: sel.0.clone(),
            },
            dry_run_for,
        )
        .await?;
    }
    sqlx::query(
        "UPDATE patch_jobs SET status = 'planning', status_detail = NULL, approved_by = NULL, \
           approved_at = NULL, reboot_authorized_by = NULL, reboot_authorized_at = NULL, \
           finished_at = NULL, approval_notified_at = NULL WHERE id = $1",
    )
    .bind(job_id)
    .execute(&mut *conn)
    .await?;
    refresh_planning(conn, job_id).await?;
    Ok(rows.len() as u64)
}

/// Active hosts of a finished job that were not patched: failed, not
/// plannable, or skipped because the rollout stopped.
pub async fn retryable_hosts(pool: &PgPool, job_id: Uuid) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT t.agent_id FROM patch_job_targets t \
         JOIN agents a ON a.id = t.agent_id AND a.status = 'active' \
         WHERE t.job_id = $1 AND (t.status = ANY($2) OR t.status IN ('plan_failed', 'skipped')) \
         ORDER BY t.id",
    )
    .bind(job_id)
    .bind(FAILED_STATES)
    .fetch_all(pool)
    .await?)
}

// ---------------------------------------------------------------- targets

/// What a patch job did on one host.
#[derive(Debug, Clone, FromRow)]
pub struct HostRun {
    pub job_id: Uuid,
    pub name: String,
    pub status: String,
    pub plan_changes: Option<i32>,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub reboot_required: Option<bool>,
    pub error: Option<String>,
    /// Status of the reboot that the platform did after the job; `None` without one.
    pub reboot: Option<String>,
    /// When the host collected it.
    pub reboot_at: Option<OffsetDateTime>,
}

/// Jobs that began to change this host since then, the newest first.
pub async fn runs_on_host(
    pool: &PgPool,
    agent_id: Uuid,
    since: OffsetDateTime,
    limit: i64,
) -> DbResult<Vec<HostRun>> {
    Ok(sqlx::query_as(
        "SELECT t.job_id, j.name, t.status, t.plan_changes, t.started_at, t.finished_at, t.reboot_required, t.error, \
           r.status AS reboot, r.delivered_at AS reboot_at \
         FROM patch_job_targets t JOIN patch_jobs j ON j.id = t.job_id \
         LEFT JOIN agent_jobs r ON r.agent_id = t.agent_id AND r.id::text = t.verification->>'reboot_job' \
         WHERE t.agent_id = $1 AND COALESCE(t.started_at, t.dispatched_at) >= $2 \
         ORDER BY COALESCE(t.started_at, t.dispatched_at) DESC, t.id DESC LIMIT $3",
    )
    .bind(agent_id)
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct PatchTarget {
    pub id: i64,
    pub agent_id: Uuid,
    pub hostname: String,
    pub os_name: Option<String>,
    /// `rpm` or `deb`.
    pub os_family: Option<String>,
    pub criticality: String,
    pub status: String,
    pub batch: Option<i32>,
    pub plan_digest: Option<String>,
    pub plan_changes: Option<i32>,
    pub plan_removals: Option<i32>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub planned_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub dispatched_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
    pub exit_code: Option<i32>,
    pub reboot_required: Option<bool>,
    pub error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub verified_at: Option<OffsetDateTime>,
    /// Services on the host that, as of now, still use files an update
    /// replaced; null when the agent did not check.
    pub services_to_restart: Option<i64>,
}

const TARGET_COLS: &str = "t.id, t.agent_id, a.hostname, os.name AS os_name, os.family AS os_family, a.criticality, t.status, t.batch, \
    t.plan_digest, t.plan_changes, t.plan_removals, t.planned_at, t.dispatched_at, t.started_at, \
    t.finished_at, t.exit_code, t.reboot_required, t.error, t.verified_at, \
    (SELECT count(*) FILTER (WHERE cardinality(s.outdated_files) > 0) FROM host_services s \
     WHERE s.agent_id = a.id HAVING count(s.outdated_files) > 0) AS services_to_restart \
    FROM patch_job_targets t JOIN agents a ON a.id = t.agent_id \
    LEFT JOIN operating_systems os ON os.id = a.operating_system_id";

pub async fn targets(pool: &PgPool, job_id: Uuid) -> DbResult<Vec<PatchTarget>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {TARGET_COLS} WHERE t.job_id = $1 ORDER BY t.batch NULLS LAST, a.hostname LIMIT 5000"
    )))
    .bind(job_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Transaction {
    pub action: String,
    pub package: String,
    pub arch: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct TargetDetail {
    #[serde(flatten)]
    pub target: PatchTarget,
    #[schema(value_type = Option<Object>)]
    pub selection: Option<serde_json::Value>,
    #[schema(value_type = Option<Object>)]
    pub plan: Option<serde_json::Value>,
    pub output: Option<String>,
    #[schema(value_type = Option<Object>)]
    pub verification: Option<serde_json::Value>,
    /// Checks of the host's groups for this job.
    #[schema(value_type = Vec<Object>)]
    pub health_checks: serde_json::Value,
    /// `before` and `after` patching: per check `ok` and `detail`. `skipped`
    /// when the agent is too old for checks.
    #[schema(value_type = Option<Object>)]
    pub health: Option<serde_json::Value>,
    pub transaction: Vec<Transaction>,
}

pub async fn target_detail(pool: &PgPool, job_id: Uuid, target_id: i64) -> DbResult<TargetDetail> {
    let target: PatchTarget = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {TARGET_COLS} WHERE t.job_id = $1 AND t.id = $2"
    )))
    .bind(job_id)
    .bind(target_id)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)?;
    #[derive(FromRow)]
    struct Row {
        selection: Option<serde_json::Value>,
        plan: Option<serde_json::Value>,
        output: Option<String>,
        verification: Option<serde_json::Value>,
        health_checks: serde_json::Value,
        health: Option<serde_json::Value>,
    }
    let row: Row = sqlx::query_as(
        "SELECT selection, plan, output, verification, health_checks, health \
         FROM patch_job_targets WHERE id = $1",
    )
    .bind(target_id)
    .fetch_one(pool)
    .await?;
    let transaction = sqlx::query_as(
        "SELECT action, package, arch, from_version, to_version FROM patch_transactions \
         WHERE target_id = $1 ORDER BY package, arch, id",
    )
    .bind(target_id)
    .fetch_all(pool)
    .await?;
    Ok(TargetDetail {
        target,
        selection: row.selection,
        plan: row.plan,
        output: row.output,
        verification: row.verification,
        health_checks: row.health_checks,
        health: row.health,
        transaction,
    })
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Approval {
    pub username: Option<String>,
    pub decision: String,
    pub comment: Option<String>,
    /// Target id to the plan digest that was approved for it.
    #[schema(value_type = Object)]
    pub plan_digests: Json<serde_json::Value>,
    pub reboot_authorized: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub decided_at: OffsetDateTime,
}

pub async fn approvals(pool: &PgPool, job_id: Uuid) -> DbResult<Vec<Approval>> {
    Ok(sqlx::query_as(
        "SELECT u.username, p.decision, p.comment, p.plan_digests, p.reboot_authorized, p.decided_at \
         FROM patch_approvals p LEFT JOIN users u ON u.id = p.user_id \
         WHERE p.job_id = $1 ORDER BY p.decided_at",
    )
    .bind(job_id)
    .fetch_all(pool)
    .await?)
}

/// Whether any host's plan installs, upgrades or removes a kernel.
pub async fn plans_touch_kernel(pool: &PgPool, job_id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM patch_job_targets t, jsonb_array_elements(t.plan->'changes') c \
           WHERE t.job_id = $1 AND (c->>'name' ~ '^kernel(-core|-modules)?$' \
             OR c->>'name' ~ '^linux-image-'))",
    )
    .bind(job_id)
    .fetch_one(pool)
    .await?)
}

// ---------------------------------------------------------------- selection

/// Packages on a host that fix these CVEs, from its open findings with a
/// released fix.
pub async fn packages_for_cves<'e>(
    db: impl PgExecutor<'e>,
    agent_id: Uuid,
    cves: &[String],
) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT package FROM vulnerability_assessments \
         WHERE agent_id = $1 AND cve_id = ANY($2) AND resolved_at IS NULL AND fix_available \
         ORDER BY package",
    )
    .bind(agent_id)
    .bind(cves)
    .fetch_all(db)
    .await?)
}

/// Installed packages on a Debian or Ubuntu host built from the source
/// packages these advisories fix.
pub async fn packages_for_deb_advisories<'e>(
    db: impl PgExecutor<'e>,
    agent_id: Uuid,
    advisories: &[String],
) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT p.name FROM package_inventory p \
         JOIN advisory_packages ap ON ap.package = COALESCE(p.source_name, p.name) \
         WHERE p.agent_id = $1 AND ap.advisory_id = ANY($2) ORDER BY p.name",
    )
    .bind(agent_id)
    .bind(advisories)
    .fetch_all(db)
    .await?)
}

// ---------------------------------------------------------------- agent queue

pub async fn has_queued<'e>(db: impl PgExecutor<'e>, agent_id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_jobs WHERE agent_id = $1 AND status = 'queued' \
           AND deadline > now())",
    )
    .bind(agent_id)
    .fetch_one(db)
    .await?)
}

/// The next job for an agent, marked delivered. Expired queued jobs are
/// closed first. Benchmark scans wait until nothing else is queued.
pub async fn take_next(
    conn: &mut PgConnection,
    agent_id: Uuid,
) -> DbResult<Option<(Uuid, Operation, OffsetDateTime)>> {
    expire_queued(&mut *conn, Some(agent_id)).await?;
    let row: Option<(Uuid, Json<Operation>, OffsetDateTime)> = sqlx::query_as(
        "UPDATE agent_jobs SET status = 'delivered', delivered_at = now() \
         WHERE id = (SELECT id FROM agent_jobs WHERE agent_id = $1 AND status = 'queued' \
                       AND EXISTS (SELECT 1 FROM agents a JOIN tenants x ON x.id = a.tenant_id \
                                   WHERE a.id = $1 AND x.is_active) \
                     ORDER BY kind = 'benchmark_scan', created_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
         RETURNING id, operation, deadline",
    )
    .bind(agent_id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((id, _, _)) = &row {
        sqlx::query(
            "UPDATE patch_job_targets t SET started_at = COALESCE(t.started_at, now()), \
               status = CASE WHEN t.status = 'queued' THEN 'running' ELSE t.status END \
             FROM agent_jobs aj WHERE aj.id = $1 AND t.id = aj.target_id AND aj.kind = 'apply'",
        )
        .bind(id)
        .execute(&mut *conn)
        .await?;
        super::benchmarks::started(&mut *conn, *id).await?;
        super::restarts::started(&mut *conn, *id).await?;
        super::runbooks::started(conn, *id).await?;
    }
    Ok(row.map(|(id, op, deadline)| (id, op.0, deadline)))
}

/// Close queued jobs past their deadline; their targets fail with a reason.
/// A dry-run is not late while its host is busy with a benchmark scan, and a
/// service restart, runbook, reboot or health check not while its host is busy with
/// any other job. What a policy approved is late in any case, because its
/// maintenance window may have closed.
pub async fn expire_queued(conn: &mut PgConnection, agent_id: Option<Uuid>) -> DbResult<u64> {
    let expired: Vec<(Option<i64>, String)> = sqlx::query_as(
        "UPDATE agent_jobs q SET status = 'expired', completed_at = now() \
         WHERE q.status = 'queued' AND q.deadline <= now() AND ($1::uuid IS NULL OR q.agent_id = $1) \
           AND NOT (q.kind = 'dry_run' AND EXISTS (SELECT 1 FROM agent_jobs s \
             WHERE s.agent_id = q.agent_id AND s.kind = 'benchmark_scan' AND s.status = 'delivered')) \
           AND NOT (q.kind IN ('restart_services', 'reboot', 'check_health', 'run_steps') AND EXISTS (SELECT 1 FROM agent_jobs s \
             WHERE s.agent_id = q.agent_id AND s.status = 'delivered' AND s.delivered_at > now() - interval '1 day') \
             AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.id = q.decision_id AND d.basis = 'policy')) \
         RETURNING q.target_id, q.kind",
    )
    .bind(agent_id)
    .fetch_all(&mut *conn)
    .await?;
    for (target, kind) in &expired {
        let Some(target) = target else { continue };
        let (status, msg) = if kind == "dry_run" {
            (
                "plan_failed",
                "The host did not collect its dry-run before the deadline (offline?).",
            )
        } else {
            (
                "timed_out",
                "The host did not collect the job before the deadline (offline?).",
            )
        };
        let job: Option<Uuid> = sqlx::query_scalar(
            "UPDATE patch_job_targets SET status = $2, error = $3, finished_at = now() \
             WHERE id = $1 AND status IN ('planning', 'queued') RETURNING job_id",
        )
        .bind(target)
        .bind(status)
        .bind(msg)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(job) = job {
            refresh_planning(&mut *conn, job).await?;
        }
    }
    Ok(expired.len() as u64)
}

/// What a stored result changed, for the audit trail.
#[derive(Debug, Clone, Serialize)]
pub struct Completed {
    pub kind: String,
    pub job_id: Option<Uuid>,
    pub target_id: Option<i64>,
    pub target_status: Option<String>,
}

/// Store an agent's result. `None` when the job is unknown, not this
/// agent's, or not awaiting a result (the agent then drops it).
pub async fn complete(
    conn: &mut PgConnection,
    agent_id: Uuid,
    r: &JobResult,
) -> DbResult<Option<Completed>> {
    let row: Option<(String, Option<i64>)> = sqlx::query_as(
        "UPDATE agent_jobs SET status = 'completed', completed_at = now(), outcome = $3, result = $4 \
         WHERE id = $1 AND agent_id = $2 AND status = 'delivered' RETURNING kind, target_id",
    )
    .bind(r.job_id)
    .bind(agent_id)
    .bind(r.outcome.as_str())
    .bind(Json(serde_json::json!({
        "exit_code": r.exit_code,
        "error": r.error,
        "reboot_required": r.reboot_required,
        "started_at": r.started_at,
        "finished_at": r.finished_at,
    })))
    .fetch_optional(&mut *conn)
    .await?;
    let Some((kind, target_id)) = row else {
        return Ok(None);
    };
    // The agent runs one job at a time, so these may have waited for this one.
    sqlx::query(
        "UPDATE agent_jobs SET deadline = greatest(deadline, now() + $2) \
         WHERE agent_id = $1 AND status = 'queued' \
           AND kind IN ('restart_services', 'reboot', 'check_health', 'run_steps') \
           AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.id = decision_id AND d.basis = 'policy')",
    )
    .bind(agent_id)
    .bind(super::restarts::GRACE)
    .execute(&mut *conn)
    .await?;
    if kind == "benchmark_scan" {
        super::benchmarks::finish(&mut *conn, r).await?;
    }
    if kind == "restart_services" {
        super::restarts::finish(&mut *conn, r).await?;
    }
    if kind == "run_steps" {
        super::runbooks::finish(&mut *conn, r).await?;
    }
    let Some(target_id) = target_id else {
        return Ok(Some(Completed {
            kind,
            job_id: None,
            target_id: None,
            target_status: None,
        }));
    };
    let plan_json = r
        .plan
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| DbError::Conflict(format!("plan: {e}")))?;
    let (digest, changes, removals) = r
        .plan
        .as_ref()
        .map(|p: &Plan| {
            (
                Some(p.digest.clone()),
                Some(p.changes.len() as i32),
                Some(p.removals() as i32),
            )
        })
        .unwrap_or((None, None, None));
    let status = match (kind.as_str(), r.outcome) {
        ("dry_run", JobOutcome::Succeeded) if changes == Some(0) => "nothing_to_do",
        ("dry_run", JobOutcome::Succeeded) => "planned",
        ("dry_run", _) => "plan_failed",
        ("apply", JobOutcome::Succeeded) => "verifying",
        ("apply", JobOutcome::Failed) => "failed",
        ("apply", JobOutcome::PlanChanged) => "plan_changed",
        ("apply", JobOutcome::Rejected) => "rejected",
        // Reboot and other follow-up jobs do not change the target's state.
        _ => "",
    };
    let job_id: Option<Uuid> = if kind == "dry_run" {
        sqlx::query_scalar(
            "UPDATE patch_job_targets SET status = $2, plan = $3, plan_digest = $4, plan_changes = $5, \
               plan_removals = $6, planned_at = now(), error = $7, output = $8 \
             WHERE id = $1 AND status = 'planning' RETURNING job_id",
        )
        .bind(target_id)
        .bind(status)
        .bind(plan_json.map(Json))
        .bind(digest)
        .bind(changes)
        .bind(removals)
        .bind(&r.error)
        .bind(&r.output)
        .fetch_optional(&mut *conn)
        .await?
    } else if kind == "apply" {
        let id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE patch_job_targets SET status = $2, finished_at = now(), exit_code = $3, \
               reboot_required = $4, error = $5, output = $6, \
               verification = CASE WHEN $7::jsonb IS NOT NULL \
                 THEN jsonb_build_object('new_plan', $7::jsonb) ELSE verification END \
             WHERE id = $1 AND status IN ('queued', 'running', 'timed_out') RETURNING job_id",
        )
        .bind(target_id)
        .bind(status)
        .bind(r.exit_code)
        .bind(r.reboot_required)
        .bind(&r.error)
        .bind(&r.output)
        .bind(
            (r.outcome == JobOutcome::PlanChanged)
                .then(|| plan_json.map(Json))
                .flatten(),
        )
        .fetch_optional(&mut *conn)
        .await?;
        if id.is_some() && !r.transaction.is_empty() {
            sqlx::query(
                "INSERT INTO patch_transactions (target_id, action, package, arch, from_version, to_version) \
                 SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])",
            )
            .bind(target_id)
            .bind(r.transaction.iter().map(|c| c.action.as_str()).collect::<Vec<_>>())
            .bind(r.transaction.iter().map(|c| c.name.as_str()).collect::<Vec<_>>())
            .bind(r.transaction.iter().map(|c| c.arch.as_str()).collect::<Vec<_>>())
            .bind(r.transaction.iter().map(|c| c.from.as_deref()).collect::<Vec<_>>())
            .bind(r.transaction.iter().map(|c| c.to.as_deref()).collect::<Vec<_>>())
            .execute(&mut *conn)
            .await?;
        }
        id
    } else {
        sqlx::query_scalar("SELECT job_id FROM patch_job_targets WHERE id = $1")
            .bind(target_id)
            .fetch_optional(&mut *conn)
            .await?
    };
    if matches!(kind.as_str(), "apply" | "check_health") && !r.health.is_empty() {
        let when = if kind == "apply" { "before" } else { "after" };
        let found = serde_json::to_value(&r.health)
            .map_err(|e| DbError::Conflict(format!("health: {e}")))?;
        sqlx::query(
            "UPDATE patch_job_targets SET health = COALESCE(health, '{}') || jsonb_build_object($2::text, $3::jsonb) \
             WHERE id = $1",
        )
        .bind(target_id)
        .bind(when)
        .bind(Json(found))
        .execute(&mut *conn)
        .await?;
    }
    if kind == "dry_run"
        && let Some(job) = job_id
    {
        refresh_planning(&mut *conn, job).await?;
    }
    Ok(Some(Completed {
        kind,
        job_id,
        target_id: Some(target_id),
        target_status: (!status.is_empty()).then(|| status.to_owned()),
    }))
}

/// Hosts named for a new job: id, package manager and status.
pub async fn target_hosts<'e>(
    db: impl PgExecutor<'e>,
    ids: &[Uuid],
) -> DbResult<Vec<(Uuid, Option<String>, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, package_manager, status FROM agents WHERE id = ANY($1) ORDER BY hostname",
    )
    .bind(ids)
    .fetch_all(db)
    .await?)
}

/// Patch job counts for the dashboard.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct JobSummary {
    pub total: i64,
    pub planning: i64,
    pub awaiting_approval: i64,
    pub approved: i64,
    pub running: i64,
    pub completed: i64,
    pub completed_with_failures: i64,
    pub failed: i64,
    pub cancelled: i64,
    /// Approved or running jobs bound to a maintenance window.
    pub scheduled: i64,
}

pub async fn summary(pool: &PgPool, allowed: Option<&[Uuid]>) -> DbResult<JobSummary> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) AS total, \
           count(*) FILTER (WHERE status = 'planning') AS planning, \
           count(*) FILTER (WHERE status = 'awaiting_approval') AS awaiting_approval, \
           count(*) FILTER (WHERE status = 'approved') AS approved, \
           count(*) FILTER (WHERE status = 'running') AS running, \
           count(*) FILTER (WHERE status = 'completed') AS completed, \
           count(*) FILTER (WHERE status = 'completed_with_failures') AS completed_with_failures, \
           count(*) FILTER (WHERE status = 'failed') AS failed, \
           count(*) FILTER (WHERE status IN ('cancelled', 'rejected')) AS cancelled, \
           count(*) FILTER (WHERE maintenance_window_id IS NOT NULL \
             AND status IN ('approved', 'running')) AS scheduled \
         FROM patch_jobs j WHERE {}",
        visible("$1")
    )))
    .bind(allowed)
    .fetch_one(pool)
    .await?)
}

/// Patch jobs per status (metrics). Statuses with no jobs are absent.
pub async fn job_status_counts(pool: &PgPool) -> DbResult<Vec<(String, i64)>> {
    Ok(
        sqlx::query_as("SELECT status, count(*) FROM patch_jobs GROUP BY status")
            .fetch_all(pool)
            .await?,
    )
}

/// Patch job targets per status (metrics). Statuses with no targets are absent.
pub async fn target_status_counts(pool: &PgPool) -> DbResult<Vec<(String, i64)>> {
    Ok(
        sqlx::query_as("SELECT status, count(*) FROM patch_job_targets GROUP BY status")
            .fetch_all(pool)
            .await?,
    )
}
