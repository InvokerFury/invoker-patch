//! Patch schedules: patch jobs created and planned per host group on a
//! rhythm. Approval stays with a person.

use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Schedule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub group_id: Uuid,
    pub group_name: String,
    /// all, security or kernel.
    pub selection: String,
    pub allow_removals: bool,
    pub reboot: String,
    pub maintenance_window_id: Option<Uuid>,
    pub maintenance_window: Option<String>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    /// The approval also starts the job, in its maintenance window.
    pub auto_start: bool,
    /// daily, weekly or monthly.
    pub frequency: String,
    /// 1 = Monday.
    pub weekday: Option<i32>,
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    pub timezone: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub next_run_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_run_at: Option<OffsetDateTime>,
    /// planned, skipped or failed.
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    /// Who last saved it; this user cannot approve its jobs.
    pub owner_id: Uuid,
    pub owner_name: String,
    pub last_job_id: Option<Uuid>,
    pub last_job_status: Option<String>,
}

/// The part of a schedule that users edit.
#[derive(Debug, Clone)]
pub struct Definition {
    pub name: String,
    pub enabled: bool,
    pub group_id: Uuid,
    pub selection: String,
    pub allow_removals: bool,
    pub reboot: String,
    pub maintenance_window_id: Option<Uuid>,
    pub canary_count: i32,
    pub batch_size: i32,
    pub max_parallel: i32,
    pub max_failures: i32,
    pub apply_timeout_minutes: i32,
    pub auto_start: bool,
    pub frequency: String,
    pub weekday: Option<i32>,
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    pub timezone: String,
}

const SELECT: &str = "SELECT s.id, s.name, s.enabled, s.group_id, g.name AS group_name, s.selection, \
    s.allow_removals, s.reboot, s.maintenance_window_id, w.name AS maintenance_window, s.canary_count, \
    s.batch_size, s.max_parallel, s.max_failures, s.apply_timeout_minutes, s.auto_start, s.frequency, \
    s.weekday, s.month_day, s.hour, s.minute, s.timezone, s.next_run_at, s.last_run_at, s.last_status, \
    s.last_error, s.owner_id, u.username AS owner_name, j.id AS last_job_id, j.status AS last_job_status \
    FROM patch_schedules s \
    JOIN host_groups g ON g.id = s.group_id \
    JOIN users u ON u.id = s.owner_id \
    LEFT JOIN maintenance_windows w ON w.id = s.maintenance_window_id \
    LEFT JOIN LATERAL (SELECT id, status FROM patch_jobs WHERE schedule_id = s.id \
      ORDER BY created_at DESC LIMIT 1) j ON TRUE";

pub async fn list(pool: &PgPool) -> DbResult<Vec<Schedule>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} ORDER BY lower(s.name)"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<Schedule> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE s.id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

/// Create (`create`) or change a schedule and compute its next run. `owner`
/// is the user saving it. False when a schedule to change does not exist.
pub async fn save(
    conn: &mut PgConnection,
    id: Uuid,
    d: &Definition,
    owner: Uuid,
    create: bool,
) -> DbResult<bool> {
    let sql = if create {
        "INSERT INTO patch_schedules (id, name, enabled, group_id, selection, allow_removals, reboot, \
           maintenance_window_id, canary_count, batch_size, max_parallel, max_failures, \
           apply_timeout_minutes, auto_start, frequency, weekday, month_day, hour, minute, timezone, \
           owner_id, next_run_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, \
           $20, $21, schedule_next_run($15, $16, $17, $18, $19, $20, now()))"
    } else {
        "UPDATE patch_schedules SET name = $2, enabled = $3, group_id = $4, selection = $5, \
           allow_removals = $6, reboot = $7, maintenance_window_id = $8, canary_count = $9, \
           batch_size = $10, max_parallel = $11, max_failures = $12, apply_timeout_minutes = $13, \
           auto_start = $14, frequency = $15, weekday = $16, month_day = $17, hour = $18, minute = $19, \
           timezone = $20, owner_id = $21, updated_at = now(), \
           next_run_at = schedule_next_run($15, $16, $17, $18, $19, $20, now()) \
         WHERE id = $1"
    };
    let n = sqlx::query(sql)
        .bind(id)
        .bind(&d.name)
        .bind(d.enabled)
        .bind(d.group_id)
        .bind(&d.selection)
        .bind(d.allow_removals)
        .bind(&d.reboot)
        .bind(d.maintenance_window_id)
        .bind(d.canary_count)
        .bind(d.batch_size)
        .bind(d.max_parallel)
        .bind(d.max_failures)
        .bind(d.apply_timeout_minutes)
        .bind(d.auto_start)
        .bind(&d.frequency)
        .bind(d.weekday)
        .bind(d.month_day)
        .bind(d.hour)
        .bind(d.minute)
        .bind(&d.timezone)
        .bind(owner)
        .execute(conn)
        .await
        .map_err(DbError::classify)?
        .rows_affected();
    Ok(n == 1)
}

/// Delete a schedule. Jobs it created stay.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let n = sqlx::query("DELETE FROM patch_schedules WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Make the worker create the job now. False when the schedule is disabled.
pub async fn run_now(conn: &mut PgConnection, id: Uuid) -> DbResult<bool> {
    let n = sqlx::query("UPDATE patch_schedules SET next_run_at = now() WHERE id = $1 AND enabled")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    Ok(n == 1)
}

pub async fn due(pool: &PgPool) -> DbResult<Vec<(Uuid, Uuid)>> {
    Ok(sqlx::query_as(
        "SELECT id, tenant_id FROM patch_schedules WHERE enabled AND next_run_at <= now() ORDER BY next_run_at",
    )
    .fetch_all(pool)
    .await?)
}

/// Lock a schedule that is still due; `None` when another worker has it.
pub async fn lock_due(conn: &mut PgConnection, id: Uuid) -> DbResult<Option<Schedule>> {
    let locked: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM patch_schedules WHERE id = $1 AND enabled AND next_run_at <= now() \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    match locked {
        Some(id) => Ok(Some(get(conn, id).await?)),
        None => Ok(None),
    }
}

/// Today in the schedule's time zone, for the job's name.
pub async fn local_date(conn: &mut PgConnection, timezone: &str) -> DbResult<String> {
    Ok(
        sqlx::query_scalar("SELECT to_char(now() AT TIME ZONE $1, 'YYYY-MM-DD')")
            .bind(timezone)
            .fetch_one(conn)
            .await?,
    )
}

/// Jobs of this schedule that are not finished: (id, status).
pub async fn open_jobs(conn: &mut PgConnection, id: Uuid) -> DbResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, status FROM patch_jobs WHERE schedule_id = $1 \
           AND status IN ('planning', 'awaiting_approval', 'approved', 'running') \
         ORDER BY created_at FOR UPDATE",
    )
    .bind(id)
    .fetch_all(conn)
    .await?)
}

/// Active members of a group and whether each has reported its package
/// manager, without which it cannot plan.
pub async fn members(conn: &mut PgConnection, group: Uuid) -> DbResult<Vec<(Uuid, bool)>> {
    Ok(sqlx::query_as(
        "SELECT a.id, a.package_manager IS NOT NULL FROM host_group_members m \
         JOIN agents a ON a.id = m.agent_id AND a.status = 'active' \
         WHERE m.group_id = $1 ORDER BY a.id",
    )
    .bind(group)
    .fetch_all(conn)
    .await?)
}

/// Tie a new job to its schedule.
pub async fn attach(
    conn: &mut PgConnection,
    job: Uuid,
    schedule: Uuid,
    auto_start: bool,
) -> DbResult<()> {
    sqlx::query("UPDATE patch_jobs SET schedule_id = $2, auto_start = $3 WHERE id = $1")
        .bind(job)
        .bind(schedule)
        .bind(auto_start)
        .execute(conn)
        .await?;
    Ok(())
}

/// Record how a run went and plan the next one.
pub async fn finish(
    conn: &mut PgConnection,
    id: Uuid,
    status: &str,
    detail: Option<&str>,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE patch_schedules SET last_run_at = now(), last_status = $2, last_error = left($3, 1000), \
           next_run_at = schedule_next_run(frequency, weekday, month_day, hour, minute, timezone, now()) \
         WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(detail)
    .execute(conn)
    .await?;
    Ok(())
}

/// Claim the jobs whose approvers have not been told yet:
/// (id, name, hosts with a plan, who may not approve).
pub async fn take_unannounced(
    conn: &mut PgConnection,
) -> DbResult<Vec<(Uuid, String, i64, String)>> {
    Ok(sqlx::query_as(
        "UPDATE patch_jobs j SET approval_notified_at = now() FROM users u \
         WHERE u.id = j.created_by AND j.id IN (SELECT id FROM patch_jobs \
             WHERE status = 'awaiting_approval' AND approval_notified_at IS NULL \
             FOR UPDATE SKIP LOCKED) \
         RETURNING j.id, j.name, (SELECT count(*) FROM patch_job_targets t \
             WHERE t.job_id = j.id AND t.status = 'planned'), u.username",
    )
    .fetch_all(conn)
    .await?)
}
