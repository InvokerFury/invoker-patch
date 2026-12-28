//! Reports sent by email on a schedule.

use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Schedule {
    pub id: Uuid,
    #[serde(skip)]
    pub tenant_id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub kind: String,
    pub format: String,
    pub group_id: Option<Uuid>,
    pub environment: Option<String>,
    pub severity: Option<String>,
    pub period_days: Option<i32>,
    /// Percent, for availability.
    pub target: Option<f64>,
    /// daily, weekly or monthly.
    pub frequency: String,
    /// 1 = Monday.
    pub weekday: Option<i32>,
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    pub timezone: String,
    pub channel_id: Uuid,
    pub channel_name: String,
    /// Empty: the recipients of the channel.
    pub recipients: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub next_run_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_run_at: Option<OffsetDateTime>,
    /// sent, retrying or failed.
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    #[serde(skip)]
    pub attempts: i32,
}

/// The part of a schedule that users edit.
#[derive(Debug, Clone)]
pub struct Definition {
    pub name: String,
    pub enabled: bool,
    pub kind: String,
    pub format: String,
    pub group_id: Option<Uuid>,
    pub environment: Option<String>,
    pub severity: Option<String>,
    pub period_days: Option<i32>,
    /// Percent, for availability.
    pub target: Option<f64>,
    pub frequency: String,
    pub weekday: Option<i32>,
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    pub timezone: String,
    pub channel_id: Uuid,
    pub recipients: Vec<String>,
}

const COLS: &str = "s.id, s.tenant_id, s.name, s.enabled, s.kind, s.format, s.group_id, s.environment, s.severity, \
    s.period_days, s.target, s.frequency, s.weekday, s.month_day, s.hour, s.minute, s.timezone, s.channel_id, \
    c.name AS channel_name, s.recipients, s.next_run_at, s.last_run_at, s.last_status, s.last_error, \
    s.attempts";

pub async fn list(pool: &PgPool) -> DbResult<Vec<Schedule>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM report_schedules s JOIN notification_channels c ON c.id = s.channel_id \
         ORDER BY lower(s.name)"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<Schedule> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM report_schedules s JOIN notification_channels c ON c.id = s.channel_id \
         WHERE s.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

/// Whether PostgreSQL knows the time zone, e.g. `Asia/Jakarta`.
pub async fn valid_timezone(pool: &PgPool, tz: &str) -> DbResult<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)")
            .bind(tz)
            .fetch_one(pool)
            .await?,
    )
}

/// Create (`id` is new) or change a schedule and compute its next run.
/// Returns false when a schedule to change does not exist.
pub async fn save(
    conn: &mut PgConnection,
    id: Uuid,
    d: &Definition,
    created_by: Option<Uuid>,
) -> DbResult<bool> {
    let sql = if created_by.is_some() {
        "INSERT INTO report_schedules (id, name, enabled, kind, format, group_id, environment, severity, \
           period_days, frequency, weekday, month_day, hour, minute, timezone, channel_id, recipients, \
           created_by, target, next_run_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, \
           schedule_next_run($10, $11, $12, $13, $14, $15, now()))"
    } else {
        "UPDATE report_schedules SET name = $2, enabled = $3, kind = $4, format = $5, group_id = $6, \
           environment = $7, severity = $8, period_days = $9, target = $19, frequency = $10, weekday = $11, \
           month_day = $12, hour = $13, minute = $14, timezone = $15, channel_id = $16, \
           recipients = $17, created_by = COALESCE($18, created_by), attempts = 0, updated_at = now(), \
           next_run_at = schedule_next_run($10, $11, $12, $13, $14, $15, now()) \
         WHERE id = $1"
    };
    let n = sqlx::query(sql)
        .bind(id)
        .bind(&d.name)
        .bind(d.enabled)
        .bind(&d.kind)
        .bind(&d.format)
        .bind(d.group_id)
        .bind(&d.environment)
        .bind(&d.severity)
        .bind(d.period_days)
        .bind(&d.frequency)
        .bind(d.weekday)
        .bind(d.month_day)
        .bind(d.hour)
        .bind(d.minute)
        .bind(&d.timezone)
        .bind(d.channel_id)
        .bind(&d.recipients)
        .bind(created_by)
        .bind(d.target)
        .execute(conn)
        .await
        .map_err(DbError::classify)?
        .rows_affected();
    Ok(n == 1)
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let n = sqlx::query("DELETE FROM report_schedules WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Make the worker send the report now. False when the schedule is disabled.
pub async fn run_now(conn: &mut PgConnection, id: Uuid) -> DbResult<bool> {
    let n = sqlx::query(
        "UPDATE report_schedules SET next_run_at = now(), attempts = 0 WHERE id = $1 AND enabled",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Claim one due schedule for `lock_secs`; another worker takes it over
/// when this one dies.
pub async fn claim_due(pool: &PgPool, lock_secs: i64) -> DbResult<Option<Schedule>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH claimed AS (UPDATE report_schedules SET attempts = attempts + 1, last_run_at = now(), \
             locked_until = now() + make_interval(secs => $1) \
           WHERE id = (SELECT id FROM report_schedules WHERE enabled AND next_run_at <= now() \
             AND tenant_id IN (SELECT x.id FROM tenants x WHERE x.is_active) \
             AND (locked_until IS NULL OR locked_until < now()) \
             ORDER BY next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
           RETURNING *) \
         SELECT {COLS} FROM claimed s JOIN notification_channels c ON c.id = s.channel_id"
    )))
    .bind(lock_secs as f64)
    .fetch_optional(pool)
    .await?)
}

/// Record the outcome. With `retry_at` the same run is tried again;
/// otherwise the next regular run is planned.
pub async fn finish(
    conn: &mut PgConnection,
    id: Uuid,
    error: Option<&str>,
    retry_at: Option<OffsetDateTime>,
) -> DbResult<()> {
    let status = match (error, retry_at) {
        (None, _) => "sent",
        (Some(_), Some(_)) => "retrying",
        (Some(_), None) => "failed",
    };
    sqlx::query(
        "UPDATE report_schedules SET last_status = $2, last_error = left($3, 1000), locked_until = NULL, \
           attempts = CASE WHEN $4::timestamptz IS NULL THEN 0 ELSE attempts END, \
           next_run_at = COALESCE($4, schedule_next_run(frequency, weekday, month_day, hour, minute, \
             timezone, now())) \
         WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(error)
    .bind(retry_at)
    .execute(conn)
    .await?;
    Ok(())
}
