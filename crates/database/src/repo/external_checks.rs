//! Checks that the server makes itself, what they found last, and how
//! websites and ports did by hour.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::maintenance::CHECK_SECS;
use crate::{DbError, DbResult};

/// Checks of one customer.
pub const MAX_CHECKS: i64 = 100;
/// Failures in a row that count as a problem.
pub const FAILURES: i16 = 2;
/// After a first failure the check is made again this soon.
const AGAIN_SECS: i32 = 60;
/// Without an answer from a registry it is asked again after this time.
const UNKNOWN_SECS: i32 = 3600;
/// A worker that does not finish within this time is gone.
const LEASE_SECS: f64 = 180.0;

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct ExternalCheck {
    pub id: Uuid,
    pub name: String,
    /// `kind` is `website`, `port`, `certificate` or `domain`.
    #[schema(value_type = Object)]
    pub target: Json<serde_json::Value>,
    /// Of the alert: `low`, `medium`, `high` or `critical`.
    pub severity: String,
    pub interval_secs: i32,
    pub enabled: bool,
    pub updater_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
    /// `ok`, `failing` or `unknown` (a registry gives no answer). Empty
    /// before the first check.
    pub state: Option<String>,
    pub detail: Option<String>,
    /// End of the certificate or registration.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub expires_at: Option<OffsetDateTime>,
    pub response_ms: Option<i32>,
    /// Since when it has this state.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub since: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub checked_at: Option<OffsetDateTime>,
    /// Percent of the checked time in which a website or port answered.
    /// Empty when it was not checked.
    pub uptime_day: Option<f64>,
    pub uptime_month: Option<f64>,
}

const SELECT: &str = "SELECT c.id, c.name, c.target, c.severity, c.interval_secs, c.enabled, c.updater_name, \
       c.updated_at, c.state, c.detail, c.expires_at, c.response_ms, c.since, c.checked_at, \
       u.day AS uptime_day, u.month AS uptime_month \
     FROM external_checks c CROSS JOIN LATERAL (SELECT \
         100.0::float8 * sum(h.up_secs) FILTER (WHERE h.hour > now() - interval '24 hours') \
           / nullif(sum(h.up_secs + h.down_secs) FILTER (WHERE h.hour > now() - interval '24 hours'), 0) AS day, \
         100.0::float8 * sum(h.up_secs) / nullif(sum(h.up_secs + h.down_secs), 0) AS month \
       FROM external_check_hours h WHERE h.check_id = c.id AND h.hour > now() - interval '30 days') u";

/// All checks, problems first.
pub async fn list(pool: &PgPool) -> DbResult<Vec<ExternalCheck>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} ORDER BY c.enabled DESC, array_position(ARRAY['failing', 'unknown'], c.state), lower(c.name)"
    )))
    .fetch_all(pool)
    .await?)
}

/// One check, locked against changes by others.
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> DbResult<ExternalCheck> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE c.id = $1 FOR UPDATE OF c"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

#[derive(Debug)]
pub struct CheckInput<'a> {
    pub name: &'a str,
    pub target: serde_json::Value,
    pub severity: &'a str,
    pub interval_secs: i32,
    pub enabled: bool,
}

/// Create (`id` is `None`) or replace a check, and make it soon. What was
/// found for another target is deleted with the change.
pub async fn save(
    conn: &mut PgConnection,
    id: Option<Uuid>,
    c: &CheckInput<'_>,
    user: &str,
) -> DbResult<Uuid> {
    if let Some(id) = id {
        // Turned on again: what was found before says nothing about today.
        sqlx::query(
            "UPDATE external_checks SET state = NULL, failures = 0, detail = NULL, response_ms = NULL, \
               since = NULL WHERE id = $1 AND NOT enabled AND $2",
        )
        .bind(id)
        .bind(c.enabled)
        .execute(&mut *conn)
        .await?;
        let changed = sqlx::query(
            "UPDATE external_checks SET state = NULL, failures = 0, detail = NULL, expires_at = NULL, \
               response_ms = NULL, since = NULL, checked_at = NULL WHERE id = $1 AND target <> $2",
        )
        .bind(id)
        .bind(&c.target)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if changed > 0 {
            sqlx::query("DELETE FROM external_check_hours WHERE check_id = $1")
                .bind(id)
                .execute(&mut *conn)
                .await?;
        }
    }
    let sql = if id.is_some() {
        "UPDATE external_checks SET name = $2, target = $3, severity = $4, interval_secs = $5, enabled = $6, \
           updater_name = $7, updated_at = now(), next_run_at = now(), claimed_at = NULL WHERE id = $1 RETURNING id"
    } else {
        "INSERT INTO external_checks (id, name, target, severity, interval_secs, enabled, updater_name) \
         VALUES (COALESCE($1, gen_random_uuid()), $2, $3, $4, $5, $6, $7) RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .bind(c.name)
        .bind(&c.target)
        .bind(c.severity)
        .bind(c.interval_secs)
        .bind(c.enabled)
        .bind(user)
        .fetch_optional(conn)
        .await
        .map_err(DbError::classify)?
        .ok_or(DbError::NotFound)
}

/// How many checks the customer has. Others wait until the transaction ends,
/// so that two at the same time cannot pass the limit.
pub async fn count(conn: &mut PgConnection) -> DbResult<i64> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('external_checks'))")
        .execute(&mut *conn)
        .await?;
    Ok(sqlx::query_scalar("SELECT count(*) FROM external_checks")
        .fetch_one(conn)
        .await?)
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query("DELETE FROM external_checks WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Make a check as soon as a worker is free, but not over and over. False
/// when it is off or was made a moment ago.
pub async fn request_run(conn: &mut PgConnection, id: Uuid, pause_secs: i64) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE external_checks SET next_run_at = now() WHERE id = $1 AND enabled \
           AND (checked_at IS NULL OR checked_at < now() - make_interval(secs => $2))",
    )
    .bind(id)
    .bind(pause_secs as f64)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct CheckHour {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub start: OffsetDateTime,
    /// Percent of the checked time in which it answered.
    pub uptime: Option<f64>,
    /// Mean time until an answer, in milliseconds.
    pub response_ms: Option<f64>,
    pub response_max_ms: Option<i32>,
}

/// The last `days` in steps of `step_hours`, oldest first.
pub async fn history(
    pool: &PgPool,
    id: Uuid,
    days: i32,
    step_hours: i32,
) -> DbResult<Vec<CheckHour>> {
    let known: Option<i32> = sqlx::query_scalar("SELECT 1 FROM external_checks WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    known.ok_or(DbError::NotFound)?;
    Ok(sqlx::query_as(
        "SELECT date_bin(make_interval(hours => $3), hour, 'epoch') AS start, \
           100.0::float8 * sum(up_secs) / nullif(sum(up_secs + down_secs), 0) AS uptime, \
           sum(ms_sum)::float8 / nullif(sum(answers), 0) AS response_ms, \
           CASE WHEN sum(answers) > 0 THEN max(ms_max) END AS response_max_ms \
         FROM external_check_hours WHERE check_id = $1 AND hour > now() - make_interval(days => $2) \
         GROUP BY 1 ORDER BY 1",
    )
    .bind(id)
    .bind(days)
    .bind(step_hours)
    .fetch_all(pool)
    .await?)
}

pub async fn purge_hours_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM external_check_hours WHERE hour < now() - make_interval(days => $1)",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

// ------------------------------------------------------------------ worker

#[derive(Debug, Clone, FromRow)]
pub struct Due {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub target: Json<serde_json::Value>,
    pub expires_at: Option<OffsetDateTime>,
    /// Which claim it is: a later one makes this one void.
    pub claimed_at: OffsetDateTime,
}

/// Claim up to `max` checks that are due.
pub async fn claim_due(pool: &PgPool, max: i64) -> DbResult<Vec<Due>> {
    Ok(sqlx::query_as(
        "UPDATE external_checks SET claimed_at = clock_timestamp() WHERE id IN ( \
           SELECT id FROM external_checks WHERE enabled AND next_run_at <= now() \
             AND tenant_id IN (SELECT x.id FROM tenants x WHERE x.is_active) \
             AND (claimed_at IS NULL OR claimed_at < now() - make_interval(secs => $1)) \
           ORDER BY next_run_at LIMIT $2 FOR UPDATE SKIP LOCKED) \
         RETURNING id, tenant_id, target, expires_at, claimed_at",
    )
    .bind(LEASE_SECS)
    .bind(max)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// `ok`, `failing` or `unknown`.
    pub state: &'static str,
    pub detail: Option<String>,
    pub expires_at: Option<OffsetDateTime>,
    pub response_ms: Option<i32>,
    /// Whether to count it as time that it was up or down.
    pub counts: bool,
}

/// Store what a claimed check found. Nothing happens when the check was
/// changed, deleted or claimed again in the meantime.
pub async fn finish(pool: &PgPool, due: &Due, o: &Outcome) -> DbResult<bool> {
    // One statement: the hour is written only with the result. The time since
    // the check before counts as what that one found, up to when this one was
    // due: later there was no worker.
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH old AS (SELECT c.id, c.tenant_id, c.state, c.next_run_at AS due, \
             greatest(extract(epoch FROM c.next_run_at - c.checked_at), 0)::int AS secs \
           FROM external_checks c WHERE c.id = $1 AND c.claimed_at = $2 FOR UPDATE), \
         p AS (SELECT *, CASE WHEN state = 'failing' AND secs > 0 THEN {CHECK_SECS} ELSE 0 END AS planned FROM old), \
         c AS (UPDATE external_checks SET state = $3, detail = $4, expires_at = $5, response_ms = $6, \
             failures = CASE $3 WHEN 'ok' THEN 0 WHEN 'failing' THEN least(failures + 1, $7) ELSE failures END, \
             since = CASE WHEN state IS DISTINCT FROM $3 THEN now() ELSE since END, \
             checked_at = now(), claimed_at = NULL, \
             next_run_at = now() + make_interval(secs => CASE \
               WHEN $3 = 'failing' AND failures = 0 THEN least(interval_secs, $8) \
               WHEN $3 = 'unknown' THEN least(interval_secs, $9) ELSE interval_secs END) \
           WHERE id IN (SELECT id FROM old) RETURNING id), \
         h AS (INSERT INTO external_check_hours AS h (check_id, hour, up_secs, down_secs, planned_secs, answers, ms_sum, ms_max) \
           SELECT id, date_trunc('hour', now()), CASE WHEN state = 'ok' THEN COALESCE(secs, 0) ELSE 0 END, \
             CASE WHEN state = 'failing' THEN COALESCE(secs, 0) - planned ELSE 0 END, planned, CASE WHEN $6 IS NULL THEN 0 ELSE 1 END, \
             COALESCE($6, 0), COALESCE($6, 0) FROM p WHERE $10 \
           ON CONFLICT (check_id, hour) DO UPDATE SET up_secs = h.up_secs + EXCLUDED.up_secs, \
             down_secs = h.down_secs + EXCLUDED.down_secs, planned_secs = h.planned_secs + EXCLUDED.planned_secs, answers = h.answers + EXCLUDED.answers, \
             ms_sum = h.ms_sum + EXCLUDED.ms_sum, ms_max = greatest(h.ms_max, EXCLUDED.ms_max)) \
         SELECT id FROM c"
    )))
    .bind(due.id)
    .bind(due.claimed_at)
    .bind(o.state)
    .bind(o.detail.as_deref())
    .bind(o.expires_at)
    .bind(o.response_ms)
    .bind(FAILURES)
    .bind(AGAIN_SECS)
    .bind(UNKNOWN_SECS)
    .bind(o.counts)
    .fetch_optional(pool)
    .await?;
    Ok(done.is_some())
}

#[derive(Debug, FromRow)]
pub struct Failed {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub kind: String,
    pub severity: String,
    pub state: Option<String>,
    pub detail: Option<String>,
    pub since: OffsetDateTime,
    /// Failed often enough for an alert. Otherwise an open one goes on.
    pub certain: bool,
}

/// Checks that do not work, or of which nothing is known: those keep an open
/// alert and raise none.
pub async fn not_working(conn: &mut PgConnection) -> DbResult<Vec<Failed>> {
    Ok(sqlx::query_as(
        "SELECT id, tenant_id, name, target ->> 'kind' AS kind, severity, state, detail, \
           COALESCE(since, now()) AS since, (state = 'failing' AND failures >= $1) IS TRUE AS certain \
         FROM external_checks WHERE enabled AND state IS DISTINCT FROM 'ok'",
    )
    .bind(FAILURES)
    .fetch_all(conn)
    .await?)
}
