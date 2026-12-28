//! History of filesystems by day, and the forecast of when they are full.
//! The worker calculates the forecast; see `apps/worker/src/forecast.rs`.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::compliance::{HOSTS, SCOPE, Scope};
use crate::{DbResult, Page, PageRequest};

/// Filesystems in the newest sample of every active host that sent one in
/// the last `$1` seconds. An agent chooses these values: a mount point that
/// is named twice, is too long for an index or has an impossible size must
/// not stop the statement for the other hosts.
const CURRENT: &str = "SELECT DISTINCT ON (l.agent_id, f.mount_point) l.agent_id, l.sampled_at, f.mount_point, \
       f.used_bytes::bigint AS used_bytes, f.available_bytes::bigint AS available_bytes \
     FROM host_metrics_latest l JOIN agents a ON a.id = l.agent_id AND a.status = 'active' \
     CROSS JOIN LATERAL jsonb_to_recordset(l.sample->'filesystems') \
       AS f(mount_point text, used_bytes numeric, available_bytes numeric) \
     WHERE l.sampled_at > now() - make_interval(secs => $1) AND octet_length(f.mount_point) <= 1024 \
       AND f.used_bytes < 9e18 AND f.available_bytes < 9e18 AND f.used_bytes + f.available_bytes > 0 \
     ORDER BY l.agent_id, f.mount_point";

/// Note how full every filesystem is today. The last note of a day stays.
pub async fn record(pool: &PgPool, stale_secs: i64) -> DbResult<u64> {
    Ok(sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO host_filesystem_daily AS d (agent_id, mount_point, day, sampled_at, used_bytes, available_bytes) \
         SELECT agent_id, mount_point, (sampled_at AT TIME ZONE 'UTC')::date, sampled_at, used_bytes, available_bytes \
         FROM ({CURRENT}) c \
         ON CONFLICT (agent_id, mount_point, day) DO UPDATE SET sampled_at = EXCLUDED.sampled_at, \
           used_bytes = EXCLUDED.used_bytes, available_bytes = EXCLUDED.available_bytes \
         WHERE d.sampled_at < EXCLUDED.sampled_at"
    )))
    .bind(stale_secs as f64)
    .execute(pool)
    .await?
    .rows_affected())
}

/// How full a filesystem was at the end of a day.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct FilesystemDay {
    pub mount_point: String,
    /// `2027-01-31`, in UTC.
    pub day: String,
    pub used_bytes: i64,
    pub available_bytes: i64,
}

/// The last `days` days of the filesystems of a host that are fullest now,
/// at most `max` of them, the fullest first.
pub async fn by_day(
    pool: &PgPool,
    agent_id: Uuid,
    days: i32,
    max: i64,
) -> DbResult<Vec<FilesystemDay>> {
    Ok(sqlx::query_as(
        "WITH d AS (SELECT mount_point, day, used_bytes, available_bytes FROM host_filesystem_daily \
           WHERE agent_id = $1 AND day > (now() AT TIME ZONE 'UTC')::date - $2), \
         newest AS (SELECT DISTINCT ON (mount_point) mount_point, day, \
             used_bytes::float8 / greatest(used_bytes::float8 + available_bytes, 1) AS used \
           FROM d ORDER BY mount_point, day DESC), \
         fullest AS (SELECT mount_point, used FROM newest WHERE day = (SELECT max(day) FROM newest) \
           ORDER BY used DESC, mount_point LIMIT $3) \
         SELECT d.mount_point, to_char(d.day, 'YYYY-MM-DD') AS day, d.used_bytes, d.available_bytes \
         FROM d JOIN fullest f USING (mount_point) ORDER BY f.used DESC, d.mount_point, d.day",
    )
    .bind(agent_id)
    .bind(days)
    .bind(max)
    .fetch_all(pool)
    .await?)
}

/// A filesystem now, with its use at the end of the days before today.
#[derive(Debug, Clone, FromRow)]
pub struct History {
    pub agent_id: Uuid,
    pub mount_point: String,
    pub used_bytes: i64,
    pub available_bytes: i64,
    /// Unix times, ascending, and the bytes used at each.
    pub at: Vec<i64>,
    pub used: Vec<i64>,
}

pub async fn histories(pool: &PgPool, days: i32, stale_secs: i64) -> DbResult<Vec<History>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.agent_id, c.mount_point, c.used_bytes, c.available_bytes, \
           COALESCE(array_agg(extract(epoch FROM d.sampled_at)::bigint ORDER BY d.day) \
             FILTER (WHERE d.day IS NOT NULL), '{{}}') AS at, \
           COALESCE(array_agg(d.used_bytes ORDER BY d.day) FILTER (WHERE d.day IS NOT NULL), '{{}}') AS used \
         FROM ({CURRENT}) c \
         LEFT JOIN host_filesystem_daily d ON d.agent_id = c.agent_id AND d.mount_point = c.mount_point \
           AND d.day < (now() AT TIME ZONE 'UTC')::date AND d.day >= (now() AT TIME ZONE 'UTC')::date - $2 \
         GROUP BY c.agent_id, c.mount_point, c.used_bytes, c.available_bytes"
    )))
    .bind(stale_secs as f64)
    .bind(days)
    .fetch_all(pool)
    .await?)
}

/// What the worker expects of one filesystem.
#[derive(Debug, Clone, Serialize)]
pub struct NewForecast {
    pub agent_id: Uuid,
    pub mount_point: String,
    pub status: &'static str,
    pub used_bytes: i64,
    pub available_bytes: i64,
    pub history_days: f64,
    pub growth_per_day: Option<f64>,
    /// Days from now.
    pub earliest: Option<f64>,
    pub likely: Option<f64>,
    pub latest: Option<f64>,
}

/// Replace the forecasts of the hosts in `rows`. Hosts that are silent keep
/// their last one.
pub async fn replace(pool: &PgPool, rows: &[NewForecast]) -> DbResult<()> {
    let hosts: Vec<Uuid> = rows.iter().map(|r| r.agent_id).collect();
    let mut tx = pool.begin().await?;
    // Two workers at once would insert the same rows.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('host_filesystem_forecast'))")
        .execute(&mut *tx)
        .await?;
    // Also of a host that reports no filesystem any more.
    sqlx::query(
        "DELETE FROM host_filesystem_forecast WHERE agent_id = ANY($1) OR agent_id IN ( \
           SELECT agent_id FROM host_metrics_latest WHERE sample->'filesystems' = '[]')",
    )
    .bind(&hosts)
    .execute(&mut *tx)
    .await?;
    // A host may have been deleted since its history was read.
    sqlx::query(
        "INSERT INTO host_filesystem_forecast (agent_id, mount_point, status, used_bytes, available_bytes, \
           history_days, growth_per_day, full_earliest, full_at, full_latest) \
         SELECT r.agent_id, r.mount_point, r.status, r.used_bytes, r.available_bytes, r.history_days, \
           r.growth_per_day, now() + r.earliest * interval '1 day', now() + r.likely * interval '1 day', \
           now() + r.latest * interval '1 day' \
         FROM jsonb_to_recordset($1) AS r(agent_id uuid, mount_point text, status text, used_bytes bigint, \
           available_bytes bigint, history_days real, growth_per_day float8, earliest float8, likely float8, \
           latest float8) JOIN agents a ON a.id = r.agent_id",
    )
    .bind(Json(rows))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FilesystemForecast {
    pub mount_point: String,
    /// `full`: nothing is left. `filling`: expected to be full at `full_at`. `not_soon`: not within
    /// 90 days. `unclear`: it may fill up, but its use changes too much to
    /// give a date. `short_history`: fewer than 8 full days are known.
    pub status: String,
    /// Days of history behind the forecast, at most 30.
    pub history_days: f32,
    /// Mean change of the bytes used; null with a short history.
    pub growth_per_day: Option<f64>,
    /// `full_at` with an 80 % interval; only when `filling`.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub full_earliest: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub full_at: Option<OffsetDateTime>,
    /// Null while `filling`: more than a year away.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub full_latest: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub computed_at: OffsetDateTime,
}

const COLUMNS: &str = "f.mount_point, f.status, f.history_days, f.growth_per_day, f.full_earliest, f.full_at, \
    f.full_latest, f.computed_at";

/// Every forecast of a host.
pub async fn of_host(pool: &PgPool, agent_id: Uuid) -> DbResult<Vec<FilesystemForecast>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM host_filesystem_forecast f WHERE f.agent_id = $1 ORDER BY f.mount_point"
    )))
    .bind(agent_id)
    .fetch_all(pool)
    .await?)
}

/// A filesystem that is expected to be full within 90 days.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FillingFilesystem {
    pub agent_id: Uuid,
    pub hostname: String,
    pub used_bytes: i64,
    pub available_bytes: i64,
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub forecast: FilesystemForecast,
}

/// Filling filesystems of the reporting hosts in scope, the first to be
/// full first.
pub async fn filling(
    pool: &PgPool,
    s: &Scope,
    page: PageRequest,
    stale_secs: i64,
) -> DbResult<Page<FillingFilesystem>> {
    let page = page.clamped();
    let from = format!(
        "FROM {HOSTS} JOIN host_metrics_latest l ON l.agent_id = a.id \
           AND l.sampled_at > now() - make_interval(secs => $5) \
         JOIN host_filesystem_forecast f ON f.agent_id = a.id AND f.status = 'filling' WHERE {SCOPE}"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.id AS agent_id, a.hostname, f.used_bytes, f.available_bytes, {COLUMNS} {from} \
         ORDER BY f.full_at, a.id, f.mount_point LIMIT $6 OFFSET $7"
    )))
    .bind(s.group_id)
    .bind(s.environment.as_deref())
    .bind(s.os_distro.as_deref())
    .bind(s.host_ids())
    .bind(stale_secs as f64)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
        .bind(stale_secs as f64)
        .fetch_one(pool)
        .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM host_filesystem_daily WHERE day < (now() AT TIME ZONE 'UTC')::date - $1",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

// ---------------------------------------------------------------- alerts

/// Load of a host that sent a sample recently.
#[derive(Debug, Clone, FromRow)]
pub struct HostUse {
    pub agent_id: Uuid,
    pub hostname: String,
    /// Length of the period of the means: 15, or two intervals between
    /// samples when that is longer.
    pub minutes: i32,
    /// Percent. `None`: the samples cover less than 10 minutes, for example
    /// after a start.
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    /// Waiting and running tasks for each processor core.
    pub load_per_core: Option<f64>,
    /// `None` also without swap.
    pub swap: Option<f64>,
    pub has_swap: bool,
}

#[derive(Debug, Clone, FromRow)]
pub struct FilesystemUse {
    pub agent_id: Uuid,
    pub mount_point: String,
    pub used_bytes: i64,
    pub available_bytes: i64,
}

impl FilesystemUse {
    /// As `df` shows it.
    pub fn percent(&self) -> f64 {
        let used = self.used_bytes as f64;
        used * 100.0 / (used + self.available_bytes as f64)
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct Expected {
    pub agent_id: Uuid,
    pub used_bytes: i64,
    pub available_bytes: i64,
    /// Calculated in the last three hours. An older one is of a host that
    /// was silent: its days have passed without news.
    pub current: bool,
    #[sqlx(flatten)]
    pub forecast: FilesystemForecast,
}

/// What the resource alerts are decided from, all of the same moment.
#[derive(Debug, Default)]
pub struct Snapshot {
    /// Active hosts with a recent sample.
    pub hosts: Vec<HostUse>,
    /// Active hosts without one.
    pub silent: Vec<Uuid>,
    /// Every filesystem of `hosts`.
    pub filesystems: Vec<FilesystemUse>,
    /// Those expected to be full within the days asked for, and all of the
    /// hosts with an open alert of `filling_kind`.
    pub expected: Vec<Expected>,
}

pub async fn snapshot(
    pool: &PgPool,
    stale_secs: i64,
    days: f64,
    filling_kind: &str,
) -> DbResult<Snapshot> {
    // One transaction, so that now() is the same: a host is silent for all
    // of these or for none.
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    // Processor time is measured over the whole period of a sample, memory
    // only at its end.
    let hosts = sqlx::query_as(
        "SELECT a.id AS agent_id, a.hostname, (w.secs / 60)::int AS minutes, \
           CASE WHEN m.span + w.period >= 600 THEN m.cpu END AS cpu, \
           CASE WHEN m.span >= 600 THEN m.memory END AS memory, \
           CASE WHEN m.span >= 600 THEN m.load \
             / nullif(jsonb_array_length(l.sample->'cpu'->'cores'), 0) END AS load_per_core, \
           CASE WHEN m.span >= 600 THEN m.swap END AS swap, \
           COALESCE((l.sample->'memory'->>'swap_total_bytes')::numeric > 0, false) AS has_swap \
         FROM agents a JOIN host_metrics_latest l ON l.agent_id = a.id \
         CROSS JOIN LATERAL (SELECT least((l.sample->>'period_secs')::float8, 3600) AS period, \
           greatest(900, 2 * least((l.sample->>'period_secs')::float8, 3600) + 60) AS secs) w \
         CROSS JOIN LATERAL ( \
           SELECT avg(h.cpu) AS cpu, avg(h.memory) AS memory, avg(h.load1) AS load, avg(h.swap) AS swap, \
             extract(epoch FROM max(h.sampled_at) - min(h.sampled_at))::float8 AS span \
           FROM host_metrics h WHERE h.agent_id = a.id AND h.sampled_at <= l.sampled_at \
             AND h.sampled_at > l.sampled_at - make_interval(secs => w.secs) \
             AND h.sampled_at > now() - make_interval(secs => $1 + 7260)) m \
         WHERE a.status = 'active' AND l.sampled_at > now() - make_interval(secs => $1)",
    )
    .bind(stale_secs as f64)
    .fetch_all(&mut *tx)
    .await?;
    let silent = sqlx::query_scalar(
        "SELECT a.id FROM agents a WHERE a.status = 'active' AND NOT EXISTS (SELECT 1 FROM host_metrics_latest l \
           WHERE l.agent_id = a.id AND l.sampled_at > now() - make_interval(secs => $1))",
    )
    .bind(stale_secs as f64)
    .fetch_all(&mut *tx)
    .await?;
    let filesystems = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT agent_id, mount_point, used_bytes, available_bytes FROM ({CURRENT}) c"
    )))
    .bind(stale_secs as f64)
    .fetch_all(&mut *tx)
    .await?;
    let expected = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT f.agent_id, f.used_bytes, f.available_bytes, \
           f.computed_at > now() - interval '3 hours' AS current, {COLUMNS} \
         FROM host_filesystem_forecast f JOIN agents a ON a.id = f.agent_id AND a.status = 'active' \
         WHERE (f.status = 'filling' AND f.full_at <= now() + $1 * interval '1 day') \
           OR f.agent_id IN (SELECT agent_id FROM alert_events \
             WHERE kind = $2 AND state <> 'resolved' AND recovery_of IS NULL)"
    )))
    .bind(days)
    .bind(filling_kind)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Snapshot {
        hosts,
        silent,
        filesystems,
        expected,
    })
}
