//! What containers used over time. The newest figures are part of the newest
//! sample of the host, in `host_metrics_latest`.

use std::collections::HashSet;

use invoker_agent_protocol::telemetry::MetricSample;
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::metrics::{Names, Range};
use crate::DbResult;

/// Width of a row in `container_metrics`.
const STEP_SECS: i64 = 300;

/// Different names of a host with figures in one hour.
const MAX_NAMES: usize = 400;

#[derive(Serialize)]
struct Row<'a> {
    #[serde(with = "time::serde::rfc3339")]
    sampled_at: OffsetDateTime,
    name: &'a str,
    cpu: f32,
    memory: u64,
}

/// Add the containers of the samples whose time is in `new`: the others were
/// counted before.
pub(super) async fn store(
    conn: &mut PgConnection,
    agent_id: Uuid,
    samples: &[(OffsetDateTime, &MetricSample)],
    new: &[OffsetDateTime],
) -> DbResult<()> {
    let mut new: HashSet<OffsetDateTime> = new.iter().copied().collect();
    let mut rows: Vec<Row> = samples
        .iter()
        // Of two samples in the same step the first one is stored.
        .filter(|(at, _)| new.remove(at))
        .flat_map(|(at, s)| {
            s.containers.iter().map(|c| Row {
                sampled_at: *at,
                name: &c.name,
                cpu: c.cpu,
                memory: c.memory_bytes,
            })
        })
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    let names = Names::admit(
        conn,
        "SELECT at, name FROM container_metrics_hourly WHERE agent_id = $1 AND at = ANY($2)",
        agent_id,
        MAX_NAMES,
        rows.iter().map(|r| (r.sampled_at, r.name.to_owned())),
    )
    .await?;
    rows.retain(|r| names.has(r.sampled_at, r.name));
    let sql = |table: &str| {
        format!(
            "INSERT INTO {table} AS m (agent_id, name, at, samples, cpu_sum, cpu_max, memory_sum, memory_max) \
             SELECT $1, name, date_bin(make_interval(secs => $3), sampled_at, 'epoch'), count(*), \
               sum(cpu::float8), max(cpu), sum(memory::float8), max(memory) \
             FROM jsonb_to_recordset($2) AS r(sampled_at timestamptz, name text, cpu real, memory bigint) \
             GROUP BY 2, 3 \
             ON CONFLICT (agent_id, name, at) DO UPDATE SET samples = m.samples + EXCLUDED.samples, \
               cpu_sum = m.cpu_sum + EXCLUDED.cpu_sum, cpu_max = greatest(m.cpu_max, EXCLUDED.cpu_max), \
               memory_sum = m.memory_sum + EXCLUDED.memory_sum, \
               memory_max = greatest(m.memory_max, EXCLUDED.memory_max)"
        )
    };
    for (table, secs) in [
        ("container_metrics", STEP_SECS),
        ("container_metrics_hourly", 3600),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql(table)))
            .bind(agent_id)
            .bind(Json(&rows))
            .bind(secs as f64)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Means over one period of time; `_max` is the highest single sample.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct ContainerPoint {
    /// Start of the period.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    /// Percent of all processor time of the host.
    pub cpu: f64,
    pub cpu_max: f32,
    /// Bytes, without file cache.
    pub memory: f64,
    pub memory_max: i64,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct ContainerHistory {
    /// Seconds between two points. A period without samples, in which the
    /// container did not run, has no point.
    pub bucket_secs: i64,
    pub points: Vec<ContainerPoint>,
}

/// History of the containers that had this name on a host.
pub async fn history(
    pool: &PgPool,
    agent_id: Uuid,
    name: &str,
    range: Range,
) -> DbResult<ContainerHistory> {
    let table = if range.uses_samples() {
        "container_metrics"
    } else {
        "container_metrics_hourly"
    };
    let bucket_secs = range.bucket_secs.max(STEP_SECS);
    let points = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT date_bin(make_interval(secs => $4), m.at, 'epoch') AS at, \
           sum(cpu_sum) / sum(samples) AS cpu, max(cpu_max) AS cpu_max, \
           sum(memory_sum) / sum(samples) AS memory, max(memory_max) AS memory_max \
         FROM {table} m WHERE agent_id = $1 AND name = $2 AND m.at > now() - make_interval(secs => $3) \
         GROUP BY 1 ORDER BY 1"
    )))
    .bind(agent_id)
    .bind(name)
    .bind(range.secs as f64)
    .bind(bucket_secs as f64)
    .fetch_all(pool)
    .await?;
    Ok(ContainerHistory {
        bucket_secs,
        points,
    })
}

pub async fn create_partitions(pool: &PgPool) -> DbResult<()> {
    sqlx::query("SELECT container_metrics_create_partitions()")
        .execute(pool)
        .await?;
    Ok(())
}

/// Drop the rows of days that ended more than `days` days ago. Returns the
/// number of days dropped.
pub async fn drop_older_than(pool: &PgPool, days: u32) -> DbResult<u64> {
    let n: i64 = sqlx::query_scalar("SELECT container_metrics_drop_partitions($1)")
        .bind(i32::try_from(days).unwrap_or(i32::MAX / 2).min(100_000))
        .fetch_one(pool)
        .await?;
    Ok(n.unsigned_abs())
}

pub async fn purge_hourly_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM container_metrics_hourly WHERE at < now() - make_interval(days => $1)",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}
