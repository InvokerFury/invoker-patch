//! What each filesystem, disk and network card of a host did over time. The
//! newest figures are part of the newest sample, in `host_metrics_latest`.

use std::collections::HashSet;

use invoker_agent_protocol::telemetry::MetricSample;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::metrics::{Names, Range};
use crate::DbResult;

/// Width of a row in `device_metrics`.
const STEP_SECS: i64 = 300;

/// Longest name with a history. The database cannot index much longer ones,
/// and a mount point may have 4096 bytes.
pub const MAX_NAME: usize = 1024;

/// Different devices of a host with figures in one hour: as many as one
/// sample can hold.
const MAX_NAMES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Filesystem,
    Disk,
    Interface,
}

impl DeviceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Disk => "disk",
            Self::Interface => "interface",
        }
    }
}

#[derive(Serialize)]
struct Row<'a> {
    #[serde(with = "time::serde::rfc3339")]
    sampled_at: OffsetDateTime,
    kind: DeviceKind,
    name: &'a str,
    used: Option<f64>,
    inbound: u64,
    outbound: u64,
    detail: Option<f64>,
}

impl Row<'_> {
    fn key(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.name)
    }
}

fn rows(at: OffsetDateTime, s: &MetricSample) -> impl Iterator<Item = Row<'_>> {
    // Databases count in signed numbers.
    let int = |v: u64| v.min(i64::MAX as u64);
    let filesystems = s.filesystems.iter().map(move |f| Row {
        sampled_at: at,
        kind: DeviceKind::Filesystem,
        name: &f.mount_point,
        used: f.used_percent(),
        inbound: 0,
        outbound: 0,
        detail: (f.inodes_total > 0).then(|| f.inodes_used as f64 * 100.0 / f.inodes_total as f64),
    });
    let disks = s.disks.iter().map(move |d| Row {
        sampled_at: at,
        kind: DeviceKind::Disk,
        name: &d.name,
        used: Some(d.busy.into()),
        inbound: int(d.read_bytes),
        outbound: int(d.written_bytes),
        detail: d.latency_ms.map(f64::from),
    });
    let interfaces = s.interfaces.iter().map(move |i| Row {
        sampled_at: at,
        kind: DeviceKind::Interface,
        name: &i.name,
        // A driver can name a speed below the real one.
        used: i.used_percent().map(|v| v.min(100.0)),
        inbound: int(i.rx_bytes),
        outbound: int(i.tx_bytes),
        detail: Some(i.errors.into()),
    });
    filesystems
        .chain(disks)
        .chain(interfaces)
        .filter(|r| !r.name.is_empty() && r.name.len() <= MAX_NAME)
}

/// Add the devices of the samples whose time is in `new`: the others were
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
        .flat_map(|(at, s)| rows(*at, s))
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    let names = Names::admit(
        conn,
        "SELECT at, kind || ':' || name FROM device_metrics_hourly WHERE agent_id = $1 AND at = ANY($2)",
        agent_id,
        MAX_NAMES,
        rows.iter().map(|r| (r.sampled_at, r.key())),
    )
    .await?;
    rows.retain(|r| names.has(r.sampled_at, &r.key()));
    let sql = |table: &str| {
        format!(
            "INSERT INTO {table} AS m (agent_id, kind, name, at, samples, use_samples, use_sum, use_max, \
               in_sum, in_max, out_sum, out_max, detail_samples, detail_sum, detail_max) \
             SELECT $1, kind, name, date_bin(make_interval(secs => $3), sampled_at, 'epoch'), count(*), \
               count(used), COALESCE(sum(used), 0), max(used), \
               sum(inbound::float8), max(inbound), sum(outbound::float8), max(outbound), \
               count(detail), COALESCE(sum(detail), 0), max(detail) \
             FROM jsonb_to_recordset($2) AS r(sampled_at timestamptz, kind text, name text, used float8, \
               inbound bigint, outbound bigint, detail float8) \
             GROUP BY 2, 3, 4 ORDER BY 2, 3, 4 \
             ON CONFLICT (agent_id, kind, name, at) DO UPDATE SET samples = m.samples + EXCLUDED.samples, \
               use_samples = m.use_samples + EXCLUDED.use_samples, use_sum = m.use_sum + EXCLUDED.use_sum, \
               use_max = greatest(m.use_max, EXCLUDED.use_max), \
               in_sum = m.in_sum + EXCLUDED.in_sum, in_max = greatest(m.in_max, EXCLUDED.in_max), \
               out_sum = m.out_sum + EXCLUDED.out_sum, out_max = greatest(m.out_max, EXCLUDED.out_max), \
               detail_samples = m.detail_samples + EXCLUDED.detail_samples, \
               detail_sum = m.detail_sum + EXCLUDED.detail_sum, \
               detail_max = greatest(m.detail_max, EXCLUDED.detail_max)"
        )
    };
    for (table, secs) in [
        ("device_metrics", STEP_SECS),
        ("device_metrics_hourly", 3600),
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

/// Means over one period of time; `_max` is the highest single sample. What
/// was not measured is left empty.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct DevicePoint {
    /// Start of the period.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    /// Percent: space used, time busy, or use of the speed of a card.
    pub used: Option<f64>,
    pub used_max: Option<f32>,
    /// Bytes per second read or received. 0 for a filesystem.
    pub inbound: f64,
    pub inbound_max: i64,
    /// Bytes per second written or sent. 0 for a filesystem.
    pub outbound: f64,
    pub outbound_max: i64,
    /// Filesystem: inodes used in percent. Disk: milliseconds for a request.
    /// Interface: errors per second.
    pub detail: Option<f64>,
    pub detail_max: Option<f32>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct DeviceHistory {
    /// Seconds between two points. A period without samples has no point.
    pub bucket_secs: i64,
    pub points: Vec<DevicePoint>,
}

/// History of one device of a host.
pub async fn history(
    pool: &PgPool,
    agent_id: Uuid,
    kind: DeviceKind,
    name: &str,
    range: Range,
) -> DbResult<DeviceHistory> {
    let table = if range.uses_samples() {
        "device_metrics"
    } else {
        "device_metrics_hourly"
    };
    let bucket_secs = range.bucket_secs.max(STEP_SECS);
    let points = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT date_bin(make_interval(secs => $5), m.at, 'epoch') AS at, \
           sum(use_sum) / NULLIF(sum(use_samples), 0) AS used, max(use_max) AS used_max, \
           sum(in_sum) / sum(samples) AS inbound, max(in_max) AS inbound_max, \
           sum(out_sum) / sum(samples) AS outbound, max(out_max) AS outbound_max, \
           sum(detail_sum) / NULLIF(sum(detail_samples), 0) AS detail, max(detail_max) AS detail_max \
         FROM {table} m WHERE agent_id = $1 AND kind = $2 AND name = $3 \
           AND m.at > now() - make_interval(secs => $4) \
         GROUP BY 1 ORDER BY 1"
    )))
    .bind(agent_id)
    .bind(kind.as_str())
    .bind(name)
    .bind(range.secs as f64)
    .bind(bucket_secs as f64)
    .fetch_all(pool)
    .await?;
    Ok(DeviceHistory {
        bucket_secs,
        points,
    })
}

pub async fn create_partitions(pool: &PgPool) -> DbResult<()> {
    sqlx::query("SELECT device_metrics_create_partitions()")
        .execute(pool)
        .await?;
    Ok(())
}

/// Drop the rows of days that ended more than `days` days ago. Returns the
/// number of days dropped.
pub async fn drop_older_than(pool: &PgPool, days: u32) -> DbResult<u64> {
    let n: i64 = sqlx::query_scalar("SELECT device_metrics_drop_partitions($1)")
        .bind(i32::try_from(days).unwrap_or(i32::MAX / 2).min(100_000))
        .fetch_one(pool)
        .await?;
    Ok(n.unsigned_abs())
}

pub async fn purge_hourly_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM device_metrics_hourly WHERE at < now() - make_interval(days => $1)",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}
