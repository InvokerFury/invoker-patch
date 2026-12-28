//! Resource metrics of hosts: writing samples and reading history.
//!
//! Every query on the metric tables is in this module, so that they could
//! move to another store without changing the API (see ADR 0008).

use std::collections::{HashMap, HashSet};

use invoker_agent_protocol::telemetry::{MetricSample, MetricsAck};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::applications::ADDRESSES;
use super::compliance::{HOSTS, SCOPE, Scope};
use super::{container_metrics, device_metrics};
use crate::{DbResult, Page, PageRequest, like_pattern};

/// Older samples are not stored. An agent that could not reach the server
/// keeps its last samples, but the partitions only reach back to yesterday.
const MAX_AGE: Duration = Duration::hours(24);
/// How far the clock of a host may be ahead.
const MAX_AHEAD: Duration = Duration::minutes(5);
/// Samples of a host in the same step are one sample.
const STEP_SECS: i64 = 10;

/// From here on a value counts as a warning, and as critical, in percent.
pub const WARNING: f32 = 80.0;
pub const CRITICAL: f32 = 90.0;

/// A row of `host_metrics`.
#[derive(Serialize)]
struct Raw {
    #[serde(with = "time::serde::rfc3339")]
    sampled_at: OffsetDateTime,
    cpu: f32,
    iowait: f32,
    steal: f32,
    load1: f32,
    memory: f32,
    swap: Option<f32>,
    pressure_cpu: Option<f32>,
    pressure_memory: Option<f32>,
    pressure_io: Option<f32>,
    disk_read: i64,
    disk_write: i64,
    disk_busy: Option<f32>,
    net_rx: i64,
    net_tx: i64,
    net_problems: f32,
    tcp: Option<i32>,
    oom_kills: Option<i32>,
    tasks: Option<i32>,
    open_files: Option<i64>,
    context_switches: Option<f32>,
    interrupts: Option<f32>,
}

/// A sum that stays inside BIGINT whatever an agent sends.
fn total(values: impl Iterator<Item = u64>) -> i64 {
    // Far above any real rate, and 120 of them in an hour stay exact enough.
    const LIMIT: u64 = 1 << 50;
    values.fold(0, |a: u64, b| a.saturating_add(b)).min(LIMIT) as i64
}

fn percent(part: u64, whole: u64) -> Option<f32> {
    (whole > 0).then(|| (part as f64 * 100.0 / whole as f64) as f32)
}

fn memory_used(s: &MetricSample) -> f32 {
    let m = &s.memory;
    percent(m.total_bytes - m.available_bytes, m.total_bytes).unwrap_or(0.0)
}

impl Raw {
    fn new(sampled_at: OffsetDateTime, s: &MetricSample) -> Self {
        let p = s.pressure.as_ref();
        let y = s.system.as_ref();
        let int = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
        Self {
            sampled_at,
            cpu: s.cpu.used,
            iowait: s.cpu.iowait,
            steal: s.cpu.steal,
            load1: s.load_average[0],
            memory: memory_used(s),
            swap: percent(s.memory.swap_used_bytes, s.memory.swap_total_bytes),
            pressure_cpu: p.map(|p| p.cpu_some),
            pressure_memory: p.map(|p| p.memory_some),
            pressure_io: p.map(|p| p.io_some),
            disk_read: total(s.disks.iter().map(|d| d.read_bytes)),
            disk_write: total(s.disks.iter().map(|d| d.written_bytes)),
            disk_busy: s.disks.iter().map(|d| d.busy).reduce(f32::max),
            net_rx: total(s.counted_interfaces().map(|i| i.rx_bytes)),
            net_tx: total(s.counted_interfaces().map(|i| i.tx_bytes)),
            net_problems: s
                .counted_interfaces()
                .map(|i| i.errors + i.drops)
                .sum::<f32>()
                .min(f32::MAX),
            tcp: s.tcp.as_ref().map(|t| int(t.established)),
            oom_kills: s.memory.oom_kills.map(int),
            tasks: y.map(|y| int(y.tasks)),
            open_files: y.map(|y| total(std::iter::once(y.open_files))),
            context_switches: y.map(|y| y.context_switches),
            interrupts: y.map(|y| y.interrupts),
        }
    }
}

fn hour(at: OffsetDateTime) -> OffsetDateTime {
    at - Duration::seconds(at.unix_timestamp().rem_euclid(3600))
        - Duration::nanoseconds(at.nanosecond().into())
}

/// The names of containers or devices that a host may store, by hour. New
/// names count until there are `limit` in an hour, so that a host that sends
/// other names all the time cannot fill the database.
pub(super) struct Names(HashMap<OffsetDateTime, HashSet<String>>);

impl Names {
    /// `known_sql` selects hour and name for the host `$1` and the hours `$2`.
    pub(super) async fn admit(
        conn: &mut PgConnection,
        known_sql: &'static str,
        agent_id: Uuid,
        limit: usize,
        wanted: impl Iterator<Item = (OffsetDateTime, String)>,
    ) -> DbResult<Self> {
        let wanted: Vec<_> = wanted.map(|(at, name)| (hour(at), name)).collect();
        let hours: HashSet<OffsetDateTime> = wanted.iter().map(|(h, _)| *h).collect();
        let known: Vec<(OffsetDateTime, String)> = sqlx::query_as(known_sql)
            .bind(agent_id)
            .bind(hours.into_iter().collect::<Vec<_>>())
            .fetch_all(conn)
            .await?;
        let mut names: HashMap<_, HashSet<String>> = HashMap::new();
        for (h, name) in known {
            names.entry(h).or_default().insert(name);
        }
        for (h, name) in wanted {
            let of_hour = names.entry(h).or_default();
            if of_hour.len() < limit {
                of_hour.insert(name);
            }
        }
        Ok(Self(names))
    }

    pub(super) fn has(&self, at: OffsetDateTime, name: &str) -> bool {
        self.0.get(&hour(at)).is_some_and(|n| n.contains(name))
    }
}

/// Store the samples of a host. A sample that is already there is skipped,
/// so an agent can send a report again.
pub async fn store(
    conn: &mut PgConnection,
    agent_id: Uuid,
    samples: &[MetricSample],
) -> DbResult<MetricsAck> {
    let now = OffsetDateTime::now_utc();
    let mut taken: Vec<(OffsetDateTime, &MetricSample)> = samples
        .iter()
        .filter_map(|s| {
            let at = OffsetDateTime::from_unix_timestamp(
                s.at.saturating_sub(s.at.rem_euclid(STEP_SECS)),
            )
            .ok()?;
            (at > now - MAX_AGE && at < now + MAX_AHEAD).then_some((at, s))
        })
        .collect();
    taken.sort_by_key(|(at, _)| *at);
    let Some((newest_at, newest)) = taken.last().copied() else {
        return Ok(MetricsAck {
            stored: 0,
            skipped: samples.len(),
        });
    };
    let rows: Vec<Raw> = taken.iter().map(|(at, s)| Raw::new(*at, s)).collect();
    // The hourly figures take only rows that are new.
    let new: Vec<OffsetDateTime> = sqlx::query_scalar(
        "WITH new AS ( \
           INSERT INTO host_metrics (agent_id, sampled_at, cpu, iowait, steal, load1, memory, swap, \
             pressure_cpu, pressure_memory, pressure_io, disk_read, disk_write, disk_busy, \
             net_rx, net_tx, net_problems, tcp, oom_kills, tasks, open_files, context_switches, interrupts) \
           SELECT $1, sampled_at, cpu, iowait, steal, load1, memory, swap, \
             pressure_cpu, pressure_memory, pressure_io, disk_read, disk_write, disk_busy, \
             net_rx, net_tx, net_problems, tcp, oom_kills, tasks, open_files, context_switches, interrupts \
           FROM jsonb_to_recordset($2) AS r(sampled_at timestamptz, cpu real, iowait real, steal real, \
             load1 real, memory real, swap real, pressure_cpu real, pressure_memory real, pressure_io real, \
             disk_read bigint, disk_write bigint, disk_busy real, net_rx bigint, net_tx bigint, \
             net_problems real, tcp integer, oom_kills integer, tasks integer, open_files bigint, \
             context_switches real, interrupts real) \
           ON CONFLICT DO NOTHING RETURNING *), \
         hours AS ( \
           INSERT INTO host_metrics_hourly AS h (agent_id, hour, samples, cpu_sum, cpu_max, iowait_sum, \
             steal_sum, load1_sum, memory_sum, memory_max, swap_sum, disk_read_sum, disk_write_sum, \
             disk_busy_max, net_rx_sum, net_tx_sum, \
             system_samples, tasks_sum, open_files_sum, context_switches_sum, interrupts_sum) \
           SELECT $1, date_trunc('hour', sampled_at, 'UTC'), count(*), sum(cpu::float8), max(cpu), \
             sum(iowait::float8), sum(steal::float8), sum(load1::float8), sum(memory::float8), max(memory), \
             sum(swap::float8), sum(disk_read::float8), sum(disk_write::float8), max(disk_busy), \
             sum(net_rx::float8), sum(net_tx::float8), \
             count(tasks), COALESCE(sum(tasks::float8), 0), COALESCE(sum(open_files::float8), 0), \
             COALESCE(sum(context_switches::float8), 0), COALESCE(sum(interrupts::float8), 0) \
           FROM new GROUP BY 2 \
           ON CONFLICT (agent_id, hour) DO UPDATE SET samples = h.samples + EXCLUDED.samples, \
             cpu_sum = h.cpu_sum + EXCLUDED.cpu_sum, cpu_max = greatest(h.cpu_max, EXCLUDED.cpu_max), \
             iowait_sum = h.iowait_sum + EXCLUDED.iowait_sum, steal_sum = h.steal_sum + EXCLUDED.steal_sum, \
             load1_sum = h.load1_sum + EXCLUDED.load1_sum, memory_sum = h.memory_sum + EXCLUDED.memory_sum, \
             memory_max = greatest(h.memory_max, EXCLUDED.memory_max), \
             swap_sum = COALESCE(h.swap_sum + EXCLUDED.swap_sum, h.swap_sum, EXCLUDED.swap_sum), \
             disk_read_sum = h.disk_read_sum + EXCLUDED.disk_read_sum, \
             disk_write_sum = h.disk_write_sum + EXCLUDED.disk_write_sum, \
             disk_busy_max = greatest(h.disk_busy_max, EXCLUDED.disk_busy_max), \
             net_rx_sum = h.net_rx_sum + EXCLUDED.net_rx_sum, net_tx_sum = h.net_tx_sum + EXCLUDED.net_tx_sum, \
             system_samples = h.system_samples + EXCLUDED.system_samples, \
             tasks_sum = h.tasks_sum + EXCLUDED.tasks_sum, \
             open_files_sum = h.open_files_sum + EXCLUDED.open_files_sum, \
             context_switches_sum = h.context_switches_sum + EXCLUDED.context_switches_sum, \
             interrupts_sum = h.interrupts_sum + EXCLUDED.interrupts_sum) \
         SELECT COALESCE(array_agg(sampled_at), '{}') FROM new",
    )
    .bind(agent_id)
    .bind(Json(&rows))
    .fetch_one(&mut *conn)
    .await?;
    if !new.is_empty() {
        container_metrics::store(conn, agent_id, &taken, &new).await?;
        device_metrics::store(conn, agent_id, &taken, &new).await?;
        let disk = newest.fullest_filesystem();
        sqlx::query(
            "INSERT INTO host_metrics_latest AS l (agent_id, sampled_at, sample, cpu, memory, disk, disk_mount) \
             SELECT $1, $2, $3, avg(cpu), $4, $5, $6 FROM host_metrics \
             WHERE agent_id = $1 AND sampled_at > $2 - interval '15 minutes' AND sampled_at <= $2 \
             ON CONFLICT (agent_id) DO UPDATE SET sampled_at = EXCLUDED.sampled_at, sample = EXCLUDED.sample, \
               cpu = EXCLUDED.cpu, memory = EXCLUDED.memory, disk = EXCLUDED.disk, disk_mount = EXCLUDED.disk_mount \
             WHERE l.sampled_at <= EXCLUDED.sampled_at",
        )
        .bind(agent_id)
        .bind(newest_at)
        .bind(Json(newest))
        .bind(memory_used(newest))
        .bind(disk.map(|(_, used)| used as f32))
        .bind(disk.map(|(f, _)| f.mount_point.as_str()))
        .execute(&mut *conn)
        .await?;
    }
    let stored = new.len();
    Ok(MetricsAck {
        stored,
        skipped: samples.len() - stored,
    })
}

/// Note how far the clock of a host is from that of this server, in seconds.
/// Mostly it is the same as before, and nothing is written.
pub async fn note_clock(conn: &mut PgConnection, agent_id: Uuid, offset: i32) -> DbResult<()> {
    sqlx::query(
        "UPDATE host_metrics_latest SET clock_offset = $2 \
         WHERE agent_id = $1 AND clock_offset IS DISTINCT FROM $2",
    )
    .bind(agent_id)
    .bind(offset)
    .execute(conn)
    .await?;
    Ok(())
}

/// A period to look back over, and the width of its points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub name: &'static str,
    pub secs: i64,
    pub bucket_secs: i64,
}

/// Up to a day the points come from the samples, beyond that from the
/// hourly figures.
pub const RANGES: &[Range] = &[
    Range {
        name: "1h",
        secs: 3600,
        bucket_secs: 60,
    },
    Range {
        name: "6h",
        secs: 6 * 3600,
        bucket_secs: 300,
    },
    Range {
        name: "24h",
        secs: 86_400,
        bucket_secs: 900,
    },
    Range {
        name: "7d",
        secs: 7 * 86_400,
        bucket_secs: 3600,
    },
    Range {
        name: "30d",
        secs: 30 * 86_400,
        bucket_secs: 6 * 3600,
    },
    Range {
        name: "90d",
        secs: 90 * 86_400,
        bucket_secs: 86_400,
    },
];

impl Range {
    pub fn find(name: &str) -> Option<Self> {
        RANGES.iter().copied().find(|r| r.name == name)
    }

    pub(super) fn uses_samples(self) -> bool {
        self.secs <= 86_400
    }
}

/// Means over one period of time; `_max` is the highest single sample.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostPoint {
    /// Start of the period.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    pub cpu: f64,
    pub cpu_max: f32,
    pub iowait: f64,
    pub steal: f64,
    pub load1: f64,
    pub memory: f64,
    pub memory_max: f32,
    /// Null on hosts without swap.
    pub swap: Option<f64>,
    /// Bytes per second.
    pub disk_read: f64,
    pub disk_write: f64,
    /// The busiest disk, highest sample. Null when no disk is visible.
    pub disk_busy_max: Option<f32>,
    pub net_rx: f64,
    pub net_tx: f64,
    /// Processes and threads. Null, like the ones below, for agents before
    /// 0.8.
    pub tasks: Option<f64>,
    pub open_files: Option<f64>,
    /// Per second.
    pub context_switches: Option<f64>,
    pub interrupts: Option<f64>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct HostMetrics {
    /// The newest sample; null when the host never sent one.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub sampled_at: Option<OffsetDateTime>,
    /// `ok`, `warning`, `critical`, `stale` (no recent sample) or `none`.
    pub level: String,
    /// As sent by the agent: `MetricSample` in `crates/agent-protocol`.
    /// Without its containers, which are part of the inventory.
    #[schema(value_type = Option<Object>)]
    pub sample: Option<Json<MetricSample>>,
    /// Seconds that the clock of the host is ahead of the server's; negative:
    /// behind.
    pub clock_offset: Option<i32>,
    /// Seconds between two points. A period without samples has no point.
    pub bucket_secs: i64,
    pub points: Vec<HostPoint>,
}

/// State of a host from `host_metrics_latest l`; `$5`: seconds after which
/// the newest sample is too old to say anything.
const LEVEL: &str = "CASE WHEN l.agent_id IS NULL THEN 'none' \
    WHEN l.sampled_at < now() - make_interval(secs => $5) THEN 'stale' \
    WHEN greatest(l.cpu, l.memory, l.disk) >= 90 THEN 'critical' \
    WHEN greatest(l.cpu, l.memory, l.disk) >= 80 THEN 'warning' ELSE 'ok' END";

pub const LEVELS: &[&str] = &["critical", "warning", "ok", "stale", "none"];

/// Latest sample and history of a host; `None` for an unknown host.
pub async fn host(
    pool: &PgPool,
    agent_id: Uuid,
    range: Range,
    stale_secs: i64,
) -> DbResult<Option<HostMetrics>> {
    let level = LEVEL.replace("$5", "$2");
    type Latest = (
        String,
        Option<OffsetDateTime>,
        Option<Json<MetricSample>>,
        Option<i32>,
    );
    let latest: Option<Latest> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {level}, l.sampled_at, l.sample - 'containers', l.clock_offset FROM agents a \
         LEFT JOIN host_metrics_latest l ON l.agent_id = a.id WHERE a.id = $1"
    )))
    .bind(agent_id)
    .bind(stale_secs as f64)
    .fetch_optional(pool)
    .await?;
    let Some((level, sampled_at, sample, clock_offset)) = latest else {
        return Ok(None);
    };
    let sql = if range.uses_samples() {
        "SELECT date_bin(make_interval(secs => $3), sampled_at, 'epoch') AS at, \
           avg(cpu) AS cpu, max(cpu) AS cpu_max, avg(iowait) AS iowait, avg(steal) AS steal, \
           avg(load1) AS load1, avg(memory) AS memory, max(memory) AS memory_max, avg(swap) AS swap, \
           avg(disk_read)::float8 AS disk_read, avg(disk_write)::float8 AS disk_write, \
           max(disk_busy) AS disk_busy_max, avg(net_rx)::float8 AS net_rx, avg(net_tx)::float8 AS net_tx, \
           avg(tasks)::float8 AS tasks, avg(open_files)::float8 AS open_files, \
           avg(context_switches) AS context_switches, avg(interrupts) AS interrupts \
         FROM host_metrics WHERE agent_id = $1 AND sampled_at > now() - make_interval(secs => $2) \
         GROUP BY 1 ORDER BY 1"
    } else {
        "SELECT date_bin(make_interval(secs => $3), hour, 'epoch') AS at, \
           sum(cpu_sum) / sum(samples) AS cpu, max(cpu_max) AS cpu_max, sum(iowait_sum) / sum(samples) AS iowait, \
           sum(steal_sum) / sum(samples) AS steal, sum(load1_sum) / sum(samples) AS load1, \
           sum(memory_sum) / sum(samples) AS memory, max(memory_max) AS memory_max, \
           sum(swap_sum) / sum(samples) FILTER (WHERE swap_sum IS NOT NULL) AS swap, \
           sum(disk_read_sum) / sum(samples) AS disk_read, sum(disk_write_sum) / sum(samples) AS disk_write, \
           max(disk_busy_max) AS disk_busy_max, sum(net_rx_sum) / sum(samples) AS net_rx, \
           sum(net_tx_sum) / sum(samples) AS net_tx, \
           sum(tasks_sum) / nullif(sum(system_samples), 0) AS tasks, \
           sum(open_files_sum) / nullif(sum(system_samples), 0) AS open_files, \
           sum(context_switches_sum) / nullif(sum(system_samples), 0) AS context_switches, \
           sum(interrupts_sum) / nullif(sum(system_samples), 0) AS interrupts \
         FROM host_metrics_hourly WHERE agent_id = $1 AND hour > now() - make_interval(secs => $2) \
         GROUP BY 1 ORDER BY 1"
    };
    let points = sqlx::query_as(sql)
        .bind(agent_id)
        .bind(range.secs as f64)
        .bind(range.bucket_secs as f64)
        .fetch_all(pool)
        .await?;
    Ok(Some(HostMetrics {
        sampled_at,
        level,
        sample,
        clock_offset,
        bucket_secs: range.bucket_secs,
        points,
    }))
}

/// A figure of the last hour next to what is usual at this time of day.
#[derive(Clone, Debug, PartialEq)]
pub struct Compared {
    /// `cpu`, `memory` and `iowait` in percent, `load`, and bytes per second
    /// for `disk_read`, `disk_write`, `received` and `sent`.
    pub name: String,
    /// Null without a sample in the last hour.
    pub now: Option<f64>,
    /// Median, and the range that eight of ten hours were in.
    pub usual: Option<f64>,
    pub usual_low: Option<f64>,
    pub usual_high: Option<f64>,
    /// `higher`, `lower`, `usual` or `unknown`.
    pub verdict: &'static str,
}

#[derive(Clone, Debug)]
pub struct Comparison {
    /// Samples in the last hour.
    pub samples: i64,
    /// Days with figures for this time of day.
    pub days: i64,
    pub figures: Vec<Compared>,
}

/// Days of history that a comparison needs.
pub const MIN_DAYS_COMPARED: i64 = 5;

/// Outside the usual range, and far enough from the median to matter.
fn verdict(name: &str, now: f64, low: f64, usual: f64, high: f64) -> &'static str {
    let matters = match name {
        "cpu" | "memory" | "iowait" => (now - usual).abs() >= 10.0,
        "load" => (now - usual).abs() >= (usual * 0.5).max(1.0),
        _ => (now - usual).abs() >= usual.max(1_000_000.0),
    };
    // Traffic can only fall by what there usually is.
    let fell = match name {
        "cpu" | "memory" | "iowait" | "load" => matters,
        _ => usual >= 1_000_000.0 && now <= usual * 0.2,
    };
    if now > high && matters {
        "higher"
    } else if now < low && fell {
        "lower"
    } else {
        "usual"
    }
}

/// The last hour of a host against the same time of day, an hour more or
/// less, on the 14 days before.
pub async fn compare(pool: &PgPool, agent_id: Uuid) -> DbResult<Comparison> {
    type Row = (String, Option<f64>, Option<Vec<f64>>, i64, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "WITH recent AS ( \
           SELECT count(*) AS n, avg(cpu) AS cpu, avg(memory) AS memory, avg(iowait) AS iowait, avg(load1) AS load1, \
             avg(disk_read)::float8 AS disk_read, avg(disk_write)::float8 AS disk_write, \
             avg(net_rx)::float8 AS net_rx, avg(net_tx)::float8 AS net_tx \
           FROM host_metrics WHERE agent_id = $1 AND sampled_at > now() - interval '1 hour'), \
         past AS ( \
           SELECT * FROM host_metrics_hourly WHERE agent_id = $1 AND samples > 0 \
             AND hour > now() - interval '15 days' AND hour <= now() - interval '22 hours' \
             AND (extract(hour FROM hour AT TIME ZONE 'UTC')::int \
                  - extract(hour FROM now() AT TIME ZONE 'UTC')::int + 36) % 24 BETWEEN 11 AND 13), \
         usual AS ( \
           SELECT v.name, percentile_cont(ARRAY[0.1, 0.5, 0.9]) WITHIN GROUP (ORDER BY v.x) AS p \
           FROM past CROSS JOIN LATERAL (VALUES ('cpu', cpu_sum / samples), ('memory', memory_sum / samples), \
             ('iowait', iowait_sum / samples), ('load', load1_sum / samples), ('disk_read', disk_read_sum / samples), \
             ('disk_write', disk_write_sum / samples), ('received', net_rx_sum / samples), \
             ('sent', net_tx_sum / samples)) AS v(name, x) GROUP BY 1) \
         SELECT v.name, v.x, u.p, r.n, \
           (SELECT count(DISTINCT (hour AT TIME ZONE 'UTC')::date) FROM past) AS days \
         FROM recent r CROSS JOIN LATERAL (VALUES (1, 'cpu', r.cpu), (2, 'memory', r.memory), (3, 'iowait', r.iowait), \
           (4, 'load', r.load1), (5, 'disk_read', r.disk_read), (6, 'disk_write', r.disk_write), \
           (7, 'received', r.net_rx), (8, 'sent', r.net_tx)) AS v(i, name, x) \
         LEFT JOIN usual u ON u.name = v.name ORDER BY v.i",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    let (samples, days) = rows.first().map_or((0, 0), |r| (r.3, r.4));
    let figures = rows
        .into_iter()
        .map(|(name, now, p, ..)| {
            let p = p.filter(|p| p.len() == 3 && days >= MIN_DAYS_COMPARED);
            let at = |i: usize| p.as_ref().map(|p| p[i]);
            let verdict = match (now, &p) {
                (Some(now), Some(p)) => verdict(&name, now, p[0], p[1], p[2]),
                _ => "unknown",
            };
            Compared {
                now,
                usual_low: at(0),
                usual: at(1),
                usual_high: at(2),
                verdict,
                name,
            }
        })
        .collect();
    Ok(Comparison {
        samples,
        days,
        figures,
    })
}

/// Active hosts by state. The five states add up to `hosts`.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct MetricsOverview {
    pub hosts: i64,
    pub ok: i64,
    /// CPU (mean of 15 minutes), memory or the fullest filesystem is at
    /// least 80 % used; `critical`: at least 90 %.
    pub warning: i64,
    pub critical: i64,
    /// No recent sample: the host is off, or its agent cannot connect.
    pub stale: i64,
    /// Never sent a sample.
    pub none: i64,
    /// Critical by what is short; a host can count more than once.
    pub critical_cpu: i64,
    pub critical_memory: i64,
    pub critical_disk: i64,
    /// Means over the hosts with a recent sample; null without any.
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    /// Services that systemd reports as failed.
    pub failed_services: i64,
}

pub async fn overview(pool: &PgPool, s: &Scope, stale_secs: i64) -> DbResult<MetricsOverview> {
    let sql = format!(
        "WITH h AS (SELECT a.id, {LEVEL} AS level, l.cpu, l.memory, l.disk \
             FROM {HOSTS} LEFT JOIN host_metrics_latest l ON l.agent_id = a.id WHERE {SCOPE}), \
              r AS (SELECT * FROM h WHERE level NOT IN ('stale', 'none')) \
         SELECT count(*) AS hosts, count(*) FILTER (WHERE level = 'ok') AS ok, \
           count(*) FILTER (WHERE level = 'warning') AS warning, \
           count(*) FILTER (WHERE level = 'critical') AS critical, \
           count(*) FILTER (WHERE level = 'stale') AS stale, \
           count(*) FILTER (WHERE level = 'none') AS none, \
           (SELECT count(*) FROM r WHERE cpu >= 90) AS critical_cpu, \
           (SELECT count(*) FROM r WHERE memory >= 90) AS critical_memory, \
           (SELECT count(*) FROM r WHERE disk >= 90) AS critical_disk, \
           (SELECT avg(cpu) FROM r) AS cpu, (SELECT avg(memory) FROM r) AS memory, \
           (SELECT count(*) FROM host_services v JOIN h ON h.id = v.agent_id WHERE v.state = 'failed') \
             AS failed_services \
         FROM h"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
        .bind(stale_secs as f64)
        .fetch_one(pool)
        .await?)
}

/// What the host list is filtered by, on top of a [`Scope`].
#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct HostFilter {
    /// Case-insensitive match on the hostname or an IP address.
    pub search: Option<String>,
    /// Only the hosts of this application.
    pub application_id: Option<Uuid>,
    /// One of [`LEVELS`].
    pub level: Option<String>,
    /// `low`, `medium`, `high` or `critical` business criticality.
    pub criticality: Option<String>,
    /// One of [`SORTS`]; `level` by default.
    pub sort: Option<String>,
}

/// Figures list the highest first; `level` the worst.
pub const SORTS: &[&str] = &["level", "hostname", "cpu", "memory", "disk"];

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostLoad {
    pub id: Uuid,
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub criticality: String,
    /// Reported by the agent.
    pub ip_addresses: Vec<String>,
    /// Whether the agent was heard of lately.
    pub online: bool,
    /// Unix time of the last start. Null for agents before 0.8.
    pub booted_at: Option<i64>,
    /// `ok`, `warning`, `critical`, `stale` or `none`.
    pub level: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub sampled_at: Option<OffsetDateTime>,
    /// Percent, mean of the 15 minutes before the newest sample.
    pub cpu: Option<f32>,
    pub load1: Option<f64>,
    pub load5: Option<f64>,
    pub cores: Option<i32>,
    pub memory: Option<f32>,
    pub memory_total_bytes: Option<i64>,
    /// The fullest filesystem.
    pub disk: Option<f32>,
    pub disk_mount: Option<String>,
}

pub async fn hosts(
    pool: &PgPool,
    s: &Scope,
    f: &HostFilter,
    page: PageRequest,
    stale_secs: i64,
    offline_after_secs: i64,
) -> DbResult<Page<HostLoad>> {
    let page = page.clamped();
    let pattern = f
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    let from = format!(
        "FROM (SELECT a.id, a.hostname, os.name AS os_name, a.environment, a.criticality, {LEVEL} AS level, \
             a.facts, a.last_seen_at, l.sampled_at, l.cpu, l.memory, l.disk, l.disk_mount, l.sample \
           FROM {HOSTS} LEFT JOIN host_metrics_latest l ON l.agent_id = a.id WHERE {SCOPE} \
             AND ($9::uuid IS NULL OR a.id = ANY(ARRAY(SELECT unnest(agent_ids) FROM applications WHERE id = $9)))) h \
         WHERE ($6::text IS NULL OR h.hostname ILIKE $6 OR h.facts ->> 'ip_addresses' ILIKE $6) AND ($7::text IS NULL OR h.level = $7) \
           AND ($8::text IS NULL OR h.criticality = $8)"
    );
    let addresses = ADDRESSES.replace("a.facts", "h.facts");
    // ORDER BY from a fixed list.
    let order = match f.sort.as_deref() {
        Some("hostname") => "",
        Some("cpu") => "h.cpu DESC NULLS LAST, ",
        Some("memory") => "h.memory DESC NULLS LAST, ",
        Some("disk") => "h.disk DESC NULLS LAST, ",
        _ => {
            "array_position(ARRAY['critical', 'warning', 'stale', 'none', 'ok'], h.level), \
             greatest(h.cpu, h.memory, h.disk) DESC NULLS LAST, "
        }
    };
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT h.id, h.hostname, h.os_name, h.environment, h.criticality, h.level, h.sampled_at, h.cpu, \
           {addresses} AS ip_addresses, \
           COALESCE(h.last_seen_at > now() - make_interval(secs => $12), FALSE) AS online, \
           (h.sample->'system'->>'booted_at')::bigint AS booted_at, \
           (h.sample->'load_average'->>0)::float8 AS load1, \
           (h.sample->'load_average'->>1)::float8 AS load5, \
           jsonb_array_length(h.sample->'cpu'->'cores') AS cores, h.memory, \
           CASE WHEN (h.sample->'memory'->>'total_bytes')::numeric < 9e18 \
             THEN (h.sample->'memory'->>'total_bytes')::bigint END AS memory_total_bytes, \
           h.disk, h.disk_mount \
         {from} ORDER BY {order}lower(h.hostname), h.id LIMIT $10 OFFSET $11"
    )))
    .bind(s.group_id)
    .bind(s.environment.as_deref())
    .bind(s.os_distro.as_deref())
    .bind(s.host_ids())
    .bind(stale_secs as f64)
    .bind(&pattern)
    .bind(f.level.as_deref())
    .bind(f.criticality.as_deref())
    .bind(f.application_id)
    .bind(page.limit)
    .bind(page.offset)
    .bind(offline_after_secs as f64)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
        .bind(stale_secs as f64)
        .bind(&pattern)
        .bind(f.level.as_deref())
        .bind(f.criticality.as_deref())
        .bind(f.application_id)
        .fetch_one(pool)
        .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FleetPoint {
    /// Start of the period.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    /// Hosts that sent samples in the period.
    pub hosts: i64,
    /// Percent, mean over these hosts.
    pub cpu: f64,
    pub memory: f64,
    /// Load of one minute, mean over these hosts.
    pub load1: f64,
    /// Bytes per second, all these hosts together.
    pub disk_read: f64,
    pub disk_write: f64,
    pub net_rx: f64,
    pub net_tx: f64,
}

/// Mean load of the hosts in scope over time, from the hourly figures. A
/// host counts the same whatever its interval between samples is.
pub async fn trend(pool: &PgPool, s: &Scope, range: Range) -> DbResult<Vec<FleetPoint>> {
    // The hosts first: joined to millions of hours, the planner sorts or
    // hashes the hours instead of the hosts (see docs/operations/capacity.md).
    let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT a.id FROM {HOSTS} WHERE {SCOPE}"
    )))
    .bind(s.group_id)
    .bind(s.environment.as_deref())
    .bind(s.os_distro.as_deref())
    .bind(s.host_ids())
    .fetch_all(pool)
    .await?;
    Ok(sqlx::query_as(
        "SELECT at, count(*) AS hosts, avg(cpu) AS cpu, avg(memory) AS memory, avg(load1) AS load1, \
           sum(disk_read) AS disk_read, sum(disk_write) AS disk_write, sum(net_rx) AS net_rx, sum(net_tx) AS net_tx \
         FROM ( \
           SELECT date_bin(make_interval(secs => $3), hour, 'epoch') AS at, \
             sum(cpu_sum) / sum(samples) AS cpu, sum(memory_sum) / sum(samples) AS memory, \
             sum(load1_sum) / sum(samples) AS load1, sum(disk_read_sum) / sum(samples) AS disk_read, \
             sum(disk_write_sum) / sum(samples) AS disk_write, sum(net_rx_sum) / sum(samples) AS net_rx, \
             sum(net_tx_sum) / sum(samples) AS net_tx \
           FROM host_metrics_hourly \
           WHERE agent_id = ANY($1) AND hour > now() - make_interval(secs => $2) \
           GROUP BY 1, agent_id) h \
         GROUP BY at ORDER BY at",
    )
    .bind(ids)
    .bind(range.secs as f64)
    .bind(range.bucket_secs.max(3600) as f64)
    .fetch_all(pool)
    .await?)
}

/// Make room for the samples of the next days.
pub async fn create_partitions(pool: &PgPool) -> DbResult<()> {
    sqlx::query("SELECT host_metrics_create_partitions()")
        .execute(pool)
        .await?;
    Ok(())
}

/// Drop the samples of days that ended more than `days` days ago. Returns
/// the number of days dropped.
pub async fn drop_older_than(pool: &PgPool, days: u32) -> DbResult<u64> {
    let n: i64 = sqlx::query_scalar("SELECT host_metrics_drop_partitions($1)")
        .bind(i32::try_from(days).unwrap_or(i32::MAX / 2).min(100_000))
        .fetch_one(pool)
        .await?;
    Ok(n.unsigned_abs())
}

pub async fn purge_hourly_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM host_metrics_hourly WHERE hour < now() - make_interval(days => $1)",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sql_states_use_the_published_limits() {
        assert!(LEVEL.contains(&format!(">= {CRITICAL} THEN 'critical'")));
        assert!(LEVEL.contains(&format!(">= {WARNING} THEN 'warning'")));
    }

    #[test]
    fn sums_stay_in_range() {
        assert_eq!(total([u64::MAX, u64::MAX].into_iter()), 1 << 50);
        assert_eq!(total([1, 2].into_iter()), 3);
    }
}
