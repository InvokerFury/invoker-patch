//! Network devices that the server reads over SNMP, their ports, and the
//! traffic of these.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

/// Devices of one customer.
pub const MAX_DEVICES: i64 = 100;
/// Readings in a row that count as a problem, of a device and of a port.
pub const FAILURES: i16 = 2;
/// After a first problem the device is read again this soon.
const AGAIN_SECS: i32 = 60;
/// A worker that does not finish within this time is gone.
const LEASE_SECS: f64 = 180.0;
/// A port that the device no longer has is forgotten after this time.
const GONE_DAYS: i32 = 7;

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct NetworkDevice {
    pub id: Uuid,
    pub name: String,
    /// `host`, `port` and `login`, without the community or passwords.
    #[schema(value_type = Object)]
    pub access: Json<serde_json::Value>,
    /// Of its alerts: `low`, `medium`, `high` or `critical`.
    pub severity: String,
    pub interval_secs: i32,
    pub enabled: bool,
    pub updater_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
    /// `ok`, `failing` or `unknown` (the server could not read it). Empty
    /// before the first reading.
    pub state: Option<String>,
    pub detail: Option<String>,
    /// Since when it has this state.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub since: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub checked_at: Option<OffsetDateTime>,
    /// When it answered last. The fields below are from then.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub answered_at: Option<OffsetDateTime>,
    pub sys_name: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    /// Seconds since it started, which starts again after 497 days.
    pub uptime_secs: Option<i64>,
    /// It has more ports than are read.
    pub more_ports: bool,
    pub ports: i64,
    pub ports_up: i64,
    pub ports_watched: i64,
    /// Watched ports with a problem.
    pub ports_bad: i64,
    #[serde(skip)]
    #[schema(ignore)]
    pub secret: String,
}

const SELECT: &str = "SELECT d.id, d.name, d.access, d.severity, d.interval_secs, d.enabled, d.updater_name, \
       d.updated_at, d.state, d.detail, d.since, d.checked_at, d.answered_at, d.sys_name, d.description, \
       d.location, d.uptime / 100 AS uptime_secs, d.more_ports, d.secret, \
       n.ports, n.ports_up, n.ports_watched, n.ports_bad \
     FROM snmp_devices d CROSS JOIN LATERAL (SELECT count(*) AS ports, \
         count(*) FILTER (WHERE p.state = 'up') AS ports_up, \
         count(*) FILTER (WHERE p.watched) AS ports_watched, \
         count(*) FILTER (WHERE p.watched AND p.bad >= 2) AS ports_bad \
       FROM snmp_ports p WHERE p.device_id = d.id) n";

/// All devices, problems first.
pub async fn list(pool: &PgPool) -> DbResult<Vec<NetworkDevice>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} ORDER BY d.enabled DESC, array_position(ARRAY['failing', 'unknown'], d.state), \
           n.ports_bad DESC, lower(d.name)"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get(pool: &PgPool, id: Uuid) -> DbResult<NetworkDevice> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE d.id = $1")))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(DbError::NotFound)
}

/// One device, locked against changes by others.
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> DbResult<NetworkDevice> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE d.id = $1 FOR UPDATE OF d"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

#[derive(Debug)]
pub struct DeviceInput<'a> {
    pub name: &'a str,
    pub access: serde_json::Value,
    /// Sealed. `None` keeps the stored one.
    pub secret: Option<String>,
    pub severity: &'a str,
    pub interval_secs: i32,
    pub enabled: bool,
}

/// Add a device. Its id is given, because the secret is sealed for it.
pub async fn insert(
    conn: &mut PgConnection,
    id: Uuid,
    d: &DeviceInput<'_>,
    user: &str,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO snmp_devices (id, name, access, secret, severity, interval_secs, enabled, updater_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(d.name)
    .bind(&d.access)
    .bind(&d.secret)
    .bind(d.severity)
    .bind(d.interval_secs)
    .bind(d.enabled)
    .bind(user)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Replace the settings of a device and read it soon. Ports and their
/// history stay. After another address, login or a pause, what was found
/// before counts no longer, and counting starts again. Open alerts of ports
/// wait for the next readings.
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    d: &DeviceInput<'_>,
    user: &str,
) -> DbResult<()> {
    let fresh = sqlx::query(
        "UPDATE snmp_devices SET state = NULL, failures = 0, detail = NULL, since = NULL, uptime = NULL \
         WHERE id = $1 AND (access <> $2 OR $3 OR enabled <> $4)",
    )
    .bind(id)
    .bind(&d.access)
    .bind(d.secret.is_some())
    .bind(d.enabled)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if fresh > 0 {
        sqlx::query(
            "UPDATE snmp_ports SET counters = NULL, in_bps = NULL, out_bps = NULL, error_percent = NULL, \
               bad = 0 WHERE device_id = $1",
        )
        .bind(id)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query(
        "UPDATE snmp_devices SET name = $2, access = $3, secret = COALESCE($4, secret), severity = $5, \
           interval_secs = $6, enabled = $7, updater_name = $8, updated_at = now(), next_run_at = now(), \
           claimed_at = NULL WHERE id = $1",
    )
    .bind(id)
    .bind(d.name)
    .bind(&d.access)
    .bind(&d.secret)
    .bind(d.severity)
    .bind(d.interval_secs)
    .bind(d.enabled)
    .bind(user)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// How many devices the customer has. Others wait until the transaction
/// ends, so that two at the same time cannot pass the limit.
pub async fn count(conn: &mut PgConnection) -> DbResult<i64> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('snmp_devices'))")
        .execute(&mut *conn)
        .await?;
    Ok(sqlx::query_scalar("SELECT count(*) FROM snmp_devices")
        .fetch_one(conn)
        .await?)
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query("DELETE FROM snmp_devices WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Read a device as soon as a worker is free, but not over and over. False
/// when it is off or was read a moment ago.
pub async fn request_run(conn: &mut PgConnection, id: Uuid, pause_secs: i64) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE snmp_devices SET next_run_at = now() WHERE id = $1 AND enabled \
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
pub struct NetworkPort {
    pub id: i64,
    pub name: String,
    /// What the administrator of the device wrote about it.
    pub alias: Option<String>,
    pub if_index: i64,
    pub speed_mbps: Option<i64>,
    /// Not turned off by the administrator of the device.
    pub enabled: bool,
    /// `up`, `down`, `testing`, `unknown`, `dormant`, `absent` (also when the
    /// device no longer lists it) or `lower_down`.
    pub state: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub since: OffsetDateTime,
    /// Its problems raise an alert.
    pub watched: bool,
    /// `down` or `errors`, once found twice in a row.
    pub problem: Option<String>,
    /// Bits per second in the last interval. Empty when not known.
    pub in_bps: Option<i64>,
    pub out_bps: Option<i64>,
    /// Share of packets with errors in the last interval.
    pub error_percent: Option<f64>,
}

pub async fn ports(pool: &PgPool, device: Uuid) -> DbResult<Vec<NetworkPort>> {
    Ok(sqlx::query_as(
        "SELECT id, name, alias, if_index, speed_mbps, enabled, state, since, watched, \
           CASE WHEN bad >= $2 THEN problem END AS problem, in_bps, out_bps, error_percent \
         FROM snmp_ports WHERE device_id = $1 ORDER BY if_index, name",
    )
    .bind(device)
    .bind(FAILURES)
    .fetch_all(pool)
    .await?)
}

/// Watch ports of a device, or stop it. Returns the names of those that
/// changed.
pub async fn watch(
    conn: &mut PgConnection,
    device: Uuid,
    ports: &[i64],
    watched: bool,
) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "UPDATE snmp_ports SET watched = $3 WHERE device_id = $1 AND id = ANY($2) AND watched <> $3 \
         RETURNING name",
    )
    .bind(device)
    .bind(ports)
    .bind(watched)
    .fetch_all(conn)
    .await?)
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct PortTraffic {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub start: OffsetDateTime,
    /// Mean bits per second.
    pub in_bps: f64,
    pub out_bps: f64,
    /// The highest of one interval.
    pub in_max_bps: i64,
    pub out_max_bps: i64,
    pub errors: i64,
    pub discards: i64,
}

/// The last `days` of a port in steps of `step` minutes, oldest first, made
/// of the rows of `minutes`.
pub async fn traffic(
    pool: &PgPool,
    device: Uuid,
    port: i64,
    days: i32,
    minutes: i16,
    step: i32,
) -> DbResult<Vec<PortTraffic>> {
    let known: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM snmp_ports WHERE id = $1 AND device_id = $2")
            .bind(port)
            .bind(device)
            .fetch_optional(pool)
            .await?;
    known.ok_or(DbError::NotFound)?;
    Ok(sqlx::query_as(
        "SELECT date_bin(make_interval(mins => $4), t.start, 'epoch') AS start, \
           sum(in_bytes)::float8 * 8 / sum(secs) AS in_bps, sum(out_bytes)::float8 * 8 / sum(secs) AS out_bps, \
           max(in_max_bps) AS in_max_bps, max(out_max_bps) AS out_max_bps, \
           sum(errors)::bigint AS errors, sum(discards)::bigint AS discards \
         FROM snmp_traffic t WHERE port_id = $1 AND minutes = $2 AND t.start > now() - make_interval(days => $3) \
         GROUP BY 1 ORDER BY 1",
    )
    .bind(port)
    .bind(minutes)
    .bind(days)
    .bind(step)
    .fetch_all(pool)
    .await?)
}

/// Delete traffic in steps of `minutes` that is older than `days`.
pub async fn purge_traffic(pool: &PgPool, minutes: i16, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM snmp_traffic WHERE minutes = $1 AND start < now() - make_interval(days => $2)",
    )
    .bind(minutes)
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Secrets sealed with a master key other than `key_id` (rotation).
pub async fn sealed_with_other_key(pool: &PgPool, key_id: &str) -> DbResult<Vec<(Uuid, String)>> {
    Ok(
        sqlx::query_as(
            "SELECT id, secret FROM snmp_devices WHERE split_part(secret, '.', 2) <> $1",
        )
        .bind(key_id)
        .fetch_all(pool)
        .await?,
    )
}

pub async fn replace_sealed<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
    old: &str,
    new: &str,
) -> DbResult<bool> {
    Ok(
        sqlx::query("UPDATE snmp_devices SET secret = $3 WHERE id = $1 AND secret = $2")
            .bind(id)
            .bind(old)
            .bind(new)
            .execute(db)
            .await?
            .rows_affected()
            > 0,
    )
}

// ------------------------------------------------------------------ worker

#[derive(Debug, Clone, FromRow)]
pub struct Due {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub access: Json<serde_json::Value>,
    pub secret: String,
    pub interval_secs: i32,
    /// Of the last answer, in hundredths of a second.
    pub uptime: Option<i64>,
    pub answered_at: Option<OffsetDateTime>,
    /// Which claim it is: a later one makes this one void.
    pub claimed_at: OffsetDateTime,
}

/// Claim up to `max` devices that are due.
pub async fn claim_due(pool: &PgPool, max: i64) -> DbResult<Vec<Due>> {
    Ok(sqlx::query_as(
        "UPDATE snmp_devices SET claimed_at = clock_timestamp() WHERE id IN ( \
           SELECT id FROM snmp_devices WHERE enabled AND next_run_at <= now() \
             AND tenant_id IN (SELECT x.id FROM tenants x WHERE x.is_active) \
             AND (claimed_at IS NULL OR claimed_at < now() - make_interval(secs => $1)) \
           ORDER BY next_run_at LIMIT $2 FOR UPDATE SKIP LOCKED) \
         RETURNING id, tenant_id, access, secret, interval_secs, uptime, answered_at, claimed_at",
    )
    .bind(LEASE_SECS)
    .bind(max)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, FromRow)]
pub struct KnownPort {
    pub name: String,
    pub counters: Option<Json<serde_json::Value>>,
    pub problem: Option<String>,
    pub bad: i16,
}

/// What is known of the ports, to compare it with a new reading.
pub async fn known_ports(pool: &PgPool, device: Uuid) -> DbResult<Vec<KnownPort>> {
    Ok(
        sqlx::query_as("SELECT name, counters, problem, bad FROM snmp_ports WHERE device_id = $1")
            .bind(device)
            .fetch_all(pool)
            .await?,
    )
}

/// What a port did since the reading before.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct NewTraffic {
    pub secs: f64,
    pub in_bytes: i64,
    pub out_bytes: i64,
    pub in_bps: i64,
    pub out_bps: i64,
    pub errors: i64,
    pub discards: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NewPort {
    pub name: String,
    pub if_index: i64,
    pub alias: Option<String>,
    pub speed_mbps: Option<i64>,
    pub enabled: bool,
    pub state: &'static str,
    pub problem: Option<&'static str>,
    pub bad: i16,
    pub counters: serde_json::Value,
    pub error_percent: Option<f64>,
    #[serde(flatten)]
    pub traffic: Option<NewTraffic>,
}

#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub sys_name: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub uptime: Option<i64>,
    pub more_ports: bool,
    /// The highest number that was read.
    pub read_to: Option<i64>,
    pub ports: Vec<NewPort>,
}

/// Store that a claimed device was not read. Nothing happens when it was
/// changed, deleted or claimed again in the meantime.
pub async fn failed(pool: &PgPool, due: &Due, state: &str, detail: &str) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE snmp_devices SET state = $3, detail = $4, \
           failures = CASE $3 WHEN 'failing' THEN least(failures + 1, $5) ELSE failures END, \
           since = CASE WHEN state IS DISTINCT FROM $3 THEN now() ELSE since END, \
           checked_at = now(), claimed_at = NULL, next_run_at = now() + make_interval(secs => \
             CASE WHEN $3 = 'failing' AND failures = 0 THEN least(interval_secs, $6) ELSE interval_secs END) \
         WHERE id = $1 AND claimed_at = $2",
    )
    .bind(due.id)
    .bind(due.claimed_at)
    .bind(state)
    .bind(detail)
    .bind(FAILURES)
    .bind(AGAIN_SECS)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// Store what a claimed device answered, as [`failed`] does.
pub async fn answered(pool: &PgPool, due: &Due, a: &Answer) -> DbResult<bool> {
    let mut tx = pool.begin().await?;
    let mine = sqlx::query(
        "UPDATE snmp_devices SET state = 'ok', detail = NULL, failures = 0, \
           since = CASE WHEN state IS DISTINCT FROM 'ok' THEN now() ELSE since END, \
           checked_at = now(), answered_at = now(), claimed_at = NULL, sys_name = $3, description = $4, \
           location = $5, uptime = $6, more_ports = $7, \
           next_run_at = now() + make_interval(secs => interval_secs) \
         WHERE id = $1 AND claimed_at = $2",
    )
    .bind(due.id)
    .bind(due.claimed_at)
    .bind(a.sys_name.as_deref())
    .bind(a.description.as_deref())
    .bind(a.location.as_deref())
    .bind(a.uptime)
    .bind(a.more_ports)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if mine == 0 {
        return Ok(false);
    }
    // All ports in one statement: a device can have hundreds.
    sqlx::query(
        "WITH new AS (SELECT * FROM jsonb_to_recordset($2) AS x(name text, if_index bigint, alias text, \
             speed_mbps bigint, enabled bool, state text, problem text, bad smallint, counters jsonb, \
             secs float8, in_bytes bigint, out_bytes bigint, in_bps bigint, out_bps bigint, errors bigint, \
             discards bigint, error_percent float8)), \
         p AS (INSERT INTO snmp_ports AS p (device_id, name, if_index, alias, speed_mbps, enabled, state, \
             problem, bad, problem_since, counters, in_bps, out_bps, error_percent) \
           SELECT $1, name, if_index, alias, speed_mbps, enabled, state, problem, bad, \
             CASE WHEN problem IS NOT NULL THEN now() END, counters, in_bps, out_bps, error_percent FROM new \
           ON CONFLICT (device_id, name) DO UPDATE SET if_index = EXCLUDED.if_index, alias = EXCLUDED.alias, \
             speed_mbps = EXCLUDED.speed_mbps, enabled = EXCLUDED.enabled, state = EXCLUDED.state, \
             since = CASE WHEN p.state <> EXCLUDED.state THEN now() ELSE p.since END, seen_at = now(), \
             problem = EXCLUDED.problem, bad = EXCLUDED.bad, \
             problem_since = CASE WHEN p.problem = EXCLUDED.problem THEN p.problem_since \
               ELSE EXCLUDED.problem_since END, \
             counters = EXCLUDED.counters, in_bps = EXCLUDED.in_bps, out_bps = EXCLUDED.out_bps, \
             error_percent = EXCLUDED.error_percent \
           RETURNING p.id, p.name) \
         INSERT INTO snmp_traffic AS t (port_id, minutes, start, secs, in_bytes, out_bytes, in_max_bps, \
             out_max_bps, errors, discards) \
           SELECT p.id, m, date_bin(make_interval(mins => m), now(), 'epoch'), secs, in_bytes, out_bytes, \
             in_bps, out_bps, errors, discards \
           FROM new JOIN p USING (name) CROSS JOIN unnest(ARRAY[10, 60]) m \
           WHERE secs IS NOT NULL AND state = 'up' \
           ON CONFLICT (port_id, minutes, start) DO UPDATE SET secs = t.secs + EXCLUDED.secs, \
             in_bytes = t.in_bytes + EXCLUDED.in_bytes, out_bytes = t.out_bytes + EXCLUDED.out_bytes, \
             in_max_bps = greatest(t.in_max_bps, EXCLUDED.in_max_bps), \
             out_max_bps = greatest(t.out_max_bps, EXCLUDED.out_max_bps), \
             errors = t.errors + EXCLUDED.errors, discards = t.discards + EXCLUDED.discards",
    )
    .bind(due.id)
    .bind(Json(&a.ports))
    .execute(&mut *tx)
    .await?;
    // Ports that the device no longer lists. With more ports than are read,
    // those with a higher number are only out of sight. A device that lists
    // none at all is still starting.
    sqlx::query(
        "UPDATE snmp_ports SET since = CASE WHEN state <> 'absent' THEN now() ELSE since END, \
           state = 'absent', counters = NULL, in_bps = NULL, out_bps = NULL, error_percent = NULL, \
           bad = CASE WHEN NOT enabled THEN 0 WHEN problem = 'down' THEN least(bad + 1, $2) ELSE 1 END, \
           problem_since = CASE WHEN problem = 'down' THEN problem_since WHEN enabled THEN now() END, \
           problem = CASE WHEN enabled THEN 'down' END \
         WHERE device_id = $1 AND seen_at < now() AND $4 AND (NOT $3 OR if_index <= $5)",
    )
    .bind(due.id)
    .bind(FAILURES)
    .bind(a.more_ports)
    .bind(!a.ports.is_empty())
    .bind(a.read_to)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM snmp_ports WHERE device_id = $1 AND NOT watched AND seen_at < now() - make_interval(days => $2)",
    )
    .bind(due.id)
    .bind(GONE_DAYS)
    .execute(&mut *tx)
    .await?;
    // Look again soon at a watched port that has just gone down.
    sqlx::query(
        "UPDATE snmp_devices SET next_run_at = now() + make_interval(secs => least(interval_secs, $2)) \
         WHERE id = $1 AND EXISTS (SELECT 1 FROM snmp_ports \
           WHERE device_id = $1 AND watched AND problem = 'down' AND bad = 1)",
    )
    .bind(due.id)
    .bind(AGAIN_SECS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

#[derive(Debug, FromRow)]
pub struct Problem {
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    pub device: String,
    pub host: String,
    pub severity: String,
    /// Empty when it concerns the device.
    pub port_id: Option<i64>,
    pub port: Option<String>,
    pub alias: Option<String>,
    /// `device`, `down` or `errors`.
    pub problem: String,
    pub detail: Option<String>,
    pub error_percent: Option<f64>,
    pub since: OffsetDateTime,
    /// Found often enough for an alert. Otherwise an open one goes on.
    pub certain: bool,
}

/// Devices that were not read, and watched ports with a problem. While a
/// device does not answer, its ports stay as they were.
pub async fn problems(conn: &mut PgConnection) -> DbResult<Vec<Problem>> {
    Ok(sqlx::query_as(
        "SELECT id AS device_id, tenant_id, name AS device, access ->> 'host' AS host, severity, \
           NULL::bigint AS port_id, NULL::text AS port, NULL::text AS alias, 'device' AS problem, detail, \
           NULL::float8 AS error_percent, COALESCE(since, now()) AS since, \
           (state = 'failing' AND failures >= $1) IS TRUE AS certain \
         FROM snmp_devices WHERE enabled AND state IS DISTINCT FROM 'ok' \
         UNION ALL \
         SELECT d.id, d.tenant_id, d.name, d.access ->> 'host', d.severity, p.id, p.name, p.alias, p.problem, \
           p.state, p.error_percent, COALESCE(p.problem_since, now()), p.bad >= $1 \
         FROM snmp_ports p JOIN snmp_devices d ON d.id = p.device_id \
         WHERE d.enabled AND p.watched AND p.problem IS NOT NULL",
    )
    .bind(FAILURES)
    .fetch_all(conn)
    .await?)
}
