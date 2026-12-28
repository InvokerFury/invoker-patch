//! For how long hosts, websites and ports were available. Only time in which
//! that was known counts: neither a server nor a worker that was away makes a
//! host look down.

use std::collections::HashMap;

use serde::Serialize;
use sqlx::{FromRow, PgPool};
use time::Date;
use uuid::Uuid;

use super::alerts::{REACHABLE_GAP_SECS, REACHABLE_SINCE, REACHABLE_UNTIL};
use super::applications::ADDRESSES;
use super::compliance::{HOSTS, SCOPE, Scope};
use super::maintenance;
use crate::DbResult;

/// The target, in percent, when none is given.
pub const TARGET: f64 = 99.9;
/// The worker counts at least this often, or it was away.
const LATE_SECS: f64 = 150.0;
/// Row of `alert_scan_state` that says when the worker counted last.
const COUNTED: &str = "availability.counted";

/// Count the time since the last call for every active host. A host is down
/// from its last heartbeat on, once it has been silent for
/// `offline_after_secs`. While Invoker patches it, or during a maintenance
/// period, that is planned.
///
/// Nothing is counted for the time before the first call, nor for a time in
/// which no server or no worker ran.
pub async fn record(pool: &PgPool, offline_after_secs: i64) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('host_availability'))")
            .fetch_one(&mut *tx)
            .await?;
    if !locked {
        return Ok(());
    }
    let present: Option<bool> = sqlx::query_scalar(
        "SELECT scanned_until > now() - make_interval(secs => $2) FROM alert_scan_state WHERE name = $1",
    )
    .bind(COUNTED)
    .bind(LATE_SECS)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO alert_scan_state (name, scanned_until) VALUES ($1, now()) \
         ON CONFLICT (name) DO UPDATE SET scanned_until = now()",
    )
    .bind(COUNTED)
    .execute(&mut *tx)
    .await?;
    // `seen` minus `counted` is long only when a host went silent and came
    // back between two calls.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH w AS (SELECT s.scanned_until AS since FROM alert_scan_state s \
             JOIN alert_scan_state u ON u.name = $2 \
             WHERE s.name = $1 AND u.scanned_until > now() - make_interval(secs => $3)), \
         x AS (SELECT a.id, greatest(a.last_seen_at, a.enrolled_at) AS seen, w.since, c.counted_until, \
               CASE WHEN $5 AND c.agent_id IS NOT NULL THEN greatest(c.counted_until, a.enrolled_at, w.since) \
                 ELSE now() END AS counted, \
               COALESCE(c.down, false) AS was_down, \
               EXISTS (SELECT 1 FROM patch_job_targets t WHERE t.agent_id = a.id \
                 AND t.status IN ('running', 'verifying', 'checking')) OR a.id IN ({}) AS patching \
             FROM agents a CROSS JOIN w LEFT JOIN host_availability_state c ON c.agent_id = a.id \
             WHERE a.status = 'active'), \
         h AS (SELECT *, greatest(seen, since) <= now() - make_interval(secs => $4) AS silent, \
               seen - counted > make_interval(secs => $4) AS returned, \
               was_down AND seen <= counted_until AS still_down FROM x), \
         spans AS ( \
             SELECT id, CASE WHEN NOT returned THEN 'up' WHEN patching THEN 'planned' ELSE 'down' END AS kind, \
                 (returned AND NOT patching)::int AS outages, counted AS b, seen AS e FROM h WHERE seen > counted \
             UNION ALL \
             SELECT id, CASE WHEN patching THEN 'planned' ELSE 'down' END, (NOT patching AND NOT still_down)::int, \
                 greatest(counted, seen), now() FROM h \
               WHERE silent AND greatest(counted, seen) < now()), \
         utc AS (SELECT id, kind, outages, b AT TIME ZONE 'UTC' AS b, e AT TIME ZONE 'UTC' AS e FROM spans), \
         parts AS (SELECT id, kind, d::date AS day, \
               extract(epoch FROM least(e, d + interval '1 day') - greatest(b, d))::float8 AS secs, \
               CASE WHEN d <= b THEN outages ELSE 0 END AS outages \
             FROM utc CROSS JOIN LATERAL generate_series(date_trunc('day', b), e, interval '1 day') d), \
         daily AS (INSERT INTO host_availability_daily AS x (agent_id, day, up_secs, down_secs, planned_secs, outages) \
             SELECT id, day, COALESCE(sum(secs) FILTER (WHERE kind = 'up'), 0), \
               COALESCE(sum(secs) FILTER (WHERE kind = 'down'), 0), \
               COALESCE(sum(secs) FILTER (WHERE kind = 'planned'), 0), sum(outages) \
             FROM parts GROUP BY id, day HAVING sum(secs) > 0 \
             ON CONFLICT (agent_id, day) DO UPDATE SET up_secs = x.up_secs + EXCLUDED.up_secs, \
               down_secs = x.down_secs + EXCLUDED.down_secs, planned_secs = x.planned_secs + EXCLUDED.planned_secs, \
               outages = x.outages + EXCLUDED.outages) \
         INSERT INTO host_availability_state AS c (agent_id, counted_until, down) \
         SELECT id, CASE WHEN silent THEN now() ELSE greatest(counted, seen) END, \
           CASE WHEN silent AND counted < now() THEN NOT patching OR still_down ELSE still_down END FROM h \
         ON CONFLICT (agent_id) DO UPDATE SET down = EXCLUDED.down, \
           counted_until = greatest(c.counted_until, EXCLUDED.counted_until)",
        maintenance::HOSTS
    )))
    .bind(REACHABLE_SINCE)
    .bind(REACHABLE_UNTIL)
    .bind(REACHABLE_GAP_SECS)
    .bind(offline_after_secs as f64)
    .bind(present == Some(true))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// How one host, website or port did in a period.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Availability {
    /// `host`, `website` or `port`.
    pub kind: String,
    pub id: Uuid,
    pub name: String,
    pub environment: Option<String>,
    /// Of a host, reported by its agent.
    pub addresses: Vec<String>,
    /// Names of the applications that it belongs to. Empty for users limited
    /// to host groups.
    pub applications: Vec<String>,
    pub up_secs: f64,
    /// Unplanned.
    pub down_secs: f64,
    /// Down while Invoker was patching the host, or during a maintenance period.
    /// Not part of the uptime.
    pub planned_secs: f64,
    /// Unplanned ones that began in the period. Not counted for websites and
    /// ports.
    pub outages: Option<i64>,
    /// Percent of the period, up to now and from the enrollment of a host on,
    /// in which it was measured.
    pub measured_percent: f64,
}

/// Percent of the time in which something was up, without planned time.
fn percent(up: f64, down: f64) -> Option<f64> {
    (up + down > 0.0).then(|| 100.0 * up / (up + down))
}

impl Availability {
    /// Empty when nothing was measured.
    pub fn uptime(&self) -> Option<f64> {
        percent(self.up_secs, self.down_secs)
    }

    /// Seconds of downtime that the target allows for the measured time.
    pub fn allowed_secs(&self, target: f64) -> f64 {
        (self.up_secs + self.down_secs) * (100.0 - target) / 100.0
    }

    /// `met`, `missed` or `not_measured`.
    pub fn status(&self, target: f64) -> &'static str {
        match self.uptime() {
            None => "not_measured",
            // A microsecond for the rounding of floating point numbers.
            Some(_) if self.down_secs <= self.allowed_secs(target) + 1e-6 => "met",
            Some(_) => "missed",
        }
    }
}

/// All of them together.
#[derive(Debug, Clone, Default, PartialEq, Serialize, utoipa::ToSchema)]
pub struct Totals {
    pub met: usize,
    pub missed: usize,
    pub not_measured: usize,
    /// Of the whole measured time.
    pub uptime: Option<f64>,
    pub down_secs: f64,
    pub planned_secs: f64,
}

pub fn totals(items: &[Availability], target: f64) -> Totals {
    let mut t = Totals::default();
    let mut up = 0.0;
    for i in items {
        match i.status(target) {
            "met" => t.met += 1,
            "missed" => t.missed += 1,
            _ => t.not_measured += 1,
        }
        up += i.up_secs;
        t.down_secs += i.down_secs;
        t.planned_secs += i.planned_secs;
    }
    t.uptime = percent(up, t.down_secs);
    t
}

/// What to list besides the [`Scope`].
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, utoipa::IntoParams)]
pub struct Select {
    /// `hosts`, `checks` for websites and ports, or `applications` for what
    /// belongs to any application. Everything when omitted.
    pub show: Option<String>,
    /// Only what belongs to this application.
    pub application_id: Option<Uuid>,
}

impl Select {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn hosts(&self) -> bool {
        self.show.as_deref() != Some("checks")
    }

    /// Whether the answer tells what belongs to applications. They name
    /// hosts that a user limited to host groups must not know of.
    pub fn by_application(&self) -> bool {
        self.application_id.is_some() || self.show.as_deref() == Some("applications")
    }
}

/// Whether websites and ports belong to what is asked for: they have no
/// group, environment or host.
pub fn with_checks(s: &Scope, which: &Select) -> bool {
    which.show.as_deref() != Some("hosts")
        && s.group_id.is_none()
        && s.environment.is_none()
        && s.os_distro.is_none()
        && s.agent_id.is_none()
        && s.allowed.is_none()
}

/// [`SCOPE`] with the hosts that were revoked since: a finished month does not
/// change.
fn ever(or: &str) -> String {
    SCOPE.replacen("a.status = 'active'", or, 1)
}

/// Everything in scope from one day to another (UTC, both included), worst
/// first and without figures last.
pub async fn list(
    pool: &PgPool,
    s: &Scope,
    which: &Select,
    from: Date,
    to: Date,
) -> DbResult<Vec<Availability>> {
    let scope = ever("(a.status = 'active' OR d.agent_id IS NOT NULL)");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT * FROM ( \
           SELECT 'host' AS kind, a.id, a.hostname AS name, a.environment, {ADDRESSES} AS addresses, \
             ARRAY(SELECT p.name FROM applications p WHERE $10 AND a.id = ANY(p.agent_ids) ORDER BY lower(p.name)) AS applications, \
             COALESCE(d.up, 0) AS up_secs, \
             COALESCE(d.down, 0) AS down_secs, COALESCE(d.planned, 0) AS planned_secs, COALESCE(d.outages, 0) AS outages, \
             COALESCE(least(100, 100 * (d.up + d.down + d.planned) / nullif(extract(epoch FROM \
               least(now(), ($6::date + 1)::timestamp AT TIME ZONE 'UTC') \
               - greatest(a.enrolled_at, $5::date::timestamp AT TIME ZONE 'UTC'))::float8, 0)), 0) AS measured_percent \
           FROM {HOSTS} LEFT JOIN (SELECT agent_id, sum(up_secs) AS up, sum(down_secs) AS down, \
               sum(planned_secs) AS planned, sum(outages) AS outages \
             FROM host_availability_daily WHERE day BETWEEN $5 AND $6 GROUP BY agent_id) d ON d.agent_id = a.id \
           WHERE $9 AND {scope} AND ($8::uuid IS NULL OR EXISTS (SELECT 1 FROM applications p \
             WHERE p.id = $8 AND a.id = ANY(p.agent_ids))) \
             AND (NOT $11 OR EXISTS (SELECT 1 FROM applications p WHERE a.id = ANY(p.agent_ids))) \
           UNION ALL \
           SELECT c.target->>'kind', c.id, c.name, NULL, ARRAY[]::text[], \
             ARRAY(SELECT p.name FROM applications p WHERE $10 AND c.id = ANY(p.check_ids) ORDER BY lower(p.name)), \
             COALESCE(h.up, 0), COALESCE(h.down, 0), COALESCE(h.planned, 0), NULL, \
             COALESCE(least(100, 100 * (h.up + h.down + h.planned) / nullif(extract(epoch FROM \
               least(now(), ($6::date + 1)::timestamp AT TIME ZONE 'UTC') \
               - $5::date::timestamp AT TIME ZONE 'UTC')::float8, 0)), 0) \
           FROM external_checks c LEFT JOIN (SELECT check_id, sum(up_secs)::float8 AS up, sum(down_secs)::float8 AS down, \
               sum(planned_secs)::float8 AS planned \
             FROM external_check_hours WHERE hour >= $5::date::timestamp AT TIME ZONE 'UTC' \
               AND hour < ($6::date + 1)::timestamp AT TIME ZONE 'UTC' GROUP BY check_id) h ON h.check_id = c.id \
           WHERE $7 AND c.target->>'kind' IN ('website', 'port') AND ($8::uuid IS NULL OR EXISTS (SELECT 1 FROM applications p \
             WHERE p.id = $8 AND c.id = ANY(p.check_ids))) \
             AND (NOT $11 OR EXISTS (SELECT 1 FROM applications p WHERE c.id = ANY(p.check_ids)))) x \
         ORDER BY up_secs / nullif(up_secs + down_secs, 0) NULLS LAST, name, id"
    )))
    .bind(s.group_id)
    .bind(&s.environment)
    .bind(&s.os_distro)
    .bind(s.host_ids())
    .bind(from)
    .bind(to)
    .bind(with_checks(s, which))
    .bind(which.application_id)
    .bind(which.hosts())
    .bind(s.allowed.is_none())
    .bind(which.by_application())
    .fetch_all(pool)
    .await?)
}

/// Uptime of each day of the period, for some of them. Empty for a day that
/// was not measured.
pub async fn days(
    pool: &PgPool,
    ids: &[Uuid],
    from: Date,
    to: Date,
) -> DbResult<HashMap<Uuid, Vec<Option<f64>>>> {
    let rows: Vec<(Uuid, i32, f64, f64)> = sqlx::query_as(
        "SELECT agent_id, day - $2, up_secs, down_secs FROM host_availability_daily \
           WHERE agent_id = ANY($1) AND day BETWEEN $2 AND $3 \
         UNION ALL \
         SELECT check_id, (hour AT TIME ZONE 'UTC')::date - $2, sum(up_secs)::float8, sum(down_secs)::float8 \
           FROM external_check_hours WHERE check_id = ANY($1) AND hour >= $2::date::timestamp AT TIME ZONE 'UTC' \
             AND hour < ($3::date + 1)::timestamp AT TIME ZONE 'UTC' GROUP BY 1, 2",
    )
    .bind(ids)
    .bind(from)
    .bind(to)
    .fetch_all(pool)
    .await?;
    let n = ((to - from).whole_days() + 1).max(0) as usize;
    let mut out: HashMap<Uuid, Vec<Option<f64>>> =
        ids.iter().map(|id| (*id, vec![None; n])).collect();
    for (id, day, up, down) in rows {
        if let Some(d) = out.get_mut(&id).and_then(|d| d.get_mut(day as usize)) {
            *d = percent(up, down);
        }
    }
    Ok(out)
}

/// The first day with figures of hosts in scope.
pub async fn since(pool: &PgPool, s: &Scope) -> DbResult<Option<Date>> {
    let scope = ever("TRUE");
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT min(d.day) FROM {HOSTS} JOIN host_availability_daily d ON d.agent_id = a.id WHERE {scope}"
    )))
    .bind(s.group_id)
    .bind(&s.environment)
    .bind(&s.os_distro)
    .bind(s.host_ids())
    .fetch_one(pool)
    .await?)
}

pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM host_availability_daily WHERE day < (now() AT TIME ZONE 'UTC')::date - $1",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}
