//! Maintenance periods: while one is open for a host, website, port or
//! network device, alerts that it does not work are held back, and downtime
//! counts as planned.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::{OffsetDateTime, Time};
use uuid::Uuid;

use super::patches::WindowRule;
use crate::{DbError, DbResult};

/// Most periods of a customer that are not over.
pub const MAX: i64 = 200;

/// Kinds that are held back besides [`super::alerts::MONITORING`]. Whatever
/// is about security, such as a new account, is sent at any time.
const ALSO_HELD: &str = "host.rebooted";

/// Whether the period `m` covers the host `a`. It does not say whether the
/// period is open.
const COVERS_HOST: &str = "m.tenant_id = a.tenant_id AND (m.everything OR a.id = ANY(m.agent_ids) \
    OR a.environment = ANY(m.environments) OR EXISTS (SELECT 1 FROM host_group_members g \
      WHERE g.agent_id = a.id AND g.group_id = ANY(m.group_ids)))";

/// When the maintenance of the host `a` ends; null when there is none.
pub(crate) const HOST_UNTIL: &str = "(SELECT max(maintenance_until(m, now())) FROM maintenance_periods m \
    WHERE m.tenant_id = a.tenant_id AND (m.everything OR a.id = ANY(m.agent_ids) \
      OR a.environment = ANY(m.environments) OR EXISTS (SELECT 1 FROM host_group_members g \
        WHERE g.agent_id = a.id AND g.group_id = ANY(m.group_ids))))";

/// Hosts with an open period: `SELECT` of their ids. One join for each kind
/// of scope: comparing every host with every period is slow with many of
/// both.
pub(crate) const HOSTS: &str = "WITH open_m AS MATERIALIZED (SELECT * FROM maintenance_periods p \
      WHERE maintenance_until(p, now()) IS NOT NULL) \
    SELECT a.id FROM open_m m CROSS JOIN LATERAL unnest(m.agent_ids) x(id) \
      JOIN agents a ON a.id = x.id AND a.tenant_id = m.tenant_id \
    UNION SELECT a.id FROM open_m m CROSS JOIN LATERAL unnest(m.environments) x(name) \
      JOIN agents a ON a.environment = x.name AND a.tenant_id = m.tenant_id \
    UNION SELECT a.id FROM open_m m CROSS JOIN LATERAL unnest(m.group_ids) x(id) \
      JOIN host_group_members g ON g.group_id = x.id JOIN agents a ON a.id = g.agent_id AND a.tenant_id = m.tenant_id \
    UNION SELECT a.id FROM agents a WHERE a.tenant_id IN (SELECT m.tenant_id FROM open_m m WHERE m.everything)";

/// How many of the last `old.secs` seconds up to `old.due`, in which the
/// external check `old` failed, a period was open for it. Looks every ten
/// seconds: checks can be an hour apart, and a period can begin or end in
/// between.
pub(crate) const CHECK_SECS: &str = "(SELECT round(old.secs * avg(CASE WHEN EXISTS (SELECT 1 FROM maintenance_periods m \
      WHERE m.tenant_id = old.tenant_id AND (m.everything OR old.id = ANY(m.check_ids)) \
        AND t.at >= m.covers_since AND maintenance_until(m, t.at) IS NOT NULL) THEN 1 ELSE 0 END))::int \
    FROM (SELECT greatest(1, ceil(old.secs / 10.0))::int AS parts) n \
    CROSS JOIN LATERAL (SELECT old.due - make_interval(secs => old.secs * (i + 0.5) / n.parts) AS at \
      FROM generate_series(0, n.parts - 1) i) t)";

/// Whether the alert `e` is held back now. `kinds` is the placeholder of
/// [`super::alerts::MONITORING`].
pub(crate) fn held(kinds: &str) -> String {
    format!(
        "((e.kind = ANY({kinds}) OR e.kind = '{ALSO_HELD}') AND EXISTS (SELECT 1 FROM maintenance_periods m \
           LEFT JOIN agents a ON a.id = e.agent_id \
           WHERE m.tenant_id = e.tenant_id AND maintenance_until(m, now()) IS NOT NULL \
             AND (({COVERS_HOST}) OR m.everything \
               OR (e.kind LIKE 'external.%' AND e.details ->> 'check_id' = ANY(m.check_ids::text[])) \
               OR (e.kind LIKE 'network.%' AND e.details ->> 'device_id' = ANY(m.device_ids::text[])))))"
    )
}

/// Something that a period names.
#[derive(Debug, Clone, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct Named {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct MaintenancePeriod {
    pub id: Uuid,
    pub name: String,
    pub reason: String,
    /// Of a period that takes place once.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub starts_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub ends_at: Option<OffsetDateTime>,
    /// Of a period that takes place every week: ISO weekdays, 1 = Monday.
    pub days_of_week: Option<Vec<i16>>,
    /// Local, `HH:MM`.
    pub start_time: Option<String>,
    pub duration_minutes: Option<i32>,
    pub utc_offset_minutes: Option<i32>,
    pub everything: bool,
    #[schema(value_type = Vec<Named>)]
    pub hosts: Json<Vec<Named>>,
    #[schema(value_type = Vec<Named>)]
    pub groups: Json<Vec<Named>>,
    pub environments: Vec<String>,
    /// Websites, ports, certificates and domains.
    #[schema(value_type = Vec<Named>)]
    pub checks: Json<Vec<Named>>,
    /// Network devices.
    #[schema(value_type = Vec<Named>)]
    pub devices: Json<Vec<Named>>,
    pub created_by_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    /// Open now, until then.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub open_until: Option<OffsetDateTime>,
    /// When it opens next.
    #[sqlx(default)]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub next_at: Option<OffsetDateTime>,
    /// It took place and does not come again.
    pub over: bool,
    #[serde(skip)]
    #[sqlx(rename = "start_time_raw")]
    start_raw: Option<Time>,
}

/// What a list of ids names, by name.
fn named(ids: &str, table: &str, name: &str) -> String {
    format!(
        "COALESCE((SELECT jsonb_agg(jsonb_build_object('id', x.id, 'name', x.{name}) ORDER BY lower(x.{name}), x.id) \
           FROM {table} x WHERE x.id = ANY(m.{ids}) AND x.tenant_id = m.tenant_id), '[]')"
    )
}

fn select() -> String {
    format!(
        "SELECT m.id, m.name, m.reason, m.starts_at, m.ends_at, m.days_of_week, \
           to_char(m.start_time, 'HH24:MI') AS start_time, m.start_time AS start_time_raw, \
           m.duration_minutes, m.utc_offset_minutes, m.everything, {} AS hosts, {} AS groups, m.environments, \
           {} AS checks, {} AS devices, m.created_by_name, m.created_at, \
           maintenance_until(m, now()) AS open_until, COALESCE(m.ends_at <= now(), FALSE) AS over \
         FROM maintenance_periods m",
        named("agent_ids", "agents", "hostname"),
        named("group_ids", "host_groups", "name"),
        named("check_ids", "external_checks", "name"),
        named("device_ids", "snmp_devices", "name"),
    )
}

impl MaintenancePeriod {
    fn with_next(mut self, now: OffsetDateTime) -> Self {
        self.next_at = match (
            &self.days_of_week,
            self.start_raw,
            self.duration_minutes,
            self.utc_offset_minutes,
        ) {
            (Some(days), Some(start_time), Some(duration_minutes), Some(utc_offset_minutes)) => {
                WindowRule {
                    days_of_week: days.clone(),
                    start_time,
                    duration_minutes,
                    utc_offset_minutes,
                    enabled: true,
                }
                .window()
                .next_start(now)
            }
            _ => self.starts_at.filter(|s| *s > now),
        };
        self
    }
}

/// Open ones, then those that come next, then up to 50 that are over, the
/// last one first.
pub async fn list(pool: &PgPool, now: OffsetDateTime) -> DbResult<Vec<MaintenancePeriod>> {
    let rows: Vec<MaintenancePeriod> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY COALESCE(m.ends_at <= now(), FALSE), m.ends_at DESC NULLS FIRST, m.id LIMIT {}",
        select(),
        MAX + 50
    )))
    .fetch_all(pool)
    .await?;
    let (over, mut live): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .map(|p| p.with_next(now))
        .partition(|p| p.over);
    live.sort_by_key(|p| (p.open_until.is_none(), p.open_until.or(p.next_at)));
    live.extend(over.into_iter().take(50));
    Ok(live)
}

/// One period, locked against changes by others.
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> DbResult<MaintenancePeriod> {
    let p: MaintenancePeriod = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE m.id = $1 FOR UPDATE OF m",
        select()
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)?;
    Ok(p.with_next(OffsetDateTime::now_utc()))
}

#[derive(Debug, Clone, PartialEq)]
pub enum When {
    Once {
        starts_at: OffsetDateTime,
        ends_at: OffsetDateTime,
    },
    Weekly {
        days_of_week: Vec<i16>,
        start_time: Time,
        duration_minutes: i32,
        utc_offset_minutes: i32,
    },
}

#[derive(Debug, Clone)]
pub struct Input {
    pub name: String,
    pub reason: String,
    pub when: When,
    pub everything: bool,
    pub agent_ids: Vec<Uuid>,
    pub group_ids: Vec<Uuid>,
    pub environments: Vec<String>,
    pub check_ids: Vec<Uuid>,
    pub device_ids: Vec<Uuid>,
}

/// The first list that names something the customer does not have.
pub async fn unknown(conn: &mut PgConnection, i: &Input) -> DbResult<Option<&'static str>> {
    Ok(sqlx::query_scalar(
        "SELECT what FROM (VALUES \
           ('host', cardinality($1::uuid[]) - (SELECT count(*) FROM agents WHERE id = ANY($1))), \
           ('host group', cardinality($2::uuid[]) - (SELECT count(*) FROM host_groups WHERE id = ANY($2))), \
           ('check', cardinality($3::uuid[]) - (SELECT count(*) FROM external_checks WHERE id = ANY($3))), \
           ('network device', cardinality($4::uuid[]) - (SELECT count(*) FROM snmp_devices WHERE id = ANY($4))) \
         ) v(what, missing) WHERE missing > 0 LIMIT 1",
    )
    .bind(&i.agent_ids)
    .bind(&i.group_ids)
    .bind(&i.check_ids)
    .bind(&i.device_ids)
    .fetch_optional(conn)
    .await?
    .map(|w: String| match w.as_str() {
        "host" => "host",
        "host group" => "host group",
        "check" => "check",
        _ => "network device",
    }))
}

/// The time of the transaction, which decides whether a period is open.
pub async fn now(conn: &mut PgConnection) -> DbResult<OffsetDateTime> {
    Ok(sqlx::query_scalar("SELECT now()").fetch_one(conn).await?)
}

/// Periods that are not over.
pub async fn count<'e>(db: impl PgExecutor<'e>) -> DbResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM maintenance_periods WHERE ends_at IS NULL OR ends_at > now()",
    )
    .fetch_one(db)
    .await?)
}

/// Create a period, or change the one with this id. Returns its id.
pub async fn save(
    conn: &mut PgConnection,
    id: Option<Uuid>,
    i: &Input,
    user: &str,
) -> DbResult<Uuid> {
    let (mut starts, mut ends, mut days, mut start, mut minutes, mut offset) =
        (None, None, None, None, None, None);
    match &i.when {
        When::Once { starts_at, ends_at } => (starts, ends) = (Some(*starts_at), Some(*ends_at)),
        When::Weekly {
            days_of_week,
            start_time,
            duration_minutes,
            utc_offset_minutes,
        } => {
            (days, start) = (Some(days_of_week), Some(*start_time));
            (minutes, offset) = (Some(*duration_minutes), Some(*utc_offset_minutes));
        }
    }
    let sql = if id.is_some() {
        "UPDATE maintenance_periods SET name = $2, reason = $3, starts_at = $4, ends_at = $5, days_of_week = $6, \
           start_time = $7, duration_minutes = $8, utc_offset_minutes = $9, everything = $10, agent_ids = $11, \
           group_ids = $12, environments = $13, check_ids = $14, device_ids = $15, updated_at = now(), \
           covers_since = CASE WHEN (starts_at, days_of_week, start_time, duration_minutes, utc_offset_minutes, \
             everything, agent_ids, group_ids, environments, check_ids, device_ids) \
             IS NOT DISTINCT FROM ($4::timestamptz, $6::smallint[], $7::time, $8::int, $9::int, $10::bool, $11::uuid[], \
             $12::uuid[], $13::text[], $14::uuid[], $15::uuid[]) THEN covers_since ELSE now() END \
         WHERE id = $1 AND $16::text IS NOT NULL RETURNING id"
    } else {
        "INSERT INTO maintenance_periods (id, name, reason, starts_at, ends_at, days_of_week, start_time, \
           duration_minutes, utc_offset_minutes, everything, agent_ids, group_ids, environments, check_ids, \
           device_ids, created_by_name) \
         VALUES (COALESCE($1, gen_random_uuid()), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
         RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .bind(&i.name)
        .bind(&i.reason)
        .bind(starts)
        .bind(ends)
        .bind(days)
        .bind(start)
        .bind(minutes)
        .bind(offset)
        .bind(i.everything)
        .bind(&i.agent_ids)
        .bind(&i.group_ids)
        .bind(&i.environments)
        .bind(&i.check_ids)
        .bind(&i.device_ids)
        .bind(user)
        .fetch_optional(conn)
        .await
        .map_err(DbError::classify)?
        .ok_or(DbError::NotFound)
}

/// End an open period that takes place once. False when it is not open or
/// comes every week.
pub async fn end_now(conn: &mut PgConnection, id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE maintenance_periods SET ends_at = now(), updated_at = now() \
         WHERE id = $1 AND starts_at <= now() AND ends_at > now()",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let n = sqlx::query("DELETE FROM maintenance_periods WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Active hosts with an open period, as far as `allowed` may see them.
pub async fn hosts_now(pool: &PgPool, allowed: Option<&[Uuid]>) -> DbResult<i64> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM agents h WHERE h.status = 'active' AND ($1::uuid[] IS NULL OR h.id = ANY($1)) \
           AND h.id IN ({HOSTS})"
    )))
    .bind(allowed)
    .fetch_one(pool)
    .await?)
}
