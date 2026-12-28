//! Alert dependencies: hosts, checks and network devices that are reached
//! through another one. While that one is down, their own outage says
//! nothing new, so its messages wait.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

use super::maintenance::Named;
use crate::{DbError, DbResult};

/// Most dependencies of a customer.
pub const MAX: i64 = 200;

/// Alerts that something cannot be reached. Only these wait. The index
/// `alert_events_outage_ended_idx` names the same ones.
const OUTAGES: &str = "('host.offline', 'external.unavailable', 'network.device_down')";

/// How long an alert waits to learn whether the thing in front answers.
const UNSURE_MINUTES: i32 = 15;

/// How long alerts still wait after the thing in front is back.
const BACK_MINUTES: i32 = 5;

/// How long they do when what they are about was not checked since.
const UNCHECKED_MINUTES: i32 = 60;

/// What the alert `e` of [`OUTAGES`] is about. Ids are compared as text,
/// because they come from the details of an alert.
const ABOUT: &str = "(CASE e.kind WHEN 'host.offline' THEN e.agent_id::text \
    WHEN 'external.unavailable' THEN e.details ->> 'check_id' ELSE e.details ->> 'device_id' END)";

/// Pairs of a thing and what is in front of it.
const LINKS: &str = "SELECT d.id AS dependency, f.front, x.thing::text AS thing FROM alert_dependencies d \
    CROSS JOIN LATERAL (SELECT COALESCE(d.front_agent_id, d.front_check_id, d.front_device_id)::text AS front) f \
    CROSS JOIN LATERAL (SELECT unnest(d.agent_ids || d.check_ids || d.device_ids) \
      UNION SELECT g.agent_id FROM host_group_members g WHERE g.group_id = ANY(d.group_ids)) x(thing) \
    WHERE x.thing::text <> f.front";

/// Alerts that nobody was told about and that wait now, as `SELECT` of their
/// `id`, the `name` of what is in front and whether that is `down`. They wait
/// when that thing
///
/// - is down, and the chain ends in an outage that does not wait itself. Of
///   things that are only behind each other, none may hide the others;
/// - was not heard of since the alert, for [`UNSURE_MINUTES`] at most;
/// - came back in the last [`BACK_MINUTES`], or since the last check of what
///   the alert is about, for [`UNCHECKED_MINUTES`] at most.
///
/// The chain also goes through things without an alert of their own that are
/// not watched, or that gave no answer since the outage in front began.
///
/// The sets that are looked up are `DISTINCT`, so PostgreSQL expects few rows
/// and hashes them. Without that it reads the whole set for each host.
pub(crate) fn waiting() -> String {
    format!(
        "WITH RECURSIVE links AS MATERIALIZED ({LINKS}), \
         down AS MATERIALIZED (SELECT e.id, e.created_at, {ABOUT} AS thing FROM alert_events e \
           WHERE e.state <> 'resolved' AND e.recovery_of IS NULL AND e.kind IN {OUTAGES} \
             AND {ABOUT} IS NOT NULL AND EXISTS (SELECT 1 FROM alert_dependencies)), \
         gone AS MATERIALIZED (SELECT thing, min(created_at) AS began FROM down GROUP BY thing), \
         back AS MATERIALIZED (SELECT DISTINCT ON (1) {ABOUT} AS thing, e.resolved_at AS at, e.created_at AS began FROM alert_events e \
           WHERE e.state = 'resolved' AND e.recovery_of IS NULL AND e.kind IN {OUTAGES} \
             AND e.resolved_at > now() - make_interval(mins => {UNCHECKED_MINUTES}) \
             AND EXISTS (SELECT 1 FROM alert_dependencies) ORDER BY 1, e.resolved_at DESC), \
         fronts AS MATERIALIZED (SELECT f.*, b.at AS back_at, g.thing IS NOT NULL AS down, \
             CASE WHEN g.thing IS NOT NULL THEN g.began WHEN b.thing IS NOT NULL THEN b.began ELSE f.answered_at END AS since \
           FROM (SELECT COALESCE(a.id, c.id, s.id)::text AS front, \
               COALESCE(a.hostname, c.name, s.name) AS name, \
               COALESCE(a.status = 'active', c.enabled, s.enabled) AS watched, \
               COALESCE(a.last_seen_at, CASE WHEN c.state = 'ok' THEN c.checked_at END, s.answered_at) AS answered_at \
             FROM alert_dependencies d LEFT JOIN agents a ON a.id = d.front_agent_id \
             LEFT JOIN external_checks c ON c.id = d.front_check_id \
             LEFT JOIN snmp_devices s ON s.id = d.front_device_id) f \
           LEFT JOIN gone g ON g.thing = f.front LEFT JOIN back b ON b.thing = f.front), \
         hops AS MATERIALIZED (SELECT l.front, l.thing, m.watched, m.answered_at \
           FROM links l JOIN fronts m ON m.front = l.thing WHERE NOT m.down), \
         paths(front, via) AS ( \
           SELECT front, front FROM fronts \
           UNION SELECT p.front, h.thing FROM paths p JOIN fronts f ON f.front = p.front JOIN hops h ON h.front = p.via \
             WHERE NOT h.watched OR h.answered_at IS NULL \
               OR h.answered_at <= f.since OR (NOT f.down AND h.answered_at >= f.back_at)), \
         reached AS MATERIALIZED (SELECT p.front, l.thing FROM paths p JOIN links l ON l.front = p.via \
           WHERE l.thing <> p.front), \
         down_links AS MATERIALIZED (SELECT r.front, r.thing FROM reached r \
           WHERE r.front IN (SELECT thing FROM gone) AND r.thing IN (SELECT thing FROM gone)), \
         behind AS MATERIALIZED (SELECT DISTINCT thing FROM down_links), \
         explained(thing) AS ( \
           SELECT l.thing FROM down_links l WHERE l.front NOT IN (SELECT thing FROM behind) \
           UNION SELECT l.thing FROM down_links l JOIN explained x ON x.thing = l.front), \
         hidden AS MATERIALIZED (SELECT DISTINCT thing FROM explained), \
         found AS ( \
           SELECT o.id, f.name, TRUE AS down FROM down o JOIN down_links l USING (thing) JOIN fronts f USING (front) \
             WHERE o.thing IN (SELECT thing FROM hidden) \
           UNION ALL SELECT o.id, f.name, FALSE FROM down o JOIN reached l USING (thing) JOIN fronts f USING (front) \
             LEFT JOIN external_checks c ON c.id::text = o.thing LEFT JOIN snmp_devices s ON s.id::text = o.thing \
             WHERE NOT f.down AND f.watched AND (f.back_at > now() - make_interval(mins => {BACK_MINUTES}) \
               OR COALESCE(c.checked_at, s.checked_at) <= f.back_at OR (COALESCE(c.state, s.state) = 'ok' AND f.back_at IS NOT NULL) \
               OR (o.created_at > now() - make_interval(mins => {UNSURE_MINUTES}) \
                 AND COALESCE(f.answered_at <= o.created_at, TRUE)))) \
         SELECT DISTINCT ON (w.id) w.id, w.name, w.down FROM found w \
         WHERE NOT EXISTS (SELECT 1 FROM alert_events e WHERE e.id = w.id AND e.told_before) \
           AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.event_id = w.id AND d.purpose = 'notify' \
           AND d.status NOT IN ('held', 'suppressed')) \
         ORDER BY w.id, w.down DESC, w.name"
    )
}

/// `host`, `check` (a website or port) or `device`.
#[derive(Debug, Clone, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct Front {
    pub kind: String,
    pub id: Uuid,
    pub name: String,
    /// Down now, so what is behind it waits.
    pub down: bool,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Dependency {
    pub id: Uuid,
    #[schema(value_type = Front)]
    pub front: Json<Front>,
    /// Without those that were revoked.
    #[schema(value_type = Vec<Named>)]
    pub hosts: Json<Vec<Named>>,
    #[schema(value_type = Vec<Named>)]
    pub groups: Json<Vec<Named>>,
    /// Websites and ports. A check that became one of a certificate or domain
    /// is left out.
    #[schema(value_type = Vec<Named>)]
    pub checks: Json<Vec<Named>>,
    /// Network devices.
    #[schema(value_type = Vec<Named>)]
    pub devices: Json<Vec<Named>>,
}

/// What a list of ids names, by name.
fn named(ids: &str, table: &str, name: &str, only: &str) -> String {
    format!(
        "COALESCE((SELECT jsonb_agg(jsonb_build_object('id', x.id, 'name', x.{name}) ORDER BY lower(x.{name}), x.id) \
           FROM {table} x WHERE x.id = ANY(d.{ids}) AND x.tenant_id = d.tenant_id {only}), '[]')"
    )
}

fn select() -> String {
    format!(
        "SELECT d.id, jsonb_build_object( \
             'kind', CASE WHEN a.id IS NOT NULL THEN 'host' WHEN c.id IS NOT NULL THEN 'check' ELSE 'device' END, \
             'id', COALESCE(a.id, c.id, s.id), 'name', COALESCE(a.hostname, c.name, s.name), \
             'down', COALESCE(a.id, c.id, s.id)::text IN (SELECT {ABOUT} FROM alert_events e \
               WHERE e.state <> 'resolved' AND e.recovery_of IS NULL AND e.kind IN {OUTAGES} AND {ABOUT} IS NOT NULL)) AS front, \
           {} AS hosts, {} AS groups, {} AS checks, {} AS devices \
         FROM alert_dependencies d LEFT JOIN agents a ON a.id = d.front_agent_id \
         LEFT JOIN external_checks c ON c.id = d.front_check_id LEFT JOIN snmp_devices s ON s.id = d.front_device_id",
        named("agent_ids", "agents", "hostname", "AND x.status = 'active'"),
        named("group_ids", "host_groups", "name", ""),
        named(
            "check_ids",
            "external_checks",
            "name",
            "AND x.target ->> 'kind' IN ('website', 'port')"
        ),
        named("device_ids", "snmp_devices", "name", ""),
    )
}

/// By the name of what is in front.
pub async fn list(pool: &PgPool) -> DbResult<Vec<Dependency>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY lower(COALESCE(a.hostname, c.name, s.name)), d.id",
        select()
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> DbResult<Dependency> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{} WHERE d.id = $1", select())))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound)
}

#[derive(Debug, Clone, Default)]
pub struct Input {
    pub front_agent_id: Option<Uuid>,
    pub front_check_id: Option<Uuid>,
    pub front_device_id: Option<Uuid>,
    pub agent_ids: Vec<Uuid>,
    pub group_ids: Vec<Uuid>,
    pub check_ids: Vec<Uuid>,
    pub device_ids: Vec<Uuid>,
}

/// The name of what is in front, if the customer has it and it can be down.
pub async fn front_name(conn: &mut PgConnection, i: &Input) -> DbResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT hostname FROM agents WHERE id = $1 AND status = 'active' \
         UNION ALL SELECT name FROM external_checks WHERE id = $2 AND target ->> 'kind' IN ('website', 'port') \
         UNION ALL SELECT name FROM snmp_devices WHERE id = $3",
    )
    .bind(i.front_agent_id)
    .bind(i.front_check_id)
    .bind(i.front_device_id)
    .fetch_optional(conn)
    .await?)
}

/// What it names as behind and the customer does not have, or cannot be down.
pub async fn unknown(conn: &mut PgConnection, i: &Input) -> DbResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT what FROM (VALUES \
           ('host', cardinality($1::uuid[]) - (SELECT count(*) FROM agents WHERE id = ANY($1) AND status = 'active')), \
           ('host group', cardinality($2::uuid[]) - (SELECT count(*) FROM host_groups WHERE id = ANY($2))), \
           ('website or port', cardinality($3::uuid[]) - (SELECT count(*) FROM external_checks \
             WHERE id = ANY($3) AND target ->> 'kind' IN ('website', 'port'))), \
           ('network device', cardinality($4::uuid[]) - (SELECT count(*) FROM snmp_devices WHERE id = ANY($4))) \
         ) v(what, missing) WHERE missing > 0 LIMIT 1",
    )
    .bind(&i.agent_ids)
    .bind(&i.group_ids)
    .bind(&i.check_ids)
    .bind(&i.device_ids)
    .fetch_optional(conn)
    .await?)
}

pub async fn count(conn: &mut PgConnection) -> DbResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM alert_dependencies")
            .fetch_one(conn)
            .await?,
    )
}

/// Create a dependency, or change the one with this id. Returns its id.
pub async fn save(conn: &mut PgConnection, id: Option<Uuid>, i: &Input) -> DbResult<Uuid> {
    let sql = if id.is_some() {
        "UPDATE alert_dependencies SET front_agent_id = $2, front_check_id = $3, front_device_id = $4, \
           agent_ids = $5, group_ids = $6, check_ids = $7, device_ids = $8, updated_at = now() \
         WHERE id = $1 RETURNING id"
    } else {
        "INSERT INTO alert_dependencies (id, front_agent_id, front_check_id, front_device_id, agent_ids, group_ids, \
           check_ids, device_ids) VALUES (COALESCE($1, gen_random_uuid()), $2, $3, $4, $5, $6, $7, $8) RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .bind(i.front_agent_id)
        .bind(i.front_check_id)
        .bind(i.front_device_id)
        .bind(&i.agent_ids)
        .bind(&i.group_ids)
        .bind(&i.check_ids)
        .bind(&i.device_ids)
        .fetch_optional(conn)
        .await
        .map_err(DbError::classify)?
        .ok_or(DbError::NotFound)
}

/// Whether what is in front in this dependency is behind itself, by way of
/// others.
pub async fn in_circle(conn: &mut PgConnection, id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE links AS MATERIALIZED ({LINKS}), \
         behind(thing) AS (SELECT thing FROM links WHERE dependency = $1 \
           UNION SELECT l.thing FROM links l JOIN behind b ON b.thing = l.front) \
         SELECT EXISTS (SELECT 1 FROM links l JOIN behind b ON b.thing = l.front WHERE l.dependency = $1)"
    )))
    .bind(id)
    .fetch_one(conn)
    .await?)
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let n = sqlx::query("DELETE FROM alert_dependencies WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}
