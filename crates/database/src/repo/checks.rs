//! Service checks: which hosts run them, and what each host found last.

use std::collections::HashMap;

use invoker_agent_protocol::monitor::{CheckPlan, CheckReport, CheckResult, PlannedCheck};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

/// Failures in a row that count as a problem.
pub const FAILURES: i16 = 2;

/// Whether the host `a` runs the check `c`.
pub const ASSIGNED: &str = "(c.enabled AND c.tenant_id = a.tenant_id \
    AND (c.environment IS NULL OR c.environment = a.environment) \
    AND (c.group_id IS NULL OR EXISTS (SELECT 1 FROM host_group_members m \
      WHERE m.group_id = c.group_id AND m.agent_id = a.id)))";

/// Whether the agent of `a` can run `c`. Log files came later than the rest.
const SUPPORTED: &str = "(a.runs_checks AND (a.reads_logs OR c.probe->>'kind' <> 'log'))";

/// The result of `c` on the host `a`, as `r`. PostgreSQL expects a handful of
/// pairs and gets thousands. As a plain join it then reads all results again
/// for each pair; `OFFSET 0` keeps this a lookup by primary key.
pub(super) const RESULT: &str = "LEFT JOIN LATERAL (SELECT * FROM service_check_results o \
    WHERE o.agent_id = a.id AND o.check_id = c.id OFFSET 0) r ON true";

pub const STATES: &[&str] = &["failing", "waiting", "stale", "unsupported", "ok"];

/// State of the check on a host; `{stale}` is a parameter with seconds.
pub(super) fn state(stale: &str) -> String {
    format!(
        "CASE WHEN NOT {SUPPORTED} THEN 'unsupported' WHEN r.check_id IS NULL THEN 'waiting' \
           WHEN a.checks_at IS NULL OR a.checks_at < now() - make_interval(secs => {stale}) THEN 'stale' \
           WHEN r.ok THEN 'ok' ELSE 'failing' END"
    )
}

// ------------------------------------------------------------------ agents

/// The checks of a host. The version changes with any of them.
async fn plan(pool: &PgPool, agent: Uuid) -> DbResult<CheckPlan> {
    let rows: Vec<(Uuid, Json<serde_json::Value>)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id, c.probe FROM agents a JOIN service_checks c ON {ASSIGNED} AND {SUPPORTED} WHERE a.id = $1 ORDER BY c.id"
    )))
    .bind(agent)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(CheckPlan::default());
    }
    let mut hash = Sha256::new();
    for (id, probe) in &rows {
        hash.update(id.as_bytes());
        hash.update(probe.0.to_string());
    }
    Ok(CheckPlan {
        version: hex::encode(&hash.finalize()[..16]),
        checks: rows
            .into_iter()
            .map(|(id, probe)| PlannedCheck { id, probe: probe.0 })
            .collect(),
    })
}

/// Store what a host found, or give it its checks when it has other ones.
pub async fn exchange(
    pool: &PgPool,
    agent: Uuid,
    report: &CheckReport,
) -> DbResult<Option<CheckPlan>> {
    let plan = plan(pool, agent).await?;
    if plan.version != report.version {
        let ids: Vec<Uuid> = plan.checks.iter().map(|c| c.id).collect();
        sqlx::query(
            "DELETE FROM service_check_results WHERE agent_id = $1 AND check_id <> ALL ($2)",
        )
        .bind(agent)
        .bind(ids)
        .execute(pool)
        .await?;
        return Ok(Some(plan));
    }
    // One result for each check of the host, whatever was sent.
    let mut found: HashMap<Uuid, &CheckResult> =
        report.results.iter().flatten().map(|r| (r.id, r)).collect();
    found.retain(|id, _| plan.checks.iter().any(|c| c.id == *id));
    if found.is_empty() {
        return Ok(None);
    }
    let found: Vec<&CheckResult> = found.into_values().collect();
    let mut tx = pool.begin().await?;
    let new = sqlx::query(
        "UPDATE agents SET checks_at = now(), checks_run = $2 WHERE id = $1 AND checks_run IS DISTINCT FROM $2",
    )
    .bind(agent)
    .bind(report.run)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Sent again, because the answer was lost.
    if new == 0 {
        return Ok(None);
    }
    // Written only when something is new, not with every heartbeat.
    sqlx::query(
        "INSERT INTO service_check_results AS r (agent_id, check_id, ok, failures, detail, expires_at) \
         SELECT $1, n.id, n.ok, CASE WHEN n.ok THEN 0 ELSE 1 END, n.detail, to_timestamp(n.expires_at) \
         FROM jsonb_to_recordset($2) AS n(id uuid, ok boolean, detail text, expires_at bigint) \
         JOIN service_checks c ON c.id = n.id ORDER BY n.id \
         ON CONFLICT (agent_id, check_id) DO UPDATE SET ok = EXCLUDED.ok, detail = EXCLUDED.detail, \
           expires_at = EXCLUDED.expires_at, \
           failures = CASE WHEN EXCLUDED.ok THEN 0 ELSE least(r.failures + 1, $3) END, \
           since = CASE WHEN r.ok = EXCLUDED.ok THEN r.since ELSE now() END \
         WHERE (r.ok, r.detail, r.expires_at) IS DISTINCT FROM (EXCLUDED.ok, EXCLUDED.detail, EXCLUDED.expires_at) \
           OR (NOT EXCLUDED.ok AND r.failures < $3)",
    )
    .bind(agent)
    .bind(Json(&found))
    .bind(FAILURES)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(None)
}

// --------------------------------------------------------------- dashboard

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct ServiceCheck {
    pub id: Uuid,
    pub name: String,
    /// `kind` is `service`, `port`, `process`, `http`, `certificate` or `log`.
    #[schema(value_type = Object)]
    pub probe: Json<serde_json::Value>,
    /// Of the alert: `low`, `medium`, `high` or `critical`.
    pub severity: String,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub environment: Option<String>,
    pub enabled: bool,
    pub updater_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
    /// Active hosts that run it, and in how many it works or fails. The rest
    /// has no recent result.
    pub hosts: i64,
    pub ok: i64,
    pub failing: i64,
}

fn select() -> String {
    format!(
        "SELECT c.id, c.name, c.probe, c.severity, c.group_id, g.name AS group_name, c.environment, c.enabled, \
           c.updater_name, c.updated_at, n.hosts, n.ok, n.failing \
         FROM service_checks c LEFT JOIN host_groups g ON g.id = c.group_id \
         CROSS JOIN LATERAL (SELECT count(*) AS hosts, count(*) FILTER (WHERE s.state = 'ok') AS ok, \
             count(*) FILTER (WHERE s.state = 'failing') AS failing \
           FROM (SELECT {} AS state FROM agents a \
             {RESULT} \
             WHERE a.status = 'active' AND {ASSIGNED} AND ($2::uuid[] IS NULL OR a.id = ANY ($2))) s) n",
        state("$1")
    )
}

/// All checks, failing ones first. The figures count only `allowed` hosts.
pub async fn list(
    pool: &PgPool,
    stale_secs: i64,
    allowed: Option<&[Uuid]>,
) -> DbResult<Vec<ServiceCheck>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY n.failing DESC, lower(c.name)",
        select()
    )))
    .bind(stale_secs as f64)
    .bind(allowed)
    .fetch_all(pool)
    .await?)
}

/// One check, locked against changes by others.
pub async fn lock(conn: &mut PgConnection, id: Uuid, stale_secs: i64) -> DbResult<ServiceCheck> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE c.id = $3 FOR UPDATE OF c",
        select()
    )))
    .bind(stale_secs as f64)
    .bind(None::<Vec<Uuid>>)
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

#[derive(Debug)]
pub struct CheckInput<'a> {
    pub name: &'a str,
    pub probe: serde_json::Value,
    pub severity: &'a str,
    pub group_id: Option<Uuid>,
    pub environment: Option<&'a str>,
    pub enabled: bool,
}

/// Create (`id` is `None`) or replace a check. Results of another probe are
/// deleted with the change.
pub async fn save(
    conn: &mut PgConnection,
    id: Option<Uuid>,
    c: &CheckInput<'_>,
    user: &str,
) -> DbResult<Uuid> {
    if let Some(id) = id {
        sqlx::query(
            "DELETE FROM service_check_results r USING service_checks c \
             WHERE r.check_id = $1 AND c.id = $1 AND c.probe <> $2",
        )
        .bind(id)
        .bind(&c.probe)
        .execute(&mut *conn)
        .await?;
    }
    let sql = if id.is_some() {
        "UPDATE service_checks SET name = $2, probe = $3, severity = $4, group_id = $5, environment = $6, \
           enabled = $7, updater_name = $8, updated_at = now() WHERE id = $1 RETURNING id"
    } else {
        "INSERT INTO service_checks (id, name, probe, severity, group_id, environment, enabled, updater_name) \
         VALUES (COALESCE($1, gen_random_uuid()), $2, $3, $4, $5, $6, $7, $8) RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .bind(c.name)
        .bind(&c.probe)
        .bind(c.severity)
        .bind(c.group_id)
        .bind(c.environment)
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
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('service_checks'))")
        .execute(&mut *conn)
        .await?;
    Ok(sqlx::query_scalar("SELECT count(*) FROM service_checks")
        .fetch_one(conn)
        .await?)
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query("DELETE FROM service_checks WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct ResultFilter {
    pub check_id: Option<Uuid>,
    pub agent_id: Option<Uuid>,
    /// `failing`, `ok`, `waiting` (no result yet), `stale` (the host is
    /// silent) or `unsupported` (its agent is too old for the check).
    pub state: Option<String>,
    /// Part of the name of the host or check.
    pub search: Option<String>,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostCheck {
    pub agent_id: Uuid,
    pub hostname: String,
    pub environment: Option<String>,
    pub check_id: Uuid,
    pub name: String,
    #[schema(value_type = Object)]
    pub probe: Json<serde_json::Value>,
    pub severity: String,
    pub state: String,
    pub detail: Option<String>,
    /// Since when it works or fails.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub since: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub expires_at: Option<OffsetDateTime>,
    /// When the host last sent results.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub checked_at: Option<OffsetDateTime>,
}

/// Every check on every host that runs it, problems first.
pub async fn results(
    pool: &PgPool,
    f: &ResultFilter,
    page: PageRequest,
    stale_secs: i64,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<HostCheck>> {
    let page = page.clamped();
    let from = format!(
        "FROM (SELECT a.id AS agent_id, a.hostname, a.environment, c.id AS check_id, c.name, c.probe, c.severity, \
             {} AS state, r.detail, r.since, r.expires_at, a.checks_at AS checked_at \
           FROM service_checks c JOIN agents a ON a.status = 'active' AND {ASSIGNED} \
           {RESULT} \
           WHERE ($2::uuid[] IS NULL OR a.id = ANY ($2)) AND ($3::uuid IS NULL OR c.id = $3) \
             AND ($4::uuid IS NULL OR a.id = $4)) x \
         WHERE ($5::text IS NULL OR x.state = $5) \
           AND ($6::text IS NULL OR x.hostname ILIKE $6 OR x.name ILIKE $6)",
        state("$1")
    );
    let search = f
        .search
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT x.* {from} ORDER BY array_position($7::text[], x.state), x.hostname, lower(x.name), x.check_id, x.agent_id \
         LIMIT $8 OFFSET $9"
    )))
    .bind(stale_secs as f64)
    .bind(allowed)
    .bind(f.check_id)
    .bind(f.agent_id)
    .bind(f.state.as_deref())
    .bind(search.as_deref())
    .bind(STATES)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(stale_secs as f64)
        .bind(allowed)
        .bind(f.check_id)
        .bind(f.agent_id)
        .bind(f.state.as_deref())
        .bind(search.as_deref())
        .fetch_one(pool)
        .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

// ------------------------------------------------------------------ alerts

#[derive(Debug, FromRow)]
pub struct FailedCheck {
    pub agent_id: Uuid,
    pub hostname: String,
    pub check_id: Uuid,
    pub name: String,
    pub severity: String,
    pub detail: Option<String>,
    pub since: OffsetDateTime,
    /// Failed often enough for an alert. Otherwise an open one goes on.
    pub certain: bool,
}

/// Checks that do not work, or of which nothing is known: those keep an open
/// alert and raise none.
pub async fn not_working(conn: &mut PgConnection) -> DbResult<Vec<FailedCheck>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.id AS agent_id, a.hostname, c.id AS check_id, c.name, c.severity, r.detail, \
           COALESCE(r.since, now()) AS since, COALESCE(r.failures >= $1, false) AS certain \
         FROM service_checks c JOIN agents a ON a.status = 'active' AND {ASSIGNED} \
         {RESULT} \
         WHERE r.ok IS NOT TRUE AND (c.probe->>'kind' <> 'log' OR a.reads_logs)"
    )))
    .bind(FAILURES)
    .fetch_all(conn)
    .await?)
}
