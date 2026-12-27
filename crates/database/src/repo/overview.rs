//! Counts that the first page of the dashboard shows and no other page needs
//! in this form.

use serde::Serialize;
use sqlx::{AssertSqlSafe, FromRow, PgPool};
use uuid::Uuid;

use super::checks;
use crate::DbResult;

/// Incidents that are not closed, on the given hosts or everywhere.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct OpenIncidents {
    pub open: i64,
    pub critical: i64,
    pub high: i64,
    /// Nobody works on them yet.
    pub unassigned: i64,
}

pub async fn incidents(pool: &PgPool, allowed: Option<&[Uuid]>) -> DbResult<OpenIncidents> {
    Ok(sqlx::query_as(
        "SELECT count(*) AS open, count(*) FILTER (WHERE severity = 'critical') AS critical, \
           count(*) FILTER (WHERE severity = 'high') AS high, \
           count(*) FILTER (WHERE assignee_id IS NULL) AS unassigned \
         FROM security_incidents WHERE status <> 'closed' AND ($1::uuid[] IS NULL OR agent_id = ANY($1))",
    )
    .bind(allowed)
    .fetch_one(pool)
    .await?)
}

/// Things that are watched, and how many of them have a problem now.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Watched {
    pub total: i64,
    pub failing: i64,
    /// No answer that can be trusted: not checked yet, silent, or unclear.
    pub unknown: i64,
}

/// Service checks, counted once for each host that runs one.
pub async fn service_checks(
    pool: &PgPool,
    allowed: Option<&[Uuid]>,
    stale_secs: i64,
) -> DbResult<Watched> {
    let sql = format!(
        "SELECT count(*) AS total, count(*) FILTER (WHERE state = 'failing') AS failing, \
           count(*) FILTER (WHERE state NOT IN ('failing', 'ok')) AS unknown \
         FROM (SELECT {} AS state FROM service_checks c JOIN agents a ON a.status = 'active' AND {} \
           LEFT JOIN service_check_results r ON r.agent_id = a.id AND r.check_id = c.id \
           WHERE $2::uuid[] IS NULL OR a.id = ANY ($2)) x",
        checks::state("$1"),
        checks::ASSIGNED
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(stale_secs as f64)
        .bind(allowed)
        .fetch_one(pool)
        .await?)
}

/// Websites, ports, certificates and domains that the server checks.
pub async fn external_checks(pool: &PgPool) -> DbResult<Watched> {
    Ok(sqlx::query_as(
        "SELECT count(*) AS total, count(*) FILTER (WHERE state = 'failing') AS failing, \
           count(*) FILTER (WHERE state IS NULL OR state NOT IN ('failing', 'ok')) AS unknown \
         FROM external_checks WHERE enabled",
    )
    .fetch_one(pool)
    .await?)
}

/// Network devices. One with a watched port that is bad counts as failing.
pub async fn network_devices(pool: &PgPool) -> DbResult<Watched> {
    Ok(sqlx::query_as(
        "SELECT count(*) AS total, count(*) FILTER (WHERE state = 'failing' OR bad) AS failing, \
           count(*) FILTER (WHERE NOT bad AND (state IS NULL OR state NOT IN ('failing', 'ok'))) AS unknown \
         FROM (SELECT d.state, EXISTS (SELECT 1 FROM snmp_ports p \
             WHERE p.device_id = d.id AND p.watched AND p.bad >= 2) AS bad \
           FROM snmp_devices d WHERE d.enabled) x",
    )
    .fetch_one(pool)
    .await?)
}

/// Open risks of the register, by what is left after the measures.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct OpenRisks {
    pub open: i64,
    pub critical: i64,
    pub high: i64,
    /// The day of the review has passed.
    pub overdue: i64,
}

pub async fn risks(pool: &PgPool) -> DbResult<OpenRisks> {
    // The levels are those of `risks::level`.
    Ok(sqlx::query_as(
        "SELECT count(*) AS open, count(*) FILTER (WHERE score > 15) AS critical, \
           count(*) FILTER (WHERE score BETWEEN 10 AND 15) AS high, \
           count(*) FILTER (WHERE review_on < (now() AT TIME ZONE 'UTC')::date) AS overdue \
         FROM (SELECT review_on, COALESCE(residual_likelihood * residual_impact, likelihood * impact) AS score \
           FROM risks WHERE closed_at IS NULL) x",
    )
    .fetch_one(pool)
    .await?)
}
