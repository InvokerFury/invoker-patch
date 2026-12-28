//! Applications: hosts, websites and domains that belong together under a
//! name that people know.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

use super::alerts::MONITORING;
use crate::{DbError, DbResult};

/// Most applications of a customer.
pub const MAX: i64 = 200;

/// The addresses of the host `a`, those of IPv4 first and without those that
/// work on one link only.
pub(crate) const ADDRESSES: &str = "ARRAY(SELECT ip FROM jsonb_array_elements_text( \
    CASE WHEN jsonb_typeof(a.facts->'ip_addresses') = 'array' THEN a.facts->'ip_addresses' ELSE '[]' END) \
    WITH ORDINALITY x(ip, n) WHERE ip NOT ILIKE 'fe80:%' ORDER BY ip LIKE '%:%', n)";

#[derive(Debug, Clone, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct AppHost {
    pub id: Uuid,
    pub name: String,
    /// Reported by its agent.
    pub ip_addresses: Vec<String>,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct AppCheck {
    pub id: Uuid,
    pub name: String,
    /// `kind` and its fields, as in `/aiops/external-checks`.
    #[schema(value_type = Object)]
    pub target: serde_json::Value,
    pub enabled: bool,
    /// `ok`, `failing` or `unknown`; null before the first check.
    pub state: Option<String>,
    /// End of the certificate or registration.
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Application {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    /// Without those that were revoked.
    #[schema(value_type = Vec<AppHost>)]
    pub hosts: Json<Vec<AppHost>>,
    /// Websites, ports, certificates and domains.
    #[schema(value_type = Vec<AppCheck>)]
    pub checks: Json<Vec<AppCheck>>,
    /// Open monitoring alerts about any of them.
    pub problems: i64,
}

fn select() -> String {
    format!(
        "SELECT p.id, p.name, p.description, \
           COALESCE((SELECT jsonb_agg(jsonb_build_object('id', a.id, 'name', a.hostname, 'ip_addresses', {ADDRESSES}, \
               'online', COALESCE(a.last_seen_at > now() - make_interval(secs => $1), FALSE)) ORDER BY lower(a.hostname), a.id) \
             FROM agents a WHERE a.id = ANY(p.agent_ids) AND a.status = 'active' AND a.tenant_id = p.tenant_id), '[]') AS hosts, \
           COALESCE((SELECT jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'target', c.target, 'enabled', c.enabled, \
               'state', c.state, 'expires_at', c.expires_at) ORDER BY lower(c.name), c.id) \
             FROM external_checks c WHERE c.id = ANY(p.check_ids) AND c.tenant_id = p.tenant_id), '[]') AS checks, \
           (SELECT count(*) FROM alert_events e WHERE e.state <> 'resolved' AND e.recovery_of IS NULL \
             AND e.tenant_id = p.tenant_id AND e.kind = ANY($2) \
             AND (e.agent_id = ANY(p.agent_ids) \
               OR (e.kind LIKE 'external.%' AND e.details ->> 'check_id' = ANY(p.check_ids::text[])))) AS problems \
         FROM applications p"
    )
}

/// By name. A host is online when it was heard of in the last
/// `offline_after_secs`.
pub async fn list(pool: &PgPool, offline_after_secs: i64) -> DbResult<Vec<Application>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY lower(p.name)",
        select()
    )))
    .bind(offline_after_secs as f64)
    .bind(MONITORING)
    .fetch_all(pool)
    .await?)
}

pub async fn get(
    conn: &mut PgConnection,
    id: Uuid,
    offline_after_secs: i64,
) -> DbResult<Application> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{} WHERE p.id = $3", select())))
        .bind(offline_after_secs as f64)
        .bind(MONITORING)
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound)
}

#[derive(Debug, Clone)]
pub struct Input {
    pub name: String,
    pub description: String,
    pub agent_ids: Vec<Uuid>,
    pub check_ids: Vec<Uuid>,
}

/// What it names and the customer does not have: `host` or `check`.
pub async fn unknown(conn: &mut PgConnection, i: &Input) -> DbResult<Option<&'static str>> {
    let (hosts, checks): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM agents WHERE id = ANY($1) AND status = 'active'), \
           (SELECT count(*) FROM external_checks WHERE id = ANY($2))",
    )
    .bind(&i.agent_ids)
    .bind(&i.check_ids)
    .fetch_one(conn)
    .await?;
    Ok(if hosts != i.agent_ids.len() as i64 {
        Some("host")
    } else if checks != i.check_ids.len() as i64 {
        Some("check")
    } else {
        None
    })
}

/// Members that were revoked since. They stay for the months in which they
/// were measured, and people neither see nor choose them.
pub async fn revoked(conn: &mut PgConnection, id: Uuid) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT a.id FROM applications p JOIN agents a ON a.id = ANY(p.agent_ids) AND a.status = 'revoked' \
         WHERE p.id = $1",
    )
    .bind(id)
    .fetch_all(conn)
    .await?)
}

pub async fn count(conn: &mut PgConnection) -> DbResult<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM applications")
        .fetch_one(conn)
        .await?)
}

/// Create an application, or change the one with this id. Returns its id.
pub async fn save(conn: &mut PgConnection, id: Option<Uuid>, i: &Input) -> DbResult<Uuid> {
    let sql = if id.is_some() {
        "UPDATE applications SET name = $2, description = $3, agent_ids = $4, check_ids = $5, updated_at = now() \
         WHERE id = $1 RETURNING id"
    } else {
        "INSERT INTO applications (id, name, description, agent_ids, check_ids) \
         VALUES (COALESCE($1, gen_random_uuid()), $2, $3, $4, $5) RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .bind(&i.name)
        .bind(&i.description)
        .bind(&i.agent_ids)
        .bind(&i.check_ids)
        .fetch_optional(conn)
        .await
        .map_err(DbError::classify)?
        .ok_or(DbError::NotFound)
}

/// Returns its name.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<String> {
    sqlx::query_scalar("DELETE FROM applications WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound)
}
