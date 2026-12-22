//! Alert rules: which events go to which channels, with suppression and
//! escalation.

use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AlertRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub event_kinds: Vec<String>,
    pub min_severity: String,
    pub criticalities: Vec<String>,
    pub agent_ids: Vec<Uuid>,
    /// Host groups; empty: any.
    pub group_ids: Vec<Uuid>,
    /// Host environments; empty: any.
    pub environments: Vec<String>,
    pub kev_only: bool,
    pub channel_ids: Vec<Uuid>,
    pub notify_recovery: bool,
    pub escalate_after_minutes: Option<i32>,
    pub escalation_channel_ids: Vec<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub muted_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

const COLS: &str = "id, name, enabled, event_kinds, min_severity, criticalities, agent_ids, group_ids, environments, kev_only, \
    channel_ids, notify_recovery, escalate_after_minutes, escalation_channel_ids, muted_until, \
    created_at, updated_at";

#[derive(Debug, Clone)]
pub struct RuleInput {
    pub name: String,
    pub enabled: bool,
    pub event_kinds: Vec<String>,
    pub min_severity: String,
    pub criticalities: Vec<String>,
    pub agent_ids: Vec<Uuid>,
    pub group_ids: Vec<Uuid>,
    pub environments: Vec<String>,
    pub kev_only: bool,
    pub channel_ids: Vec<Uuid>,
    pub notify_recovery: bool,
    pub escalate_after_minutes: Option<i32>,
    pub escalation_channel_ids: Vec<Uuid>,
    pub muted_until: Option<OffsetDateTime>,
}

pub async fn list(pool: &PgPool) -> DbResult<Vec<AlertRule>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM alert_rules ORDER BY name"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<AlertRule> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM alert_rules WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

/// Channels in `ids` that do not exist.
pub async fn unknown_channels(conn: &mut PgConnection, ids: &[Uuid]) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT x FROM unnest($1::uuid[]) x WHERE NOT EXISTS (SELECT 1 FROM notification_channels c WHERE c.id = x)",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?)
}

pub async fn create(conn: &mut PgConnection, r: &RuleInput, by: Uuid) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO alert_rules (name, enabled, event_kinds, min_severity, criticalities, agent_ids, kev_only, \
           channel_ids, notify_recovery, escalate_after_minutes, escalation_channel_ids, muted_until, created_by, \
           group_ids, environments) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id",
    )
    .bind(&r.name)
    .bind(r.enabled)
    .bind(&r.event_kinds)
    .bind(&r.min_severity)
    .bind(&r.criticalities)
    .bind(&r.agent_ids)
    .bind(r.kev_only)
    .bind(&r.channel_ids)
    .bind(r.notify_recovery)
    .bind(r.escalate_after_minutes)
    .bind(&r.escalation_channel_ids)
    .bind(r.muted_until)
    .bind(by)
    .bind(&r.group_ids)
    .bind(&r.environments)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

pub async fn update(conn: &mut PgConnection, id: Uuid, r: &RuleInput) -> DbResult<()> {
    let n = sqlx::query(
        "UPDATE alert_rules SET name = $2, enabled = $3, event_kinds = $4, min_severity = $5, \
           criticalities = $6, agent_ids = $7, kev_only = $8, channel_ids = $9, notify_recovery = $10, \
           escalate_after_minutes = $11, escalation_channel_ids = $12, muted_until = $13, group_ids = $14, environments = $15, \
           updated_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .bind(&r.name)
    .bind(r.enabled)
    .bind(&r.event_kinds)
    .bind(&r.min_severity)
    .bind(&r.criticalities)
    .bind(&r.agent_ids)
    .bind(r.kev_only)
    .bind(&r.channel_ids)
    .bind(r.notify_recovery)
    .bind(r.escalate_after_minutes)
    .bind(&r.escalation_channel_ids)
    .bind(r.muted_until)
    .bind(&r.group_ids)
    .bind(&r.environments)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Delete a rule. Its past deliveries stay in the history (rule_id is
/// cleared).
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let n = sqlx::query("DELETE FROM alert_rules WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}
