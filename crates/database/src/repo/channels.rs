//! Notification channels and their delivery history. The sealed secret is
//! only read by [`secret`] (for sending) and never selected into the
//! listing types.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::alert_trace::STAGE;
use crate::{DbError, DbResult, Page, PageRequest};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Channel {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    #[schema(value_type = Object)]
    pub settings: Json<serde_json::Value>,
    /// Whether a credential is stored. Its value is never returned.
    pub has_secret: bool,
    /// Masked credential, e.g. `••••PsVM`.
    pub secret_hint: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_success_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_failure_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    /// The last test message, which does not say whether alerts arrive.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_test_at: Option<OffsetDateTime>,
    /// Null when the last test was accepted.
    pub last_test_error: Option<String>,
    /// Enabled alert rules that send to it. Without one it gets test
    /// messages only.
    pub rules: i64,
    /// It gets every alert, through a rule that was made with it.
    pub all_alerts: bool,
    pub pending: i64,
    pub dead: i64,
}

const COLS: &str = "c.id, c.name, c.kind, c.enabled, c.settings, (c.secret IS NOT NULL) AS has_secret, \
    c.secret_hint, c.created_at, c.last_success_at, c.last_failure_at, c.last_error, \
    c.last_test_at, c.last_test_error, \
    (SELECT count(*) FROM alert_rules r WHERE r.enabled AND c.id = ANY(r.channel_ids)) AS rules, \
    EXISTS (SELECT 1 FROM alert_rules r WHERE r.automatic AND r.channel_ids = ARRAY[c.id]) AS all_alerts, \
    (SELECT count(*) FROM notification_deliveries d WHERE d.channel_id = c.id \
       AND d.status IN ('pending', 'sending', 'failed')) AS pending, \
    (SELECT count(*) FROM notification_deliveries d WHERE d.channel_id = c.id AND d.status = 'dead') AS dead \
    FROM notification_channels c";

pub async fn list(pool: &PgPool) -> DbResult<Vec<Channel>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} ORDER BY c.name"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<Channel> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} WHERE c.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

/// Kind, settings and sealed secret, for sending.
pub async fn secret<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
) -> DbResult<(String, Json<serde_json::Value>, Option<String>)> {
    sqlx::query_as("SELECT kind, settings, secret FROM notification_channels WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

pub struct NewChannel<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub kind: &'a str,
    pub enabled: bool,
    pub settings: serde_json::Value,
    /// Already sealed for `channel:<id>`.
    pub sealed_secret: Option<String>,
    pub secret_hint: Option<String>,
    pub created_by: Uuid,
}

pub async fn create(conn: &mut PgConnection, c: &NewChannel<'_>) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, enabled, settings, secret, secret_hint, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(c.id)
    .bind(c.name)
    .bind(c.kind)
    .bind(c.enabled)
    .bind(Json(&c.settings))
    .bind(&c.sealed_secret)
    .bind(&c.secret_hint)
    .bind(c.created_by)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// What to do with the stored secret on update.
pub enum SecretChange {
    Keep,
    Clear,
    Set { sealed: String, hint: String },
}

pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    enabled: bool,
    settings: &serde_json::Value,
    secret: &SecretChange,
) -> DbResult<()> {
    let (set, sealed, hint) = match secret {
        SecretChange::Keep => (false, None, None),
        SecretChange::Clear => (true, None, None),
        SecretChange::Set { sealed, hint } => (true, Some(sealed.as_str()), Some(hint.as_str())),
    };
    let n = sqlx::query(
        "UPDATE notification_channels SET name = $2, enabled = $3, settings = $4, \
           secret = CASE WHEN $5 THEN $6 ELSE secret END, \
           secret_hint = CASE WHEN $5 THEN $7 ELSE secret_hint END, updated_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .bind(name)
    .bind(enabled)
    .bind(Json(settings))
    .bind(set)
    .bind(sealed)
    .bind(hint)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Remember how the last test of a channel went.
pub async fn record_test<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
    error: Option<&str>,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE notification_channels SET last_test_at = now(), last_test_error = left($2, 1000) WHERE id = $1",
    )
    .bind(id)
    .bind(error)
    .execute(db)
    .await?;
    Ok(())
}

/// Delete a channel. Refused while an alert rule or report still uses it.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_rules WHERE $1 = ANY(channel_ids) OR $1 = ANY(escalation_channel_ids))",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if used {
        return Err(DbError::Conflict(
            "an alert rule still sends to this channel".into(),
        ));
    }
    let used: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM report_schedules WHERE channel_id = $1)")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
    if used {
        return Err(DbError::Conflict(
            "a scheduled report is still sent through this channel".into(),
        ));
    }
    // Its deliveries go with it. Who was told of an open problem must not be
    // told again as if it were new.
    sqlx::query(
        "UPDATE alert_events e SET told_before = TRUE WHERE e.state <> 'resolved' AND NOT e.told_before \
         AND EXISTS (SELECT 1 FROM notification_deliveries d \
           WHERE d.event_id = e.id AND d.channel_id = $1 AND d.status = 'sent')",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    let n = sqlx::query("DELETE FROM notification_channels WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Sealed secrets not sealed under `key_id`, for rotation.
pub async fn sealed_with_other_key(pool: &PgPool, key_id: &str) -> DbResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, secret FROM notification_channels \
         WHERE secret IS NOT NULL AND split_part(secret, '.', 2) <> $1",
    )
    .bind(key_id)
    .fetch_all(pool)
    .await?)
}

pub async fn replace_sealed<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
    old: &str,
    new: &str,
) -> DbResult<bool> {
    Ok(
        sqlx::query("UPDATE notification_channels SET secret = $3 WHERE id = $1 AND secret = $2")
            .bind(id)
            .bind(old)
            .bind(new)
            .execute(db)
            .await?
            .rows_affected()
            > 0,
    )
}

// ---------------------------------------------------------------- deliveries

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Delivery {
    pub id: i64,
    pub event_id: i64,
    pub event_title: String,
    pub severity: String,
    pub channel_id: Uuid,
    pub channel_name: String,
    pub channel_kind: String,
    pub rule_name: Option<String>,
    pub purpose: String,
    pub recovery: bool,
    pub status: String,
    /// `status` in the words of the alert trace: `queued`, `processing`,
    /// `retrying`, `delivered`, `dead_letter`, `held` or `suppressed`.
    pub stage: String,
    pub attempts: i32,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub next_attempt_at: OffsetDateTime,
    pub last_error: Option<String>,
    /// What the service said when it accepted the message.
    pub response: Option<String>,
    /// When a worker last took it for sending.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub claimed_at: Option<OffsetDateTime>,
    pub ticket_label: Option<String>,
    pub ticket_url: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub sent_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
}

pub async fn deliveries(
    pool: &PgPool,
    status: Option<&str>,
    channel: Option<Uuid>,
    event: Option<i64>,
    page: PageRequest,
) -> DbResult<Page<Delivery>> {
    let page = page.clamped();
    const FILTER: &str = "($1::text IS NULL OR d.status = $1) AND ($2::uuid IS NULL OR d.channel_id = $2) \
         AND ($3::bigint IS NULL OR d.event_id = $3)";
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM notification_deliveries d WHERE {FILTER}"
    )))
    .bind(status)
    .bind(channel)
    .bind(event)
    .fetch_one(pool)
    .await?;
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT d.id, d.event_id, e.title AS event_title, e.severity, d.channel_id, c.name AS channel_name, \
           c.kind AS channel_kind, r.name AS rule_name, d.purpose, (e.recovery_of IS NOT NULL) AS recovery, d.status, {STAGE} AS stage, d.attempts, \
           d.next_attempt_at, d.last_error, d.response, d.claimed_at, d.ticket_label, d.ticket_url, d.sent_at, d.created_at \
         FROM notification_deliveries d JOIN alert_events e ON e.id = d.event_id \
         JOIN notification_channels c ON c.id = d.channel_id LEFT JOIN alert_rules r ON r.id = d.rule_id \
         WHERE {FILTER} ORDER BY d.created_at DESC, d.id DESC LIMIT $4 OFFSET $5"
    )))
    .bind(status)
    .bind(channel)
    .bind(event)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}
