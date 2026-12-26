//! Audit trail. Every security-relevant action (logins, user and role
//! changes, token issuance, patch approvals, ...) is written here.
//!
//! Records are written in the same transaction as the change they describe
//! where possible, so a committed change always has its audit row.

pub mod forward;

use std::net::IpAddr;

use invoker_database::{DbResult, Page, PageRequest};
use serde::{Deserialize, Serialize};
// Dynamic SQL in this module is assembled only from compile-time constants;
// all user input is passed as bind parameters.
use sqlx::AssertSqlSafe;
use sqlx::types::ipnet::IpNet;
use sqlx::{FromRow, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    User,
    ApiToken,
    Agent,
    System,
}

impl ActorType {
    fn as_str(self) -> &'static str {
        match self {
            ActorType::User => "user",
            ActorType::ApiToken => "api_token",
            ActorType::Agent => "agent",
            ActorType::System => "system",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Success,
    Failure,
    Denied,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Denied => "denied",
        }
    }
}

/// Who performed an action and from where.
#[derive(Clone, Debug)]
pub struct Actor {
    pub kind: ActorType,
    pub id: Option<Uuid>,
    pub name: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub request_id: Option<String>,
}

impl Actor {
    pub fn system() -> Self {
        Self {
            kind: ActorType::System,
            id: None,
            name: Some("system".into()),
            client_ip: None,
            request_id: None,
        }
    }
}

/// An audit event under construction.
#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub action: &'static str,
    pub outcome: Outcome,
    pub target_type: Option<&'static str>,
    pub target_id: Option<String>,
    pub details: serde_json::Value,
}

impl AuditEvent {
    pub fn new(action: &'static str) -> Self {
        Self {
            action,
            outcome: Outcome::Success,
            target_type: None,
            target_id: None,
            details: serde_json::Value::Object(Default::default()),
        }
    }

    pub fn outcome(mut self, outcome: Outcome) -> Self {
        self.outcome = outcome;
        self
    }

    pub fn target(mut self, kind: &'static str, id: impl ToString) -> Self {
        self.target_type = Some(kind);
        self.target_id = Some(id.to_string());
        self
    }

    /// Attach structured details. Callers must never include secrets.
    pub fn details(mut self, details: serde_json::Value) -> Self {
        self.details = details;
        self
    }
}

/// Write an audit record. Use a transaction executor to make it atomic with the change.
///
/// The record belongs to the customer in whose scope it is written. Work for the
/// whole platform takes the customer of what was changed, then of the actor;
/// what is left belongs to the operator of the installation.
pub async fn record(db: impl PgExecutor<'_>, actor: &Actor, event: &AuditEvent) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO audit_logs (actor_type, actor_id, actor_name, action, target_type, target_id, \
         outcome, client_ip, request_id, details, tenant_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, \
         COALESCE(invoker_tenant_id(), CASE $5 \
             WHEN 'patch_job' THEN (SELECT tenant_id FROM patch_jobs WHERE id = $11) \
             WHEN 'vulnerability_exception' THEN (SELECT tenant_id FROM vulnerability_exceptions WHERE id = $11) \
             WHEN 'agent' THEN (SELECT tenant_id FROM agents WHERE id = $11) \
             WHEN 'user' THEN (SELECT tenant_id FROM users WHERE id = $11) END, \
           (SELECT tenant_id FROM users WHERE id = $2), '00000000-0000-0000-0000-000000000001'))",
    )
    .bind(actor.kind.as_str())
    .bind(actor.id)
    .bind(actor.name.as_deref())
    .bind(event.action)
    .bind(event.target_type)
    .bind(event.target_id.as_deref())
    .bind(event.outcome.as_str())
    .bind(actor.client_ip.map(IpNet::from))
    .bind(actor.request_id.as_deref())
    .bind(&event.details)
    .bind(
        event
            .target_id
            .as_deref()
            .and_then(|id| id.parse::<Uuid>().ok()),
    )
    .execute(db)
    .await?;
    tracing::info!(
        target: "audit",
        action = event.action,
        outcome = event.outcome.as_str(),
        actor = actor.name.as_deref().unwrap_or("-"),
        target_type = event.target_type.unwrap_or("-"),
        target_id = event.target_id.as_deref().unwrap_or("-"),
        "audit event"
    );
    Ok(())
}

/// Best-effort audit write used where no transaction exists (e.g. failed logins).
/// Failures are logged at error level rather than silently dropped.
pub async fn record_detached(pool: &PgPool, actor: &Actor, event: &AuditEvent) {
    if let Err(e) = record(pool, actor, event).await {
        tracing::error!(error = %e, action = event.action, "failed to write audit record");
    }
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct AuditRecord {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub actor_name: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: String,
    pub client_ip: Option<String>,
    pub request_id: Option<String>,
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct AuditFilter {
    pub actor_id: Option<Uuid>,
    /// Exact action or prefix ending in `.` (e.g. `auth.`).
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[param(value_type = Option<String>)]
    pub from: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[param(value_type = Option<String>)]
    pub to: Option<OffsetDateTime>,
}

pub async fn list(
    pool: &PgPool,
    f: &AuditFilter,
    page: PageRequest,
) -> DbResult<Page<AuditRecord>> {
    query(pool, f, page.clamped()).await
}

/// Records for an export: the filters and order of [`list`], up to `limit`.
pub async fn export(pool: &PgPool, f: &AuditFilter, limit: i64) -> DbResult<Page<AuditRecord>> {
    query(pool, f, PageRequest { limit, offset: 0 }).await
}

async fn query(pool: &PgPool, f: &AuditFilter, page: PageRequest) -> DbResult<Page<AuditRecord>> {
    let action_prefix = f.action.as_deref().filter(|a| a.ends_with('.')).map(|a| {
        let escaped: String = a
            .chars()
            .flat_map(|c| match c {
                '%' | '_' | '\\' => vec!['\\', c],
                c => vec![c],
            })
            .collect();
        format!("{escaped}%")
    });
    let action_exact = f.action.as_deref().filter(|a| !a.ends_with('.'));
    const WHERE: &str = "WHERE ($1::uuid IS NULL OR actor_id = $1) \
        AND ($2::text IS NULL OR action = $2) \
        AND ($3::text IS NULL OR action LIKE $3) \
        AND ($4::text IS NULL OR outcome = $4) \
        AND ($5::text IS NULL OR target_type = $5) \
        AND ($6::text IS NULL OR target_id = $6) \
        AND ($7::timestamptz IS NULL OR occurred_at >= $7) \
        AND ($8::timestamptz IS NULL OR occurred_at < $8)";
    let items_sql = format!(
        "SELECT id, occurred_at, actor_type, actor_id, actor_name, action, target_type, target_id, \
         outcome, host(client_ip) AS client_ip, request_id, details FROM audit_logs {WHERE} \
         ORDER BY occurred_at DESC, id DESC LIMIT $9 OFFSET $10"
    );
    let items = sqlx::query_as::<_, AuditRecord>(AssertSqlSafe(items_sql))
        .bind(f.actor_id)
        .bind(action_exact)
        .bind(&action_prefix)
        .bind(f.outcome.as_deref())
        .bind(f.target_type.as_deref())
        .bind(f.target_id.as_deref())
        .bind(f.from)
        .bind(f.to)
        .bind(page.limit)
        .bind(page.offset)
        .fetch_all(pool)
        .await?;
    let total: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM audit_logs {WHERE}"
    )))
    .bind(f.actor_id)
    .bind(action_exact)
    .bind(&action_prefix)
    .bind(f.outcome.as_deref())
    .bind(f.target_type.as_deref())
    .bind(f.target_id.as_deref())
    .bind(f.from)
    .bind(f.to)
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// Retention: delete records older than `days`. Returns rows removed.
pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    let cutoff = OffsetDateTime::now_utc() - time::Duration::days(days);
    Ok(sqlx::query("DELETE FROM audit_logs WHERE occurred_at < $1")
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected())
}
