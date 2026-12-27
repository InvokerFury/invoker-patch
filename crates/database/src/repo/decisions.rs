//! The record of who or what approved an action, and the list of what still
//! waits for a person. A job that changes a host is only accepted by the
//! database with a decision that covers it.

use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult, Page, PageRequest};

pub const ACTIONS: &[&str] = &[
    "patch.apply",
    "service.restart",
    "agent.update",
    "exception.accept",
    "policy.activate",
    "runbook.run",
];

/// Who decided.
#[derive(Debug, Clone, Copy)]
pub enum By<'a> {
    Person(Uuid, &'a str),
    /// One person may start this without a second one.
    Direct(Uuid, &'a str),
    Policy(Uuid, &'a str),
}

#[derive(Debug)]
pub struct NewDecision<'a> {
    pub action: &'a str,
    pub subject: Uuid,
    pub title: &'a str,
    pub high_risk: bool,
    pub approved: bool,
    pub by: By<'a>,
    pub requested_by: Option<Uuid>,
    pub requester_name: &'a str,
    pub comment: Option<&'a str>,
    /// Per agent id what was approved; see the migration.
    pub scope: serde_json::Value,
    pub reboot: bool,
}

pub async fn record(conn: &mut PgConnection, d: &NewDecision<'_>) -> DbResult<Uuid> {
    let (basis, user, name, policy) = match d.by {
        By::Person(id, name) => ("person", Some(id), name, None),
        By::Direct(id, name) => ("direct", Some(id), name, None),
        By::Policy(id, name) => ("policy", None, name, Some(id)),
    };
    sqlx::query_scalar(
        "INSERT INTO decisions (action, subject_id, title, risk, outcome, basis, policy_id, scope, reboot, \
           requested_by, requester_name, decided_by, decider_name, comment) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id",
    )
    .bind(d.action)
    .bind(d.subject)
    .bind(d.title)
    .bind(if d.high_risk { "high" } else { "medium" })
    .bind(if d.approved { "approved" } else { "rejected" })
    .bind(basis)
    .bind(policy)
    .bind(Json(&d.scope))
    .bind(d.reboot)
    .bind(d.requested_by)
    .bind(d.requester_name)
    .bind(user)
    .bind(name)
    .bind(d.comment)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

/// The last decision about something, if it was an approval.
pub async fn approval(conn: &mut PgConnection, action: &str, subject: Uuid) -> DbResult<Uuid> {
    let last: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, outcome FROM decisions WHERE subject_id = $1 AND action = $2 \
         ORDER BY decided_at DESC LIMIT 1",
    )
    .bind(subject)
    .bind(action)
    .fetch_optional(conn)
    .await?;
    match last {
        Some((id, outcome)) if outcome == "approved" => Ok(id),
        _ => Err(DbError::Conflict("no approval is on record".into())),
    }
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Decision {
    pub id: Uuid,
    /// `patch.apply`, `service.restart`, `agent.update`, `exception.accept`,
    /// `policy.activate` or `runbook.run`.
    pub action: String,
    pub subject_id: Uuid,
    pub title: String,
    /// `medium` or `high`.
    pub risk: String,
    /// `approved` or `rejected`.
    pub outcome: String,
    /// `person`, `policy`, or `direct` for an action that one person may
    /// start.
    pub basis: String,
    /// How many hosts it covers; 0 when it is not about jobs on hosts.
    pub hosts: i32,
    pub reboot: bool,
    pub requester_name: String,
    /// The person, or the name of the policy.
    pub decider_name: String,
    pub comment: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub decided_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct DecisionFilter {
    pub action: Option<String>,
    /// `person`, `policy` or `direct`.
    pub basis: Option<String>,
}

pub async fn list(
    pool: &PgPool,
    f: &DecisionFilter,
    page: PageRequest,
) -> DbResult<Page<Decision>> {
    let page = page.clamped();
    const WHERE: &str = "($1::text IS NULL OR action = $1) AND ($2::text IS NULL OR basis = $2)";
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, action, subject_id, title, risk, outcome, basis, \
           (SELECT count(*)::int FROM jsonb_object_keys(scope)) AS hosts, reboot, \
           requester_name, decider_name, comment, decided_at \
         FROM decisions WHERE {WHERE} ORDER BY decided_at DESC, id LIMIT $3 OFFSET $4"
    )))
    .bind(f.action.as_deref())
    .bind(f.basis.as_deref())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM decisions WHERE {WHERE}"
    )))
    .bind(f.action.as_deref())
    .bind(f.basis.as_deref())
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Waiting {
    pub action: String,
    pub subject_id: Uuid,
    pub title: String,
    pub risk: String,
    #[serde(skip)]
    pub requested_by: Option<Uuid>,
    pub requester_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub requested_at: OffsetDateTime,
    /// Why no policy approved it, if one covers the host.
    pub note: Option<String>,
}

/// What the caller may see of the waiting list.
#[derive(Debug, Clone, Copy)]
pub struct WaitingFilter<'a> {
    pub patches: bool,
    pub exceptions: bool,
    pub policies: bool,
    pub runbooks: bool,
    /// Only these hosts and groups; `None` for all hosts.
    pub hosts: Option<&'a [Uuid]>,
    pub groups: &'a [Uuid],
}

/// Requests that wait for a person, oldest first. They are read from where
/// they live, so there is no second copy that could differ.
pub async fn waiting(
    pool: &PgPool,
    f: WaitingFilter<'_>,
    page: PageRequest,
) -> DbResult<Page<Waiting>> {
    let page = page.clamped();
    let visible = super::patches::visible("$4");
    let from = format!(
        "FROM ( \
         SELECT 'patch.apply' AS action, j.id AS subject_id, j.name AS title, 'high' AS risk, \
           j.created_by AS requested_by, u.username AS requester_name, j.created_at AS requested_at, NULL AS note \
         FROM patch_jobs j JOIN users u ON u.id = j.created_by \
         WHERE $1 AND j.status = 'awaiting_approval' AND {visible} \
         UNION ALL \
         SELECT 'service.restart', r.id, a.hostname || ': ' || array_to_string(r.services, ', '), r.risk, \
           r.requested_by, r.requester_name, r.requested_at, r.policy_note \
         FROM service_restarts r JOIN agents a ON a.id = r.agent_id \
         WHERE $1 AND r.status = 'requested' AND ($4 IS NULL OR r.agent_id = ANY ($4)) \
         UNION ALL \
         SELECT 'exception.accept', e.id, e.cve_id || ' on ' || e.scope_name, 'medium', \
           e.requested_by, e.requester_name, e.requested_at, NULL \
         FROM vulnerability_exceptions e \
         WHERE $2 AND e.status = 'requested' AND ($4 IS NULL OR e.agent_id = ANY ($4) OR e.group_id = ANY ($5)) \
         UNION ALL \
         SELECT 'policy.activate', p.id, p.name, 'high', p.updated_by, p.updater_name, p.updated_at, NULL \
         FROM action_policies p WHERE $3 AND p.status = 'waiting' \
         UNION ALL \
         SELECT 'runbook.run', r.id, a.hostname || ': ' || r.name, r.risk, \
           r.requested_by, r.requester_name, r.requested_at, r.policy_note \
         FROM runbook_runs r JOIN agents a ON a.id = r.agent_id \
         WHERE $6 AND r.status = 'requested' AND ($4 IS NULL OR r.agent_id = ANY ($4))) w"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT * {from} ORDER BY requested_at, subject_id LIMIT $7 OFFSET $8"
    )))
    .bind(f.patches)
    .bind(f.exceptions)
    .bind(f.policies)
    .bind(f.hosts)
    .bind(f.groups)
    .bind(f.runbooks)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(f.patches)
        .bind(f.exceptions)
        .bind(f.policies)
        .bind(f.hosts)
        .bind(f.groups)
        .bind(f.runbooks)
        .fetch_one(pool)
        .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}
