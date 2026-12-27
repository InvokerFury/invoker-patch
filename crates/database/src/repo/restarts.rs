//! Restarts of services that still use files an update replaced: requested by
//! one person, approved by another, then sent to the host as a signed job.

use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation};
use invoker_agent_protocol::services::{RestartResult, ServiceName};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::decisions::{self, By, NewDecision};
use super::patches::enqueue_approved;
use crate::{DbError, DbResult, Page, PageRequest};

/// An approval is for now: a host that is offline does not restart its
/// services when it comes back the next day.
const COLLECT_WITHIN: Duration = Duration::hours(1);
/// 50 services with five minutes each.
const LOST_AFTER: Duration = Duration::hours(5);
/// A restart that waited for another job of the host gets at least this long
/// afterwards.
pub(super) const GRACE: Duration = Duration::minutes(10);
/// Requests nobody decided are closed after this many days.
const DECIDE_WITHIN_DAYS: i32 = 7;

pub const STATUSES: &[&str] = &[
    "requested",
    "rejected",
    "cancelled",
    "expired",
    "queued",
    "running",
    "completed",
    "failed",
];

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Restart {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub hostname: String,
    /// Names without `.service`.
    pub services: Vec<String>,
    pub note: Option<String>,
    /// `requested`, `rejected`, `cancelled`, `expired`, `queued`, `running`,
    /// `completed` or `failed` (at least one service was not restarted).
    pub status: String,
    pub requested_by: Option<Uuid>,
    pub requester_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub requested_at: OffsetDateTime,
    pub decider_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub decided_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
    pub error: Option<String>,
    /// Per service: `service`, `result` (`restarted`, `not_needed`,
    /// `refused` or `failed`) and an optional `detail`.
    #[schema(value_type = Vec<Object>)]
    pub results: Json<serde_json::Value>,
    /// `medium` or `high`.
    pub risk: String,
    /// Why a person must decide although a policy covers the host.
    pub policy_note: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct RestartFilter {
    /// One status, or `open` for requested, queued and running.
    pub status: Option<String>,
    pub agent_id: Option<Uuid>,
}

const SELECT: &str = "SELECT r.id, r.agent_id, a.hostname, r.services, r.note, r.status, r.requested_by, \
    r.requester_name, r.requested_at, r.decider_name, r.decided_at, r.finished_at, r.error, r.results, r.risk, r.policy_note \
    FROM service_restarts r JOIN agents a ON a.id = r.agent_id";

const FILTER: &str = "($1::uuid[] IS NULL OR r.agent_id = ANY($1)) AND ($2::uuid IS NULL OR r.agent_id = $2) \
    AND (CASE WHEN $3::text IS NULL THEN TRUE \
      WHEN $3 = 'open' THEN r.status IN ('requested', 'queued', 'running') ELSE r.status = $3 END)";

pub async fn list(
    pool: &PgPool,
    f: &RestartFilter,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<Restart>> {
    let page = page.clamped();
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE {FILTER} \
         ORDER BY r.status = 'requested' DESC, r.requested_at DESC, r.id LIMIT $4 OFFSET $5"
    )))
    .bind(allowed)
    .bind(f.agent_id)
    .bind(f.status.as_deref())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM service_restarts r WHERE {FILTER}"
    )))
    .bind(allowed)
    .bind(f.agent_id)
    .bind(f.status.as_deref())
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// One request; `lock` keeps others from changing it meanwhile.
pub async fn get(conn: &mut PgConnection, id: Uuid, lock: bool) -> DbResult<Restart> {
    let lock = if lock { "FOR UPDATE OF r" } else { "" };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE r.id = $1 {lock}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

/// Lock the job of a request. Before [`get`] with a lock, because the agent
/// also takes the job first and then the request.
pub async fn lock_job(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query(
        "SELECT 1 FROM agent_jobs WHERE id = (SELECT job_id FROM service_restarts WHERE id = $1) FOR UPDATE",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether the host's agent can do this, and its services that use replaced
/// files. `None` for an unknown or revoked host.
pub async fn candidates(
    conn: &mut PgConnection,
    agent_id: Uuid,
) -> DbResult<Option<(bool, Vec<String>)>> {
    Ok(sqlx::query_as(
        "SELECT a.restarts_services, ARRAY(SELECT s.name FROM host_services s WHERE s.agent_id = a.id \
           AND s.state = 'running' AND cardinality(s.outdated_files) > 0) \
         FROM agents a WHERE a.id = $1 AND a.status = 'active'",
    )
    .bind(agent_id)
    .fetch_optional(conn)
    .await?)
}

/// A conflict when the host already has an open request.
pub async fn request(
    conn: &mut PgConnection,
    agent_id: Uuid,
    services: &[ServiceName],
    note: Option<&str>,
    user: (Uuid, &str),
    high_risk: bool,
    policy_note: Option<&str>,
) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO service_restarts (agent_id, services, note, requested_by, requester_name, risk, policy_note) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(agent_id)
    .bind(services.iter().map(ServiceName::as_str).collect::<Vec<_>>())
    .bind(note)
    .bind(user.0)
    .bind(user.1)
    .bind(if high_risk { "high" } else { "medium" })
    .bind(policy_note)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

async fn decide(conn: &mut PgConnection, r: &Restart, approve: bool, by: By<'_>) -> DbResult<Uuid> {
    let (user, name) = match by {
        By::Person(id, name) | By::Direct(id, name) => (Some(id), name.to_owned()),
        By::Policy(_, name) => (None, format!("policy {name}")),
    };
    sqlx::query(
        "UPDATE service_restarts SET status = $2, decided_by = $3, decider_name = $4, decided_at = now(), \
           finished_at = CASE WHEN $2 = 'queued' THEN NULL ELSE now() END WHERE id = $1",
    )
    .bind(r.id)
    .bind(if approve { "queued" } else { "rejected" })
    .bind(user)
    .bind(name)
    .execute(&mut *conn)
    .await?;
    decisions::record(
        conn,
        &NewDecision {
            action: "service.restart",
            subject: r.id,
            title: &format!("{}: {}", r.hostname, r.services.join(", ")),
            high_risk: r.risk != "medium",
            approved: approve,
            by,
            requested_by: r.requested_by,
            requester_name: &r.requester_name,
            comment: None,
            scope: serde_json::json!({ r.agent_id.to_string(): r.services }),
            reboot: false,
        },
    )
    .await
}

/// Approve and queue the job, which the host must collect before `until`. The
/// caller holds the lock on the request.
pub async fn approve(
    conn: &mut PgConnection,
    r: &Restart,
    by: By<'_>,
    until: Option<OffsetDateTime>,
) -> DbResult<Uuid> {
    let within = until.map_or(COLLECT_WITHIN, |t| {
        // PostgreSQL takes no nanoseconds in an interval.
        COLLECT_WITHIN.min(Duration::seconds(
            (t - OffsetDateTime::now_utc()).whole_seconds(),
        ))
    });
    let services = r
        .services
        .iter()
        .cloned()
        .map(ServiceName::try_from)
        .collect::<Result<_, _>>()
        .map_err(|e| DbError::Conflict(e.to_string()))?;
    let op = Operation::RestartServices { services };
    let decision = decide(&mut *conn, r, true, by).await?;
    let job = enqueue_approved(&mut *conn, r.agent_id, None, &op, within, decision).await?;
    sqlx::query("UPDATE service_restarts SET job_id = $2 WHERE id = $1")
        .bind(r.id)
        .bind(job)
        .execute(conn)
        .await?;
    Ok(job)
}

pub async fn reject(conn: &mut PgConnection, r: &Restart, by: By<'_>) -> DbResult<()> {
    decide(conn, r, false, by).await.map(drop)
}

/// Withdraw a request, or an approved one the host has not collected yet.
/// False when the host already has it.
pub async fn cancel(conn: &mut PgConnection, id: Uuid) -> DbResult<bool> {
    sqlx::query(
        "UPDATE agent_jobs SET status = 'cancelled', completed_at = now() WHERE status = 'queued' \
           AND id = (SELECT job_id FROM service_restarts WHERE id = $1)",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query(
        "UPDATE service_restarts r SET status = 'cancelled', finished_at = now() \
         WHERE r.id = $1 AND (r.status = 'requested' OR (r.status = 'queued' \
           AND EXISTS (SELECT 1 FROM agent_jobs j WHERE j.id = r.job_id AND j.status = 'cancelled')))",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// The agent collected the job.
pub(super) async fn started(conn: &mut PgConnection, job_id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE service_restarts SET status = 'running' WHERE job_id = $1 AND status = 'queued'",
    )
    .bind(job_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub(super) async fn finish(conn: &mut PgConnection, r: &JobResult) -> DbResult<()> {
    let asked: Option<Vec<String>> =
        sqlx::query_scalar("SELECT services FROM service_restarts WHERE job_id = $1")
            .bind(r.job_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(asked) = asked else {
        return Ok(());
    };
    // Do not take the agent's word for services it says nothing about.
    let done: Vec<_> = r
        .restarts
        .iter()
        .filter(|s| asked.iter().any(|a| a == s.service.as_str()))
        .collect();
    let ok = r.outcome == JobOutcome::Succeeded
        && asked.iter().all(|a| {
            done.iter().any(|s| {
                s.service.as_str() == a
                    && matches!(
                        s.result,
                        RestartResult::Restarted | RestartResult::NotNeeded
                    )
            })
        });
    let error = (!ok).then(|| {
        r.error
            .as_deref()
            .unwrap_or("The host did not confirm every service.")
    });
    let results =
        serde_json::to_value(&done).map_err(|e| DbError::Conflict(format!("restarts: {e}")))?;
    sqlx::query(
        "UPDATE service_restarts SET status = $2, finished_at = now(), results = $3, error = $4 \
         WHERE job_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(r.job_id)
    .bind(if ok { "completed" } else { "failed" })
    .bind(Json(results))
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

/// Close what will not finish any more: requests nobody decided, jobs no
/// host collected in time, and jobs without an answer.
pub async fn close_stale(conn: &mut PgConnection) -> DbResult<u64> {
    super::patches::expire_queued(&mut *conn, None).await?;
    sqlx::query(
        "UPDATE agent_jobs SET status = 'expired', completed_at = now() \
         WHERE kind = 'restart_services' AND status = 'delivered' AND delivered_at + $1 < now()",
    )
    .bind(LOST_AFTER)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query(
        "UPDATE service_restarts r SET finished_at = now(), \
           status = CASE WHEN r.status = 'requested' THEN 'expired' ELSE 'failed' END, \
           error = CASE r.status \
             WHEN 'requested' THEN 'Nobody decided in time, or the host was revoked.' \
             WHEN 'queued' THEN 'The host did not collect the job within an hour (offline?). Nothing was restarted.' \
             ELSE 'The host took the job but sent no result (restarted or offline?).' END \
         FROM agents a WHERE a.id = r.agent_id AND ( \
           (r.status = 'requested' AND (a.status <> 'active' OR r.requested_at < now() - make_interval(days => $1))) \
           OR (r.status = 'queued' AND NOT EXISTS (SELECT 1 FROM agent_jobs j \
             WHERE j.id = r.job_id AND j.status = 'queued')) \
           OR (r.status = 'running' AND NOT EXISTS (SELECT 1 FROM agent_jobs j \
             WHERE j.id = r.job_id AND j.status = 'delivered')))",
    )
    .bind(DECIDE_WITHIN_DAYS)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Requests that failed since they were last looked at, for alerts.
pub async fn take_failed(conn: &mut PgConnection) -> DbResult<Vec<Restart>> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE service_restarts SET failure_notified = TRUE \
         WHERE status = 'failed' AND NOT failure_notified RETURNING id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(get(conn, id, false).await?);
    }
    Ok(out)
}
