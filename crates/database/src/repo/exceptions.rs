//! Accepted CVEs: requested by one person, approved by another, always with
//! an end. A finding covered by an exception stays in the database with
//! `exception_id` set; counts, targets and alerts leave it out.

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::decisions::{self, By, NewDecision};
use crate::{DbError, DbResult, Page, PageRequest};

pub const STATUSES: &[&str] = &["requested", "approved", "rejected", "withdrawn", "ended"];
pub const REASONS: &[&str] = &["accepted_risk", "mitigated", "not_affected"];

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Exception {
    pub id: Uuid,
    #[serde(skip)]
    pub tenant_id: Uuid,
    pub cve_id: String,
    /// Null: every affected package.
    pub package: Option<String>,
    /// `host`, `group` or `all`.
    pub scope: String,
    pub agent_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    /// Name of the host or group when the exception was requested.
    pub scope_name: String,
    /// `accepted_risk`, `mitigated` or `not_affected`.
    pub kind: String,
    pub reason: String,
    /// `requested`, `approved`, `rejected`, `withdrawn` or `ended`.
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub expires_at: OffsetDateTime,
    pub requested_by: Option<Uuid>,
    pub requester_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub requested_at: OffsetDateTime,
    pub decider_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub decided_at: Option<OffsetDateTime>,
    pub decision_comment: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub ended_at: Option<OffsetDateTime>,
    /// `revoked`, `expired`, `exploited` (the CVE became known to be
    /// exploited), `scope_removed` or `replaced`.
    pub end_reason: Option<String>,
    pub severity: Option<String>,
    pub kev: bool,
    /// Open findings it covers, or would cover while it is only requested,
    /// on the hosts the caller may see.
    pub findings: i64,
}

#[derive(Debug, Clone)]
pub struct NewException<'a> {
    pub cve_id: &'a str,
    pub package: Option<&'a str>,
    pub scope: &'a str,
    pub agent_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub scope_name: &'a str,
    pub kind: &'a str,
    pub reason: &'a str,
    pub days: i32,
    pub user_id: Uuid,
    pub user_name: &'a str,
}

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct ExceptionFilter {
    /// One status, or `active` for requested and approved.
    pub status: Option<String>,
    pub cve_id: Option<String>,
}

/// Which findings `v` an exception `e` covers, whatever its status.
const COVERS: &str = "v.cve_id = e.cve_id AND v.resolved_at IS NULL \
    AND (e.package IS NULL OR e.package = v.package) \
    AND ((e.scope = 'all' AND EXISTS (SELECT 1 FROM agents t WHERE t.id = v.agent_id AND t.tenant_id = e.tenant_id)) \
      OR v.agent_id = e.agent_id \
      OR (EXISTS (SELECT 1 FROM host_group_members m WHERE m.group_id = e.group_id AND m.agent_id = v.agent_id) \
        AND (e.status = 'requested' OR v.agent_id = ANY(e.host_ids))))";

fn select(filter: &str) -> String {
    format!(
        "SELECT e.id, e.tenant_id, e.cve_id, e.package, e.scope, e.agent_id, e.group_id, e.scope_name, e.kind, e.reason, \
           e.status, e.expires_at, e.requested_by, e.requester_name, e.requested_at, e.decider_name, \
           e.decided_at, e.decision_comment, e.ended_at, e.end_reason, c.severity, c.kev, \
           CASE WHEN e.status IN ('requested', 'approved') THEN \
             (SELECT count(*) FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
              WHERE {COVERS} AND a.status = 'active' AND ($1::uuid[] IS NULL OR v.agent_id = ANY($1))) \
             ELSE 0 END AS findings \
         FROM vulnerability_exceptions e JOIN cves c ON c.id = e.cve_id WHERE {filter}"
    )
}

/// Who may see an exception: `$1` hosts, `$2` groups, null for everything.
/// One for all hosts also changes what a limited user sees, so it is shown.
const VISIBLE: &str =
    "($1::uuid[] IS NULL OR e.scope = 'all' OR e.agent_id = ANY($1) OR e.group_id = ANY($2))";

pub async fn list(
    pool: &PgPool,
    f: &ExceptionFilter,
    page: PageRequest,
    hosts: Option<&[Uuid]>,
    groups: &[Uuid],
) -> DbResult<Page<Exception>> {
    let page = page.clamped();
    let filter = format!(
        "{VISIBLE} AND (CASE WHEN $3::text IS NULL THEN TRUE \
            WHEN $3 = 'active' THEN e.status IN ('requested', 'approved') ELSE e.status = $3 END) \
         AND ($4::text IS NULL OR e.cve_id = $4)"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY e.status = 'requested' DESC, e.requested_at DESC, e.id LIMIT $5 OFFSET $6",
        select(&filter)
    )))
    .bind(hosts)
    .bind(groups)
    .bind(f.status.as_deref())
    .bind(f.cve_id.as_deref())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM vulnerability_exceptions e WHERE {filter}"
    )))
    .bind(hosts)
    .bind(groups)
    .bind(f.status.as_deref())
    .bind(f.cve_id.as_deref())
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// One exception; `lock` keeps others from deciding it meanwhile.
pub async fn get(conn: &mut PgConnection, id: Uuid, lock: bool) -> DbResult<Exception> {
    if lock {
        sqlx::query("SELECT 1 FROM vulnerability_exceptions WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query_as(sqlx::AssertSqlSafe(select("e.id = $2")))
        .bind(None::<Vec<Uuid>>)
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound)
}

pub async fn request(conn: &mut PgConnection, n: &NewException<'_>) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO vulnerability_exceptions (cve_id, package, scope, agent_id, group_id, scope_name, kind, \
           reason, expires_at, requested_by, requester_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(days => $9), $10, $11) RETURNING id",
    )
    .bind(n.cve_id)
    .bind(n.package)
    .bind(n.scope)
    .bind(n.agent_id)
    .bind(n.group_id)
    .bind(n.scope_name)
    .bind(n.kind)
    .bind(n.reason)
    .bind(n.days)
    .bind(n.user_id)
    .bind(n.user_name)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

/// Approve, reject or withdraw a request. Approving ends the exception it
/// renews. The caller holds the lock and has checked the status.
pub async fn decide(
    conn: &mut PgConnection,
    id: Uuid,
    status: &str,
    user_id: Uuid,
    user_name: &str,
    comment: Option<&str>,
) -> DbResult<()> {
    if status == "approved" {
        sqlx::query(
            "UPDATE vulnerability_exceptions o SET status = 'ended', ended_at = now(), end_reason = 'replaced' \
             FROM vulnerability_exceptions e WHERE e.id = $1 AND o.status = 'approved' AND o.cve_id = e.cve_id \
               AND o.package IS NOT DISTINCT FROM e.package AND o.scope = e.scope \
               AND o.agent_id IS NOT DISTINCT FROM e.agent_id AND o.group_id IS NOT DISTINCT FROM e.group_id",
        )
        .bind(id)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query(
        "UPDATE vulnerability_exceptions e SET status = $2, decided_by = $3, decider_name = $4, \
           decided_at = now(), decision_comment = $5, kev_at_decision = c.kev, \
           host_ids = CASE WHEN e.scope = 'group' THEN \
             ARRAY(SELECT m.agent_id FROM host_group_members m WHERE m.group_id = e.group_id) END \
         FROM cves c WHERE e.id = $1 AND c.id = e.cve_id",
    )
    .bind(id)
    .bind(status)
    .bind(user_id)
    .bind(user_name)
    .bind(comment)
    .execute(&mut *conn)
    .await
    .map_err(DbError::classify)?;
    if status == "withdrawn" {
        return Ok(());
    }
    let e = get(&mut *conn, id, false).await?;
    decisions::record(
        conn,
        &NewDecision {
            action: "exception.accept",
            subject: id,
            title: &format!("{} on {}", e.cve_id, e.scope_name),
            high_risk: false,
            approved: status == "approved",
            by: By::Person(user_id, user_name),
            requested_by: e.requested_by,
            requester_name: &e.requester_name,
            comment,
            scope: serde_json::json!({}),
            reboot: false,
        },
    )
    .await?;
    Ok(())
}

/// Hosts with findings that an exception covers or was applied to.
pub async fn hosts(conn: &mut PgConnection, id: Uuid) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT v.agent_id FROM vulnerability_exceptions e JOIN vulnerability_assessments v ON {COVERS} WHERE e.id = $1 \
         UNION SELECT agent_id FROM vulnerability_assessments WHERE exception_id = $1 AND resolved_at IS NULL"
    )))
    .bind(id)
    .fetch_all(conn)
    .await?)
}

pub async fn revoke(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE vulnerability_exceptions SET status = 'ended', ended_at = now(), end_reason = 'revoked' \
         WHERE id = $1 AND status = 'approved'",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// End approved exceptions that no longer hold. Returns what ended.
pub async fn end_due(conn: &mut PgConnection) -> DbResult<Vec<Exception>> {
    // A request nobody decided in time is closed without a message.
    sqlx::query(
        "UPDATE vulnerability_exceptions SET status = 'ended', ended_at = now(), \
           end_reason = CASE WHEN expires_at <= now() THEN 'expired' ELSE 'scope_removed' END \
         WHERE status = 'requested' AND (expires_at <= now() \
           OR (scope = 'group' AND group_id IS NULL) \
           OR (scope = 'host' AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.id = agent_id AND a.status = 'active')))",
    )
    .execute(&mut *conn)
    .await?;
    let ended: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE vulnerability_exceptions e SET status = 'ended', ended_at = now(), \
           end_reason = CASE WHEN e.expires_at <= now() THEN 'expired' \
             WHEN c.kev AND NOT e.kev_at_decision THEN 'exploited' ELSE 'scope_removed' END \
         FROM cves c WHERE c.id = e.cve_id AND e.status = 'approved' AND (e.expires_at <= now() \
           OR (c.kev AND NOT e.kev_at_decision) \
           OR (e.scope = 'group' AND e.group_id IS NULL) \
           OR (e.scope = 'host' AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.id = e.agent_id AND a.status = 'active'))) \
         RETURNING e.id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(ended.len());
    for id in ended {
        out.push(get(conn, id, false).await?);
    }
    Ok(out)
}

/// The exception each finding should have now, next to the one it has.
fn wanted() -> String {
    format!(
        "SELECT DISTINCT ON (v.id) v.id, v.agent_id, e.id AS want FROM vulnerability_exceptions e \
           JOIN cves c ON c.id = e.cve_id JOIN vulnerability_assessments v ON {COVERS} \
         WHERE e.status = 'approved' AND e.expires_at > now() AND (e.kev_at_decision OR NOT c.kev) \
           AND ($1::uuid IS NULL OR v.agent_id = $1) \
         ORDER BY v.id, e.expires_at DESC, e.id"
    )
}

fn changes() -> String {
    format!(
        "WITH w AS ({}), \
              h AS (SELECT id, agent_id, exception_id FROM vulnerability_assessments \
                    WHERE exception_id IS NOT NULL AND resolved_at IS NULL AND ($1::uuid IS NULL OR agent_id = $1)) \
         SELECT COALESCE(w.id, h.id) AS id, COALESCE(w.agent_id, h.agent_id) AS agent_id, w.want \
         FROM w FULL JOIN h ON h.id = w.id WHERE w.want IS DISTINCT FROM h.exception_id",
        wanted()
    )
}

/// Hosts whose findings do not match the exceptions in force.
pub async fn stale_hosts(pool: &PgPool) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT d.agent_id FROM ({}) d",
        changes()
    )))
    .bind(None::<Uuid>)
    .fetch_all(pool)
    .await?)
}

/// Mark a host's findings according to the exceptions in force. The caller
/// holds the lock on the host's row and refreshes its counts.
pub(super) async fn mark(conn: &mut PgConnection, agent_id: Uuid) -> DbResult<u64> {
    Ok(sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE vulnerability_assessments v SET exception_id = d.want FROM ({}) d WHERE v.id = d.id",
        changes()
    )))
    .bind(agent_id)
    .execute(conn)
    .await?
    .rows_affected())
}
