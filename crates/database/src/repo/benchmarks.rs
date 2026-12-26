//! CIS benchmark scans: requests, results per host and the schedule.

use invoker_agent_protocol::benchmark::{BenchmarkProfile, RuleResult, ScanReport, ScannerStatus};
use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::repo::patches::enqueue;
use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

/// How long a host has to collect a scan.
const COLLECT_WITHIN: Duration = Duration::hours(24);
/// A scan ends itself after an hour; without a result by then it is lost.
const LOST_AFTER: Duration = Duration::hours(2);
/// Dry-runs that waited for a scan get at least this long afterwards.
const DRY_RUN_GRACE: Duration = Duration::minutes(10);
/// Scans kept per host and profile, for the course of the score.
const KEEP: i64 = 30;

pub(crate) async fn set_scanner(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    s: Option<&ScannerStatus>,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE agents SET scanner_openscap = $2, scanner_content = $3 WHERE id = $1 \
           AND (scanner_openscap, scanner_content) IS DISTINCT FROM ($2, $3)",
    )
    .bind(agent_id)
    .bind(s.map(|s| s.openscap))
    .bind(s.and_then(|s| s.content.as_deref()))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What became of a request for scans.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Requested {
    pub queued: u64,
    /// A scan is already queued or running.
    pub busy: u64,
    /// OpenSCAP or its content is missing, or the agent is too old.
    pub not_ready: u64,
    /// Unknown, revoked or not visible to this user.
    pub not_found: u64,
}

const READY: &str = "(a.scanner_openscap IS TRUE AND a.scanner_content IS NOT NULL)";
const BUSY: &str = "EXISTS (SELECT 1 FROM benchmark_scans b WHERE b.agent_id = a.id \
    AND b.status IN ('queued', 'running'))";
/// Patch work is under way or approved, so a scan could delay it.
const PATCHING: &str = "EXISTS (SELECT 1 FROM patch_job_targets t JOIN patch_jobs j ON j.id = t.job_id \
    WHERE t.agent_id = a.id AND j.status IN ('planning', 'approved', 'running') \
      AND t.status IN ('planning', 'planned', 'queued', 'running', 'verifying', 'checking'))";

/// Those of `agents` with a queued or running scan. Call it with the agents
/// locked: a query that waits for the lock still sees the scans from before.
async fn busy(conn: &mut PgConnection, agents: &[Uuid]) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT agent_id FROM benchmark_scans \
         WHERE agent_id = ANY($1) AND status IN ('queued', 'running')",
    )
    .bind(agents)
    .fetch_all(conn)
    .await?)
}

/// Queue scans for `hosts` (all active hosts when `None`).
pub async fn request(
    conn: &mut PgConnection,
    profile: BenchmarkProfile,
    hosts: Option<&[Uuid]>,
    by: Option<Uuid>,
) -> DbResult<Requested> {
    let rows: Vec<(Uuid, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.id, {READY} FROM agents a \
         WHERE a.status = 'active' AND ($1::uuid[] IS NULL OR a.id = ANY($1)) \
         ORDER BY a.id FOR UPDATE OF a"
    )))
    .bind(hosts)
    .fetch_all(&mut *conn)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
    let busy = busy(&mut *conn, &ids).await?;
    let mut out = Requested {
        not_found: hosts.map_or(0, |h| h.len().saturating_sub(rows.len()) as u64),
        ..Default::default()
    };
    for (agent, ready) in rows {
        if busy.contains(&agent) {
            out.busy += 1;
        } else if !ready {
            out.not_ready += 1;
        } else {
            queue(&mut *conn, agent, profile, by).await?;
            out.queued += 1;
        }
    }
    Ok(out)
}

async fn queue(
    conn: &mut PgConnection,
    agent: Uuid,
    profile: BenchmarkProfile,
    by: Option<Uuid>,
) -> DbResult<()> {
    let op = Operation::BenchmarkScan { profile };
    let job = enqueue(&mut *conn, agent, None, &op, COLLECT_WITHIN).await?;
    sqlx::query(
        "INSERT INTO benchmark_scans (agent_id, job_id, profile, requested_by) VALUES ($1, $2, $3, $4)",
    )
    .bind(agent)
    .bind(job)
    .bind(profile.as_str())
    .bind(by)
    .execute(conn)
    .await?;
    Ok(())
}

/// The agent collected the scan.
pub(crate) async fn started(conn: &mut PgConnection, job_id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE benchmark_scans SET status = 'running' WHERE job_id = $1 AND status = 'queued'",
    )
    .bind(job_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Store the result of a scan. A result without a report, or with one for
/// another profile, is a failure, also when the agent calls it a success.
pub(crate) async fn finish(conn: &mut PgConnection, r: &JobResult) -> DbResult<()> {
    let asked: Option<String> =
        sqlx::query_scalar("SELECT profile FROM benchmark_scans WHERE job_id = $1")
            .bind(r.job_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(profile) = asked else {
        return Ok(());
    };
    let sent = r
        .scan
        .as_ref()
        .filter(|_| r.outcome == JobOutcome::Succeeded);
    let scan = sent.filter(|s| s.profile.as_str() == profile);
    let count = |k| scan.map(|s| s.count(k) as i32);
    let error = scan.is_none().then(|| {
        r.error.clone().unwrap_or_else(|| {
            match sent {
                Some(_) => "The host sent the result of another profile.",
                None => "The host sent no result.",
            }
            .into()
        })
    });
    let agent: Uuid = sqlx::query_scalar(
        "UPDATE benchmark_scans SET status = CASE WHEN $2::text IS NULL THEN 'completed' ELSE 'failed' END, \
           finished_at = now(), error = $2, benchmark = $3, content_version = $4, score = $5, \
           passed = $6, failed = $7, unclear = $8, not_applicable = $9 \
         WHERE job_id = $1 RETURNING agent_id",
    )
    .bind(r.job_id)
    .bind(error)
    .bind(scan.map(|s| s.benchmark.as_str()))
    .bind(scan.map(|s| s.content_version.as_str()))
    .bind(scan.map(|s| s.score))
    .bind(count(RuleResult::Pass))
    .bind(count(RuleResult::Fail))
    .bind(count(RuleResult::Unclear))
    .bind(scan.map(|s| s.not_applicable as i32))
    .fetch_one(&mut *conn)
    .await?;
    if let Some(s) = scan {
        replace_rules(&mut *conn, agent, &profile, s).await?;
    }
    // The latest completed scan stays: its rules and score are the result.
    sqlx::query(
        "DELETE FROM benchmark_scans WHERE id IN (SELECT id FROM benchmark_scans \
             WHERE agent_id = $1 AND profile = $2 ORDER BY requested_at DESC OFFSET $3) \
           AND id IS DISTINCT FROM (SELECT id FROM benchmark_scans WHERE agent_id = $1 \
             AND profile = $2 AND status = 'completed' ORDER BY requested_at DESC LIMIT 1)",
    )
    .bind(agent)
    .bind(&profile)
    .bind(KEEP)
    .execute(&mut *conn)
    .await?;
    // The agent runs one job at a time, so dry-runs may have waited for it.
    sqlx::query(
        "UPDATE agent_jobs SET deadline = greatest(deadline, now() + $2) \
         WHERE agent_id = $1 AND kind = 'dry_run' AND status = 'queued'",
    )
    .bind(agent)
    .bind(DRY_RUN_GRACE)
    .execute(conn)
    .await?;
    Ok(())
}

async fn replace_rules(
    conn: &mut PgConnection,
    agent: Uuid,
    profile: &str,
    s: &ScanReport,
) -> DbResult<()> {
    let ids: Vec<&str> = s.rules.iter().map(|r| r.id.as_str()).collect();
    sqlx::query(
        "DELETE FROM benchmark_rules WHERE agent_id = $1 AND profile = $2 AND rule_id <> ALL($3)",
    )
    .bind(agent)
    .bind(profile)
    .bind(&ids)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO benchmark_rules AS b (agent_id, profile, rule_id, title, section, severity, result) \
         SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[]) \
         ON CONFLICT (agent_id, profile, rule_id) DO UPDATE SET title = EXCLUDED.title, \
           section = EXCLUDED.section, severity = EXCLUDED.severity, result = EXCLUDED.result, \
           since = CASE WHEN b.result = EXCLUDED.result THEN b.since ELSE now() END",
    )
    .bind(agent)
    .bind(profile)
    .bind(&ids)
    .bind(s.rules.iter().map(|r| r.title.as_str()).collect::<Vec<_>>())
    .bind(s.rules.iter().map(|r| r.section.as_deref()).collect::<Vec<_>>())
    .bind(s.rules.iter().map(|r| r.severity.as_str()).collect::<Vec<_>>())
    .bind(s.rules.iter().map(|r| r.result.as_str()).collect::<Vec<_>>())
    .execute(conn)
    .await?;
    Ok(())
}

/// Close scans that no host collected in time or answered. Returns how many.
pub async fn close_lost(conn: &mut PgConnection) -> DbResult<u64> {
    // The job is closed too, so that a very late answer is not stored.
    let lost = sqlx::query(
        "WITH jobs AS ( \
           UPDATE agent_jobs SET status = 'expired', completed_at = now() \
           WHERE kind = 'benchmark_scan' AND status = 'delivered' AND delivered_at + $1 < now() \
           RETURNING id) \
         UPDATE benchmark_scans SET status = 'failed', finished_at = now(), \
           error = 'The host took the scan but sent no result (restarted or offline?).' \
         WHERE status = 'running' AND job_id IN (SELECT id FROM jobs)",
    )
    .bind(LOST_AFTER)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let expired = sqlx::query(
        "UPDATE benchmark_scans b SET status = 'failed', finished_at = now(), \
           error = 'The host did not collect the scan within a day (offline?).' \
         WHERE b.status = 'queued' AND NOT EXISTS (SELECT 1 FROM agent_jobs j \
           WHERE j.id = b.job_id AND j.status = 'queued' AND j.deadline > now())",
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(lost + expired)
}

// ----------------------------------------------------------------- schedule

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct Schedule {
    /// `cis_level1_server` or `cis_level2_server`.
    pub profile: String,
    /// 1 to 90.
    pub interval_days: i32,
}

pub async fn schedule(db: impl PgExecutor<'_>) -> DbResult<Option<Schedule>> {
    Ok(
        sqlx::query_as("SELECT profile, interval_days FROM benchmark_schedule")
            .fetch_optional(db)
            .await?,
    )
}

pub async fn set_schedule(db: impl PgExecutor<'_>, s: Option<&Schedule>) -> DbResult<()> {
    let q = match s {
        None => sqlx::query("DELETE FROM benchmark_schedule"),
        Some(s) => sqlx::query(
            "INSERT INTO benchmark_schedule (profile, interval_days) VALUES ($1, $2) \
             ON CONFLICT (id) DO UPDATE SET profile = EXCLUDED.profile, \
               interval_days = EXCLUDED.interval_days, updated_at = now()",
        )
        .bind(&s.profile)
        .bind(s.interval_days),
    };
    q.execute(db).await?;
    Ok(())
}

/// Queue up to `limit` scans that the schedule asks for: hosts that are
/// online and ready, whose last scan of the profile was asked for
/// `interval_days` ago or never. A failed scan also waits for the interval,
/// and a host with patch work until that is done.
pub async fn request_due(conn: &mut PgConnection, limit: i64) -> DbResult<u64> {
    let Some(s) = schedule(&mut *conn).await? else {
        return Ok(0);
    };
    let Some(profile) = BenchmarkProfile::parse(&s.profile) else {
        return Ok(0);
    };
    let due: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT a.id FROM agents a WHERE a.status = 'active' AND {READY} AND NOT {BUSY} \
           AND NOT {PATCHING} \
           AND a.last_seen_at > now() - interval '10 minutes' \
           AND NOT EXISTS (SELECT 1 FROM benchmark_scans b WHERE b.agent_id = a.id AND b.profile = $1 \
             AND b.requested_at > now() - make_interval(days => $2)) \
         ORDER BY a.id LIMIT $3 FOR UPDATE OF a SKIP LOCKED"
    )))
    .bind(&s.profile)
    .bind(s.interval_days)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await?;
    let busy = busy(&mut *conn, &due).await?;
    let mut queued = 0;
    for agent in due.iter().filter(|a| !busy.contains(a)) {
        queue(&mut *conn, *agent, profile, None).await?;
        queued += 1;
    }
    Ok(queued)
}

// ------------------------------------------------------------------ results

/// One host with its latest completed scan of a profile.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostScore {
    pub agent_id: Uuid,
    pub hostname: String,
    pub os_name: Option<String>,
    /// Can be scanned: OpenSCAP and content for its system are installed.
    pub ready: bool,
    /// Null for an agent that cannot run scans.
    pub openscap: Option<bool>,
    /// `queued` or `running` when a scan (of any profile) is on its way.
    pub active: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub scanned_at: Option<OffsetDateTime>,
    /// 0 to 100, as OpenSCAP computes it.
    pub score: Option<f64>,
    pub passed: Option<i32>,
    pub failed: Option<i32>,
    pub unclear: Option<i32>,
    /// Failed rules of high severity.
    pub failed_high: Option<i64>,
    /// Why the last scan failed, when it is newer than the result.
    pub last_error: Option<String>,
}

/// `$1` is the profile.
const HOST_SCORES: &str = "agents a LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
    LEFT JOIN LATERAL (SELECT * FROM benchmark_scans b WHERE b.agent_id = a.id AND b.profile = $1 \
      AND b.status = 'completed' ORDER BY b.requested_at DESC LIMIT 1) s ON true \
    LEFT JOIN LATERAL (SELECT b.status, b.error FROM benchmark_scans b WHERE b.agent_id = a.id \
      AND b.profile = $1 AND b.status IN ('completed', 'failed') \
      ORDER BY b.requested_at DESC LIMIT 1) l ON true";

fn host_columns() -> String {
    format!(
        "a.id AS agent_id, a.hostname, os.name AS os_name, {READY} AS ready, \
         a.scanner_openscap AS openscap, \
         (SELECT b.status FROM benchmark_scans b WHERE b.agent_id = a.id \
           AND b.status IN ('queued', 'running')) AS active, \
         s.finished_at AS scanned_at, s.score, s.passed, s.failed, s.unclear, \
         CASE WHEN s.id IS NOT NULL THEN (SELECT count(*) FROM benchmark_rules r WHERE r.agent_id = a.id \
           AND r.profile = $1 AND r.result = 'fail' AND r.severity = 'high') END AS failed_high, \
         CASE WHEN l.status = 'failed' THEN l.error END AS last_error"
    )
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct HostFilter {
    /// `cis_level1_server` (the default) or `cis_level2_server`.
    pub profile: Option<String>,
    /// Part of the host name.
    pub search: Option<String>,
    /// `scanned`, `not_scanned`, `not_ready` or `failed` (the last scan failed).
    pub status: Option<String>,
}

pub const STATUSES: &[&str] = &["scanned", "not_scanned", "not_ready", "failed"];

/// Active hosts, lowest score first.
pub async fn hosts(
    pool: &PgPool,
    profile: BenchmarkProfile,
    f: &HostFilter,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<HostScore>> {
    let page = page.clamped();
    let pattern = f
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    let from = format!(
        "FROM {HOST_SCORES} WHERE a.status = 'active' AND ($2::uuid[] IS NULL OR a.id = ANY($2)) \
         AND ($3::text IS NULL OR a.hostname ILIKE $3) \
         AND CASE $4::text WHEN 'scanned' THEN s.id IS NOT NULL WHEN 'not_scanned' THEN s.id IS NULL \
           WHEN 'not_ready' THEN NOT {READY} WHEN 'failed' THEN l.status = 'failed' ELSE true END"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} {from} ORDER BY s.score NULLS LAST, lower(a.hostname), a.id LIMIT $5 OFFSET $6",
        host_columns()
    )))
    .bind(profile.as_str())
    .bind(allowed)
    .bind(&pattern)
    .bind(f.status.as_deref())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(profile.as_str())
        .bind(allowed)
        .bind(&pattern)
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

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Summary {
    /// Active hosts.
    pub hosts: i64,
    pub hosts_ready: i64,
    pub hosts_scanned: i64,
    /// Mean score of the scanned hosts.
    pub average_score: Option<f64>,
    /// Scans queued or running.
    pub active: i64,
    #[sqlx(skip)]
    pub schedule: Option<Schedule>,
}

pub async fn summary(
    pool: &PgPool,
    profile: BenchmarkProfile,
    allowed: Option<&[Uuid]>,
) -> DbResult<Summary> {
    let mut s: Summary = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) AS hosts, count(*) FILTER (WHERE {READY}) AS hosts_ready, \
           count(s.id) AS hosts_scanned, avg(s.score) AS average_score, \
           count(*) FILTER (WHERE {BUSY}) AS active \
         FROM {HOST_SCORES} WHERE a.status = 'active' AND ($2::uuid[] IS NULL OR a.id = ANY($2))"
    )))
    .bind(profile.as_str())
    .bind(allowed)
    .fetch_one(pool)
    .await?;
    s.schedule = schedule(pool).await?;
    Ok(s)
}

/// A rule that fails on at least one host.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct FailedRule {
    pub rule_id: String,
    pub title: String,
    pub section: Option<String>,
    pub severity: String,
    pub hosts: i64,
}

/// Rules by the number of hosts that fail them.
pub async fn failed_rules(
    pool: &PgPool,
    profile: BenchmarkProfile,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<FailedRule>> {
    let page = page.clamped();
    let from = "FROM benchmark_rules r JOIN agents a ON a.id = r.agent_id \
        WHERE r.profile = $1 AND r.result = 'fail' AND a.status = 'active' \
          AND ($2::uuid[] IS NULL OR a.id = ANY($2))";
    // Section numbers differ between systems; one of them is shown.
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.rule_id, min(r.title) AS title, min(r.section) AS section, \
           CASE min(array_position(ARRAY['high', 'medium', 'low', 'unknown'], r.severity)) \
             WHEN 1 THEN 'high' WHEN 2 THEN 'medium' WHEN 3 THEN 'low' ELSE 'unknown' END AS severity, \
           count(*) AS hosts {from} GROUP BY r.rule_id \
         ORDER BY hosts DESC, min(array_position(ARRAY['high', 'medium', 'low', 'unknown'], r.severity)), \
           r.rule_id LIMIT $3 OFFSET $4"
    )))
    .bind(profile.as_str())
    .bind(allowed)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(DISTINCT r.rule_id) {from}"
    )))
    .bind(profile.as_str())
    .bind(allowed)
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
pub struct Rule {
    pub rule_id: String,
    pub title: String,
    pub section: Option<String>,
    /// `high`, `medium`, `low` or `unknown`.
    pub severity: String,
    /// `pass`, `fail` or `unclear`.
    pub result: String,
    /// First scan in a row with this result.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub since: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Scan {
    pub id: Uuid,
    /// `queued`, `running`, `completed` or `failed`.
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub requested_at: OffsetDateTime,
    /// Null for a scan of the schedule.
    pub requested_by: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
    pub error: Option<String>,
    pub benchmark: Option<String>,
    pub content_version: Option<String>,
    pub score: Option<f64>,
    pub passed: Option<i32>,
    pub failed: Option<i32>,
    pub unclear: Option<i32>,
    pub not_applicable: Option<i32>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct HostBenchmark {
    pub ready: bool,
    /// Null for an agent that cannot run scans.
    pub openscap: Option<bool>,
    pub content: Option<String>,
    /// Newest first.
    pub scans: Vec<Scan>,
    /// Rules of the latest completed scan: failed ones first.
    pub rules: Vec<Rule>,
}

pub async fn host(pool: &PgPool, agent: Uuid, p: BenchmarkProfile) -> DbResult<HostBenchmark> {
    let (openscap, content): (Option<bool>, Option<String>) =
        sqlx::query_as("SELECT scanner_openscap, scanner_content FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_optional(pool)
            .await?
            .ok_or(DbError::NotFound)?;
    let scans = sqlx::query_as(
        "SELECT b.id, b.status, b.requested_at, u.username AS requested_by, b.finished_at, b.error, \
           b.benchmark, b.content_version, b.score, b.passed, b.failed, b.unclear, b.not_applicable \
         FROM benchmark_scans b LEFT JOIN users u ON u.id = b.requested_by \
         WHERE b.agent_id = $1 AND b.profile = $2 ORDER BY b.requested_at DESC",
    )
    .bind(agent)
    .bind(p.as_str())
    .fetch_all(pool)
    .await?;
    let rules = sqlx::query_as(
        "SELECT rule_id, title, section, severity, result, since FROM benchmark_rules \
         WHERE agent_id = $1 AND profile = $2 \
         ORDER BY array_position(ARRAY['fail', 'unclear', 'pass'], result), \
           array_position(ARRAY['high', 'medium', 'low', 'unknown'], severity), \
           CASE WHEN section ~ '^[0-9]{1,9}([.][0-9]{1,9})*$' THEN string_to_array(section, '.')::int[] END \
             NULLS LAST, rule_id",
    )
    .bind(agent)
    .bind(p.as_str())
    .fetch_all(pool)
    .await?;
    Ok(HostBenchmark {
        ready: openscap == Some(true) && content.is_some(),
        openscap,
        content,
        scans,
        rules,
    })
}
