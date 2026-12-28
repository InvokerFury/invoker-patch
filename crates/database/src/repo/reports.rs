//! Row sources for exported reports. Every query shares the host scope of
//! [`compliance`](super::compliance) (`$1`..`$4`: group, environment,
//! distribution, host) and returns at most `limit` rows plus the total
//! number that matched, so exports are bounded.

use serde::Deserialize;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::availability::Select;
use super::compliance::{HOSTS, SCOPE, Scope};
use crate::DbResult;

/// Filters shared by all reports. Dates are inclusive bounds.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReportFilter {
    pub scope: Scope,
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
    /// CVE severity: critical, high, medium, low.
    pub severity: Option<String>,
    pub cve_id: Option<String>,
    /// Vulnerabilities: `open` (default), `resolved`, `all`. Patch history:
    /// a target status such as `verified` or `failed`.
    pub status: Option<String>,
    /// Percent, for availability.
    pub target: Option<f64>,
    /// For availability.
    #[serde(skip)]
    pub which: Select,
}

impl ReportFilter {
    /// Nothing is left out.
    pub fn is_empty(&self) -> bool {
        let s = &self.scope;
        s.group_id.is_none()
            && s.agent_id.is_none()
            && s.allowed.is_none()
            && self.from.is_none()
            && self.to.is_none()
            && self.target.is_none()
            && self.which.is_empty()
            && [
                &s.environment,
                &s.os_distro,
                &self.severity,
                &self.cve_id,
                &self.status,
            ]
            .iter()
            .all(|v| v.is_none())
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct VulnRow {
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub groups: String,
    pub criticality: String,
    pub cve_id: String,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub kev: bool,
    pub package: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub fix_available: bool,
    pub state: String,
    pub risk_level: Option<String>,
    pub risk_score: Option<i16>,
    pub first_detected_at: OffsetDateTime,
    pub last_detected_at: OffsetDateTime,
    pub sla_due_at: Option<OffsetDateTime>,
    pub resolved_at: Option<OffsetDateTime>,
    pub resolution: Option<String>,
    /// End of the exception that covers the open finding.
    pub accepted_until: Option<OffsetDateTime>,
}

const GROUPS: &str = "COALESCE((SELECT string_agg(g.name, '; ' ORDER BY lower(g.name)) \
    FROM host_group_members m JOIN host_groups g ON g.id = m.group_id WHERE m.agent_id = a.id), '') AS groups";

/// Findings with host and CVE details, highest risk first.
pub async fn vulnerabilities(
    pool: &PgPool,
    f: &ReportFilter,
    limit: i64,
) -> DbResult<(Vec<VulnRow>, i64)> {
    // Revoked hosts are out of scope (as in compliance).
    let filter = format!(
        "FROM vulnerability_assessments v JOIN {HOSTS} ON a.id = v.agent_id \
         LEFT JOIN cves c ON c.id = v.cve_id \
         WHERE {SCOPE} \
           AND ($5::timestamptz IS NULL OR v.first_detected_at >= $5) \
           AND ($6::timestamptz IS NULL OR v.first_detected_at <= $6) \
           AND ($7::text IS NULL OR c.severity = $7) \
           AND ($8::text IS NULL OR v.cve_id = $8) \
           AND (CASE COALESCE($9, 'open') WHEN 'open' THEN v.resolved_at IS NULL AND v.exception_id IS NULL \
                WHEN 'accepted' THEN v.resolved_at IS NULL AND v.exception_id IS NOT NULL \
                WHEN 'resolved' THEN v.resolved_at IS NOT NULL ELSE TRUE END)"
    );
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.hostname, os.name AS os_name, a.environment, {GROUPS}, a.criticality, v.cve_id, \
           c.severity, c.cvss_score::float8 AS cvss_score, c.epss_score::float8 AS epss_score, \
           COALESCE(c.kev, false) AS kev, v.package, v.installed_version, v.fixed_version, \
           v.fix_available, v.state, v.risk_level, v.risk_score, v.first_detected_at, \
           CASE WHEN v.resolved_at IS NULL THEN GREATEST(v.last_detected_at, CASE WHEN a.assessment_state = 'ok' THEN a.assessed_at END) \
             ELSE v.last_detected_at END AS last_detected_at, v.sla_due_at, v.resolved_at, v.resolution, \
           CASE WHEN v.resolved_at IS NULL THEN (SELECT e.expires_at FROM vulnerability_exceptions e WHERE e.id = v.exception_id) END \
             AS accepted_until \
         {filter} \
         ORDER BY v.risk_score DESC NULLS LAST, lower(a.hostname), v.cve_id, v.package \
         LIMIT $10"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .bind(f.from)
    .bind(f.to)
    .bind(f.severity.as_deref())
    .bind(f.cve_id.as_deref())
    .bind(f.status.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {filter}")))
        .bind(f.scope.group_id)
        .bind(f.scope.environment.as_deref())
        .bind(f.scope.os_distro.as_deref())
        .bind(f.scope.host_ids())
        .bind(f.from)
        .bind(f.to)
        .bind(f.severity.as_deref())
        .bind(f.cve_id.as_deref())
        .bind(f.status.as_deref())
        .fetch_one(pool)
        .await?;
    Ok((rows, total))
}

#[derive(Debug, Clone, FromRow)]
pub struct PatchRow {
    pub job_id: Uuid,
    pub job_name: String,
    pub job_status: String,
    pub selection_kind: String,
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub target_status: String,
    pub plan_changes: Option<i32>,
    pub reboot_required: Option<bool>,
    pub created_by: Option<String>,
    pub approved_by: Option<String>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub verified_at: Option<OffsetDateTime>,
    pub error: Option<String>,
}

/// Patch job targets, newest first. Dates apply to when the target
/// finished (or the job was created, for unfinished targets). A user limited
/// to some hosts gets the jobs that the job list shows them.
pub async fn patch_history(
    pool: &PgPool,
    f: &ReportFilter,
    limit: i64,
) -> DbResult<(Vec<PatchRow>, i64)> {
    let scope = SCOPE.replacen("a.status = 'active'", "TRUE", 1);
    let filter = format!(
        "FROM patch_job_targets t JOIN patch_jobs j ON j.id = t.job_id JOIN {HOSTS} ON a.id = t.agent_id \
         WHERE {scope} \
           AND ($5::timestamptz IS NULL OR COALESCE(t.finished_at, j.created_at) >= $5) \
           AND ($6::timestamptz IS NULL OR COALESCE(t.finished_at, j.created_at) <= $6) \
           AND ($7::text IS NULL OR t.status = $7) \
           AND ($8::text IS NULL OR (j.selection->>'kind' = 'cves' AND j.selection->'ids' ? $8)) \
           AND {}",
        super::patches::visible("$9")
    );
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT j.id AS job_id, j.name AS job_name, j.status AS job_status, \
           COALESCE(j.selection->>'kind', '') AS selection_kind, a.hostname, os.name AS os_name, \
           a.environment, t.status AS target_status, t.plan_changes, t.reboot_required, \
           (SELECT username FROM users u WHERE u.id = j.created_by) AS created_by, \
           (SELECT username FROM users u WHERE u.id = j.approved_by) AS approved_by, \
           j.created_at, t.started_at, t.finished_at, t.verified_at, t.error \
         {filter} \
         ORDER BY COALESCE(t.finished_at, j.created_at) DESC, lower(a.hostname) \
         LIMIT $10"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .bind(f.from)
    .bind(f.to)
    .bind(f.status.as_deref())
    .bind(f.cve_id.as_deref())
    .bind(f.scope.allowed.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {filter}")))
        .bind(f.scope.group_id)
        .bind(f.scope.environment.as_deref())
        .bind(f.scope.os_distro.as_deref())
        .bind(f.scope.host_ids())
        .bind(f.from)
        .bind(f.to)
        .bind(f.status.as_deref())
        .bind(f.cve_id.as_deref())
        .bind(f.scope.allowed.as_deref())
        .fetch_one(pool)
        .await?;
    Ok((rows, total))
}

#[derive(Debug, Clone, FromRow)]
pub struct ComplianceRow {
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub groups: String,
    pub criticality: String,
    pub assessed: bool,
    pub compliant: Option<bool>,
    pub open_findings: i64,
    pub overdue: i64,
    pub risk_critical: i64,
    pub risk_high: i64,
    pub kev: i64,
    pub oldest_overdue_since: Option<OffsetDateTime>,
    pub reboot_required: bool,
    pub assessed_at: Option<OffsetDateTime>,
}

/// Per-host compliance, least compliant first. Severity limits the counted
/// findings to CVEs of that severity.
pub async fn compliance(
    pool: &PgPool,
    f: &ReportFilter,
    limit: i64,
) -> DbResult<(Vec<ComplianceRow>, i64)> {
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.hostname, os.name AS os_name, a.environment, {GROUPS}, a.criticality, \
           COALESCE(a.assessment_state = 'ok', false) AS assessed, \
           CASE WHEN COALESCE(a.assessment_state = 'ok', false) \
                THEN count(v.id) FILTER (WHERE v.sla_due_at < now()) = 0 END AS compliant, \
           count(v.id) AS open_findings, \
           count(v.id) FILTER (WHERE v.sla_due_at < now()) AS overdue, \
           count(v.id) FILTER (WHERE v.risk_level = 'critical') AS risk_critical, \
           count(v.id) FILTER (WHERE v.risk_level = 'high') AS risk_high, \
           count(v.id) FILTER (WHERE c.kev) AS kev, \
           min(v.sla_due_at) FILTER (WHERE v.sla_due_at < now()) AS oldest_overdue_since, \
           a.reboot_required, a.assessed_at \
         FROM {HOSTS} \
         LEFT JOIN vulnerability_assessments v ON v.agent_id = a.id AND v.resolved_at IS NULL AND v.exception_id IS NULL \
           AND ($5::text IS NULL OR EXISTS (SELECT 1 FROM cves s WHERE s.id = v.cve_id AND s.severity = $5)) \
         LEFT JOIN cves c ON c.id = v.cve_id \
         WHERE {SCOPE} \
         GROUP BY a.id, os.name \
         ORDER BY overdue DESC, risk_critical DESC, risk_high DESC, lower(a.hostname) \
         LIMIT $6"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .bind(f.severity.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {HOSTS} WHERE {SCOPE}"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .fetch_one(pool)
    .await?;
    Ok((rows, total))
}

#[derive(Debug, Clone, FromRow)]
pub struct BenchmarkRow {
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub groups: String,
    pub profile: Option<String>,
    pub score: Option<f64>,
    pub passed: Option<i32>,
    pub failed: Option<i32>,
    pub unclear: Option<i32>,
    pub content_version: Option<String>,
    pub finished_at: Option<OffsetDateTime>,
}

/// Latest completed benchmark scan per host and profile, lowest score
/// first. Hosts without one are listed too.
pub async fn benchmark(
    pool: &PgPool,
    f: &ReportFilter,
    limit: i64,
) -> DbResult<(Vec<BenchmarkRow>, i64)> {
    let from = format!(
        "FROM {HOSTS} LEFT JOIN LATERAL (SELECT DISTINCT ON (b.profile) b.* FROM benchmark_scans b \
           WHERE b.agent_id = a.id AND b.status = 'completed' \
           ORDER BY b.profile, b.requested_at DESC) s ON true WHERE {SCOPE}"
    );
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.hostname, os.name AS os_name, a.environment, {GROUPS}, s.profile, s.score, s.passed, \
           s.failed, s.unclear, s.content_version, s.finished_at {from} \
         ORDER BY s.score NULLS LAST, lower(a.hostname), s.profile LIMIT $5"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(f.scope.group_id)
        .bind(f.scope.environment.as_deref())
        .bind(f.scope.os_distro.as_deref())
        .bind(f.scope.host_ids())
        .fetch_one(pool)
        .await?;
    Ok((rows, total))
}

#[derive(Debug, Clone, FromRow)]
pub struct InventoryRow {
    pub hostname: String,
    pub ip_addresses: String,
    pub os_name: Option<String>,
    pub kernel_version: Option<String>,
    pub architecture: Option<String>,
    pub environment: Option<String>,
    pub groups: String,
    pub criticality: String,
    pub agent_version: String,
    pub package_count: i32,
    /// Null when the host's update check has not succeeded.
    pub update_count: Option<i32>,
    pub security_update_count: Option<i32>,
    pub reboot_required: bool,
    pub last_seen_at: Option<OffsetDateTime>,
    pub last_inventory_at: Option<OffsetDateTime>,
}

/// Active hosts with their system, agent and update state, by name.
pub async fn inventory(
    pool: &PgPool,
    f: &ReportFilter,
    limit: i64,
) -> DbResult<(Vec<InventoryRow>, i64)> {
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.hostname, COALESCE((SELECT string_agg(ip, '; ') FROM jsonb_array_elements_text( \
             CASE WHEN jsonb_typeof(a.facts->'ip_addresses') = 'array' THEN a.facts->'ip_addresses' ELSE '[]' END) ip), '') \
             AS ip_addresses, \
           os.name AS os_name, a.kernel_version, a.architecture, a.environment, {GROUPS}, a.criticality, \
           a.agent_version, a.package_count, \
           CASE WHEN a.updates_state = 'ok' THEN a.update_count END AS update_count, \
           CASE WHEN a.updates_state = 'ok' THEN a.security_update_count END AS security_update_count, \
           a.reboot_required, a.last_seen_at, a.last_inventory_at \
         FROM {HOSTS} WHERE {SCOPE} ORDER BY lower(a.hostname), a.id LIMIT $5"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {HOSTS} WHERE {SCOPE}"
    )))
    .bind(f.scope.group_id)
    .bind(f.scope.environment.as_deref())
    .bind(f.scope.os_distro.as_deref())
    .bind(f.scope.host_ids())
    .fetch_one(pool)
    .await?;
    Ok((rows, total))
}

#[derive(Debug, Clone, FromRow)]
pub struct SourceFreshness {
    pub display_name: String,
    pub status: String,
    pub last_success_at: Option<OffsetDateTime>,
    /// Past `stale_after_intervals` times its interval since last success.
    pub stale: bool,
}

/// Freshness of the enabled intelligence sources, for report headers: a
/// report must not look current when its data is not.
pub async fn intel_freshness(
    pool: &PgPool,
    stale_after_intervals: i32,
) -> DbResult<Vec<SourceFreshness>> {
    Ok(sqlx::query_as(
        "SELECT display_name, status, last_success_at, \
           (last_success_at IS NULL OR last_success_at < now() - make_interval(secs => interval_secs * $1)) AS stale \
         FROM cve_sources WHERE enabled ORDER BY display_name",
    )
    .bind(stale_after_intervals)
    .fetch_all(pool)
    .await?)
}
