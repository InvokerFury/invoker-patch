//! Patch compliance: SLA status of open findings, remediation performance,
//! patch execution results, and the daily per-host history.
//!
//! A host is *compliant* when it has been assessed and none of its open
//! findings is past its SLA target. Hosts that were never assessed (or
//! whose last assessment failed) are not counted as compliant or
//! non-compliant: they are reported separately, so an unassessed fleet
//! never looks compliant.

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbResult, Page, PageRequest};

/// Which hosts a compliance figure covers. Empty: all active hosts.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct Scope {
    pub group_id: Option<Uuid>,
    pub environment: Option<String>,
    /// Distribution id, e.g. `ubuntu`, `rhel`.
    pub os_distro: Option<String>,
    pub agent_id: Option<Uuid>,
    /// Limit of the user asking, never taken from a request.
    #[serde(skip)]
    #[param(ignore)]
    pub allowed: Option<Vec<Uuid>>,
}

impl Scope {
    /// Value of `$4`: the hosts allowed by `agent_id` and `allowed`.
    pub(crate) fn host_ids(&self) -> Option<Vec<Uuid>> {
        match (self.agent_id, &self.allowed) {
            (Some(id), Some(a)) if !a.contains(&id) => Some(vec![]),
            (Some(id), _) => Some(vec![id]),
            (None, a) => a.clone(),
        }
    }
}

/// Host filter for `$1`..`$4` (group, environment, distro, hosts) on
/// `agents a LEFT JOIN operating_systems os`.
pub(crate) const SCOPE: &str = "a.status = 'active' \
    AND ($1::uuid IS NULL OR EXISTS (SELECT 1 FROM host_group_members m WHERE m.agent_id = a.id AND m.group_id = $1)) \
    AND ($2::text IS NULL OR a.environment = $2) \
    AND ($3::text IS NULL OR os.distro_id = $3) \
    AND ($4::uuid[] IS NULL OR a.id = ANY($4))";

pub(crate) const HOSTS: &str =
    "agents a LEFT JOIN operating_systems os ON os.id = a.operating_system_id";

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct ComplianceSummary {
    /// Active hosts in scope.
    pub hosts: i64,
    /// Hosts with a successful assessment (the base for the percentage).
    pub hosts_assessed: i64,
    pub hosts_compliant: i64,
    /// `hosts_compliant / hosts_assessed * 100`; null with no assessed host.
    pub compliance_percent: Option<f64>,
    /// Without accepted ones, like every count below.
    pub open_findings: i64,
    /// Open findings covered by an approved exception.
    pub accepted_findings: i64,
    pub kev_open: i64,
    /// Open findings per risk level.
    pub open_critical: i64,
    pub open_high: i64,
    pub open_medium: i64,
    pub open_low: i64,
    /// Open findings past their SLA target, total and per risk level.
    pub overdue: i64,
    pub overdue_critical: i64,
    pub overdue_high: i64,
    pub overdue_medium: i64,
    pub overdue_low: i64,
    /// Open findings by age since first detection.
    pub age_0_7: i64,
    pub age_8_30: i64,
    pub age_31_90: i64,
    pub age_over_90: i64,
    /// High or critical business-criticality hosts with an open high or
    /// critical risk finding that has a fix available.
    pub unpatched_critical_assets: i64,
    pub reboot_pending: i64,
    /// Findings resolved in the last 30 days, and how many of those were
    /// resolved by their SLA target or while they were accepted.
    pub remediated_30d: i64,
    pub remediated_within_sla_30d: i64,
    /// Mean days from detection to resolution, findings resolved in the
    /// last 90 days; null when none.
    pub mean_days_to_remediate_90d: Option<f64>,
    /// Patch job targets finished in the last 30 days.
    pub patch_targets_30d: i64,
    pub patch_targets_succeeded_30d: i64,
    pub patch_targets_failed_30d: i64,
    /// `succeeded / (succeeded + failed) * 100`; null when none finished.
    pub patch_success_percent_30d: Option<f64>,
    /// Patch jobs that ended failed or with failures in the last 30 days.
    pub patch_jobs_failed_30d: i64,
}

pub async fn summary(pool: &PgPool, s: &Scope) -> DbResult<ComplianceSummary> {
    let sql = format!(
        "WITH h AS (SELECT a.id, a.criticality, a.reboot_required, \
                      COALESCE(a.assessment_state = 'ok', false) AS assessed \
                    FROM {HOSTS} WHERE {SCOPE}), \
              found AS (SELECT v.agent_id, count(*) AS open, count(k.id) AS kev, \
                    count(*) FILTER (WHERE v.risk_level = 'critical') AS critical, \
                    count(*) FILTER (WHERE v.risk_level = 'high') AS high, \
                    count(*) FILTER (WHERE v.risk_level = 'medium') AS medium, \
                    count(*) FILTER (WHERE v.risk_level = 'low') AS low, \
                    count(*) FILTER (WHERE v.sla_due_at < now()) AS overdue, \
                    count(*) FILTER (WHERE v.sla_due_at < now() AND v.risk_level = 'critical') AS overdue_critical, \
                    count(*) FILTER (WHERE v.sla_due_at < now() AND v.risk_level = 'high') AS overdue_high, \
                    count(*) FILTER (WHERE v.sla_due_at < now() AND v.risk_level = 'medium') AS overdue_medium, \
                    count(*) FILTER (WHERE v.sla_due_at < now() AND v.risk_level = 'low') AS overdue_low, \
                    count(*) FILTER (WHERE v.first_detected_at > now() - interval '7 days') AS age_7, \
                    count(*) FILTER (WHERE v.first_detected_at > now() - interval '30 days') AS age_30, \
                    count(*) FILTER (WHERE v.first_detected_at > now() - interval '90 days') AS age_90, \
                    bool_or(v.risk_level IN ('high', 'critical') AND v.fix_available) AS unpatched \
                    FROM vulnerability_assessments v JOIN h ON h.id = v.agent_id \
                    LEFT JOIN (SELECT id FROM cves WHERE kev) k ON k.id = v.cve_id \
                    WHERE v.resolved_at IS NULL AND v.exception_id IS NULL GROUP BY v.agent_id), \
              o AS (SELECT count(*) AS hosts, count(*) FILTER (WHERE h.assessed) AS assessed, \
                    count(*) FILTER (WHERE h.assessed AND COALESCE(f.overdue, 0) = 0) AS compliant, \
                    count(*) FILTER (WHERE h.reboot_required) AS reboot_pending, \
                    count(*) FILTER (WHERE h.criticality IN ('high', 'critical') AND f.unpatched) AS unpatched, \
                    COALESCE(sum(f.open), 0)::bigint AS open, COALESCE(sum(f.kev), 0)::bigint AS kev, \
                    COALESCE(sum(f.critical), 0)::bigint AS critical, COALESCE(sum(f.high), 0)::bigint AS high, \
                    COALESCE(sum(f.medium), 0)::bigint AS medium, COALESCE(sum(f.low), 0)::bigint AS low, \
                    COALESCE(sum(f.overdue), 0)::bigint AS overdue, \
                    COALESCE(sum(f.overdue_critical), 0)::bigint AS overdue_critical, \
                    COALESCE(sum(f.overdue_high), 0)::bigint AS overdue_high, \
                    COALESCE(sum(f.overdue_medium), 0)::bigint AS overdue_medium, \
                    COALESCE(sum(f.overdue_low), 0)::bigint AS overdue_low, \
                    COALESCE(sum(f.age_7), 0)::bigint AS age_7, COALESCE(sum(f.age_30), 0)::bigint AS age_30, \
                    COALESCE(sum(f.age_90), 0)::bigint AS age_90 \
                    FROM h LEFT JOIN found f ON f.agent_id = h.id), \
              r AS (SELECT count(*) FILTER (WHERE v.resolved_at > now() - interval '30 days') AS month, \
                    count(*) FILTER (WHERE v.resolved_at > now() - interval '30 days' AND (v.sla_due_at IS NULL \
                      OR v.exception_id IS NOT NULL OR v.resolved_at <= v.sla_due_at)) AS in_time, \
                    round((avg(extract(epoch FROM v.resolved_at - v.first_detected_at)) / 86400)::numeric, 1)::float8 AS days \
                    FROM vulnerability_assessments v JOIN h ON h.id = v.agent_id \
                    WHERE v.resolved_at > now() - interval '90 days'), \
              t AS (SELECT pt.status FROM patch_job_targets pt JOIN h ON h.id = pt.agent_id \
                    WHERE pt.finished_at > now() - interval '30 days') \
         SELECT \
           o.hosts, o.assessed AS hosts_assessed, o.compliant AS hosts_compliant, \
           round(100.0 * o.compliant / NULLIF(o.assessed, 0), 1)::float8 AS compliance_percent, \
           o.open AS open_findings, \
           (SELECT count(*) FROM vulnerability_assessments v JOIN h ON h.id = v.agent_id \
              WHERE v.resolved_at IS NULL AND v.exception_id IS NOT NULL) AS accepted_findings, \
           o.kev AS kev_open, o.critical AS open_critical, o.high AS open_high, o.medium AS open_medium, o.low AS open_low, \
           o.overdue, o.overdue_critical, o.overdue_high, o.overdue_medium, o.overdue_low, \
           o.age_7 AS age_0_7, o.age_30 - o.age_7 AS age_8_30, o.age_90 - o.age_30 AS age_31_90, \
           o.open - o.age_90 AS age_over_90, \
           o.unpatched AS unpatched_critical_assets, o.reboot_pending, \
           r.month AS remediated_30d, r.in_time AS remediated_within_sla_30d, r.days AS mean_days_to_remediate_90d, \
           (SELECT count(*) FROM t) AS patch_targets_30d, \
           (SELECT count(*) FROM t WHERE status = 'verified') AS patch_targets_succeeded_30d, \
           (SELECT count(*) FROM t WHERE status IN ('failed', 'timed_out', 'verification_failed', 'health_failed', 'plan_failed')) \
              AS patch_targets_failed_30d, \
           (SELECT round(100.0 * count(*) FILTER (WHERE status = 'verified') / NULLIF(count(*) FILTER ( \
              WHERE status IN ('verified', 'failed', 'timed_out', 'verification_failed', 'health_failed', 'plan_failed')), 0), 1)::float8 \
              FROM t) AS patch_success_percent_30d, \
           (SELECT count(DISTINCT j.id) FROM patch_jobs j JOIN patch_job_targets pt ON pt.job_id = j.id \
              JOIN h ON h.id = pt.agent_id \
              WHERE j.status IN ('failed', 'completed_with_failures') \
              AND j.finished_at > now() - interval '30 days') AS patch_jobs_failed_30d \
         FROM o CROSS JOIN r"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
        .fetch_one(pool)
        .await?)
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostCompliance {
    pub id: Uuid,
    pub hostname: String,
    pub os_name: Option<String>,
    pub environment: Option<String>,
    pub criticality: String,
    pub assessed: bool,
    /// Null when the host is not assessed.
    pub compliant: Option<bool>,
    pub open_findings: i64,
    pub overdue: i64,
    pub risk_critical: i64,
    pub risk_high: i64,
    /// Earliest SLA target among overdue findings.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub oldest_overdue_since: Option<OffsetDateTime>,
    pub reboot_required: bool,
}

/// Hosts in scope, least compliant first.
pub async fn hosts(pool: &PgPool, s: &Scope, page: PageRequest) -> DbResult<Page<HostCompliance>> {
    let page = page.clamped();
    let sql = format!(
        "SELECT a.id, a.hostname, os.name AS os_name, a.environment, a.criticality, \
           COALESCE(a.assessment_state = 'ok', false) AS assessed, \
           CASE WHEN COALESCE(a.assessment_state = 'ok', false) \
                THEN count(v.id) FILTER (WHERE v.sla_due_at < now()) = 0 END AS compliant, \
           count(v.id) AS open_findings, \
           count(v.id) FILTER (WHERE v.sla_due_at < now()) AS overdue, \
           count(v.id) FILTER (WHERE v.risk_level = 'critical') AS risk_critical, \
           count(v.id) FILTER (WHERE v.risk_level = 'high') AS risk_high, \
           min(v.sla_due_at) FILTER (WHERE v.sla_due_at < now()) AS oldest_overdue_since, \
           a.reboot_required \
         FROM {HOSTS} \
         LEFT JOIN vulnerability_assessments v ON v.agent_id = a.id AND v.resolved_at IS NULL AND v.exception_id IS NULL \
         WHERE {SCOPE} \
         GROUP BY a.id, os.name \
         ORDER BY overdue DESC, risk_critical DESC, risk_high DESC, lower(a.hostname), a.id \
         LIMIT $5 OFFSET $6"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
        .bind(page.limit)
        .bind(page.offset)
        .fetch_all(pool)
        .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {HOSTS} WHERE {SCOPE}"
    )))
    .bind(s.group_id)
    .bind(s.environment.as_deref())
    .bind(s.os_distro.as_deref())
    .bind(s.host_ids())
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// An open finding past its SLA target.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct SlaViolation {
    pub agent_id: Uuid,
    pub hostname: String,
    pub cve_id: String,
    pub package: String,
    pub risk_level: Option<String>,
    pub risk_score: Option<i16>,
    pub kev: bool,
    pub fix_available: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub first_detected_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub sla_due_at: OffsetDateTime,
}

/// Findings past their SLA target, highest risk and longest overdue first.
pub async fn violations(
    pool: &PgPool,
    s: &Scope,
    page: PageRequest,
) -> DbResult<Page<SlaViolation>> {
    let page = page.clamped();
    let from = format!(
        "FROM vulnerability_assessments v JOIN {HOSTS} ON a.id = v.agent_id JOIN cves c ON c.id = v.cve_id \
         WHERE {SCOPE} AND v.resolved_at IS NULL AND v.exception_id IS NULL AND v.sla_due_at < now()"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT v.agent_id, a.hostname, v.cve_id, v.package, v.risk_level, v.risk_score, c.kev, \
           v.fix_available, v.first_detected_at, v.sla_due_at \
         {from} ORDER BY v.risk_score DESC NULLS LAST, v.sla_due_at, v.id LIMIT $5 OFFSET $6"
    )))
    .bind(s.group_id)
    .bind(s.environment.as_deref())
    .bind(s.os_distro.as_deref())
    .bind(s.host_ids())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {from}")))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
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
pub struct HistoryPoint {
    /// UTC day, `YYYY-MM-DD`.
    pub day: String,
    pub hosts: i64,
    pub hosts_assessed: i64,
    pub hosts_compliant: i64,
    pub compliance_percent: Option<f64>,
    pub open_findings: i64,
    pub overdue_findings: i64,
    pub risk_critical: i64,
    pub risk_high: i64,
    pub kev_findings: i64,
}

/// Daily trend for the last `days` days. Group and environment use the
/// hosts' current membership.
pub async fn history(pool: &PgPool, s: &Scope, days: i32) -> DbResult<Vec<HistoryPoint>> {
    // Revoked hosts keep their history rows, so the scope here does not
    // require an active status.
    let scope = SCOPE.replacen("a.status = 'active'", "TRUE", 1);
    let sql = format!(
        "SELECT d.day::text AS day, count(*) AS hosts, count(*) FILTER (WHERE d.assessed) AS hosts_assessed, \
           count(*) FILTER (WHERE d.compliant) AS hosts_compliant, \
           round(100.0 * count(*) FILTER (WHERE d.compliant) / NULLIF(count(*) FILTER (WHERE d.assessed), 0), 1)::float8 \
             AS compliance_percent, \
           COALESCE(sum(d.open_findings), 0)::bigint AS open_findings, \
           COALESCE(sum(d.overdue_findings), 0)::bigint AS overdue_findings, \
           COALESCE(sum(d.risk_critical), 0)::bigint AS risk_critical, \
           COALESCE(sum(d.risk_high), 0)::bigint AS risk_high, \
           COALESCE(sum(d.kev_findings), 0)::bigint AS kev_findings \
         FROM host_compliance_daily d JOIN {HOSTS} ON a.id = d.agent_id \
         WHERE {scope} AND d.day > (now() AT TIME ZONE 'UTC')::date - $5 \
         GROUP BY d.day ORDER BY d.day"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(s.group_id)
        .bind(s.environment.as_deref())
        .bind(s.os_distro.as_deref())
        .bind(s.host_ids())
        .bind(days)
        .fetch_all(pool)
        .await?)
}

/// Record today's (UTC) compliance for every active host, replacing an
/// earlier snapshot of the same day. Returns the rows written.
pub async fn snapshot(pool: &PgPool) -> DbResult<u64> {
    Ok(sqlx::query(
        "INSERT INTO host_compliance_daily (day, agent_id, compliant, assessed, open_findings, \
           overdue_findings, risk_critical, risk_high, kev_findings, reboot_required) \
         SELECT (now() AT TIME ZONE 'UTC')::date, a.id, \
           COALESCE(a.assessment_state = 'ok', false) \
             AND count(v.id) FILTER (WHERE v.sla_due_at < now()) = 0, \
           COALESCE(a.assessment_state = 'ok', false), \
           count(v.id), count(v.id) FILTER (WHERE v.sla_due_at < now()), \
           count(v.id) FILTER (WHERE v.risk_level = 'critical'), \
           count(v.id) FILTER (WHERE v.risk_level = 'high'), \
           count(v.id) FILTER (WHERE c.kev), a.reboot_required \
         FROM agents a \
         LEFT JOIN vulnerability_assessments v ON v.agent_id = a.id AND v.resolved_at IS NULL AND v.exception_id IS NULL \
         LEFT JOIN cves c ON c.id = v.cve_id \
         WHERE a.status = 'active' \
         GROUP BY a.id \
         ON CONFLICT (day, agent_id) DO UPDATE SET compliant = EXCLUDED.compliant, \
           assessed = EXCLUDED.assessed, open_findings = EXCLUDED.open_findings, \
           overdue_findings = EXCLUDED.overdue_findings, risk_critical = EXCLUDED.risk_critical, \
           risk_high = EXCLUDED.risk_high, kev_findings = EXCLUDED.kev_findings, \
           reboot_required = EXCLUDED.reboot_required, captured_at = now()",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM host_compliance_daily WHERE day < (now() AT TIME ZONE 'UTC')::date - $1::int",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}
