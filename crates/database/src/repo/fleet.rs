//! Fleet-wide views for the dashboard: host states, OS distribution,
//! package trend, and the package and repository catalogues.

use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbResult, Page, PageRequest, like_pattern};

/// Hosts running one distribution.
#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OsCount {
    /// Distribution id (`ubuntu`, `rhel`); null when not reported yet.
    pub distro: Option<String>,
    /// One release name of that distribution, for display.
    pub name: Option<String>,
    pub hosts: i64,
}

/// Counts over active hosts. Each group of host states adds up to `hosts`.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FleetOverview {
    pub hosts: i64,
    /// Update status. `update_error` are hosts whose update check failed.
    pub up_to_date: i64,
    pub needs_updates: i64,
    pub update_error: i64,
    /// No update data received yet.
    pub update_unknown: i64,
    /// Updates available over all hosts, and the hosts and security share.
    pub outdated_packages: i64,
    pub security_updates: i64,
    pub total_packages: i64,
    /// Hosts with at least one open vulnerability finding.
    pub vulnerable_hosts: i64,
    /// SLA status. `warning`: only medium or low risk findings are past
    /// their target. `critical`: a critical or high risk finding is.
    pub compliant: i64,
    pub warning: i64,
    pub critical: i64,
    pub never_assessed: i64,
    /// Newest inventory received from any host.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_inventory_at: Option<OffsetDateTime>,
    #[schema(value_type = Vec<OsCount>)]
    pub os: Json<Vec<OsCount>>,
}

pub async fn overview(pool: &PgPool, allowed: Option<&[Uuid]>) -> DbResult<FleetOverview> {
    Ok(sqlx::query_as(
        "WITH h AS (SELECT a.*, os.distro_id, os.name AS os_name, \
                COALESCE(a.assessment_state = 'ok', false) AS assessed \
              FROM agents a LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
              WHERE a.status = 'active' AND ($1::uuid[] IS NULL OR a.id = ANY($1))), \
              late AS (SELECT v.agent_id, bool_or(v.risk_level IN ('critical', 'high')) AS severe \
              FROM vulnerability_assessments v \
              WHERE v.resolved_at IS NULL AND v.exception_id IS NULL AND v.sla_due_at < now() GROUP BY v.agent_id) \
         SELECT count(*) AS hosts, \
           count(*) FILTER (WHERE updates_state = 'ok' AND update_count = 0) AS up_to_date, \
           count(*) FILTER (WHERE updates_state = 'ok' AND update_count > 0) AS needs_updates, \
           count(*) FILTER (WHERE updates_state <> 'ok') AS update_error, \
           count(*) FILTER (WHERE updates_state IS NULL) AS update_unknown, \
           COALESCE(sum(update_count), 0)::bigint AS outdated_packages, \
           COALESCE(sum(security_update_count), 0)::bigint AS security_updates, \
           COALESCE(sum(package_count), 0)::bigint AS total_packages, \
           count(*) FILTER (WHERE vulnerability_count > 0) AS vulnerable_hosts, \
           count(*) FILTER (WHERE assessed AND late.agent_id IS NULL) AS compliant, \
           count(*) FILTER (WHERE assessed AND late.agent_id IS NOT NULL AND late.severe IS NOT TRUE) AS warning, \
           count(*) FILTER (WHERE assessed AND late.severe) AS critical, \
           count(*) FILTER (WHERE NOT assessed) AS never_assessed, \
           max(last_inventory_at) AS last_inventory_at, \
           COALESCE((SELECT jsonb_agg(jsonb_build_object('distro', d.distro_id, 'name', d.name, 'hosts', d.n) \
                       ORDER BY d.n DESC, d.distro_id) \
              FROM (SELECT distro_id, min(os_name) AS name, count(*) AS n FROM h GROUP BY distro_id) d), '[]') AS os \
         FROM h LEFT JOIN late ON late.agent_id = h.id",
    )
    .bind(allowed)
    .fetch_one(pool)
    .await?)
}

/// Fleet package totals at one hour.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct PackageTrendPoint {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub captured_hour: OffsetDateTime,
    pub hosts: i32,
    pub hosts_reporting: i32,
    pub total_packages: i64,
    pub outdated_packages: i64,
    pub security_updates: i64,
}

/// Record the current hour, replacing an earlier snapshot of the same hour.
pub async fn snapshot_packages(pool: &PgPool) -> DbResult<u64> {
    Ok(sqlx::query(
        "INSERT INTO fleet_package_history \
           (tenant_id, captured_hour, hosts, hosts_reporting, total_packages, outdated_packages, security_updates) \
         SELECT t.id, date_trunc('hour', now(), 'UTC'), count(a.id), \
           count(*) FILTER (WHERE a.updates_state = 'ok'), \
           COALESCE(sum(a.package_count), 0), COALESCE(sum(a.update_count), 0), \
           COALESCE(sum(a.security_update_count), 0) \
         FROM tenants t LEFT JOIN agents a ON a.tenant_id = t.id AND a.status = 'active' GROUP BY t.id \
         ON CONFLICT (tenant_id, captured_hour) DO UPDATE SET hosts = EXCLUDED.hosts, \
           hosts_reporting = EXCLUDED.hosts_reporting, total_packages = EXCLUDED.total_packages, \
           outdated_packages = EXCLUDED.outdated_packages, security_updates = EXCLUDED.security_updates",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Trend for the last `days` days: hourly up to 7 days, and beyond that
/// the last snapshot of each UTC day.
pub async fn package_trend(pool: &PgPool, days: i32) -> DbResult<Vec<PackageTrendPoint>> {
    let bucket = if days <= 7 { "hour" } else { "day" };
    Ok(sqlx::query_as(
        "SELECT DISTINCT ON (date_trunc($2, captured_hour, 'UTC')) captured_hour, hosts, hosts_reporting, \
           total_packages, outdated_packages, security_updates \
         FROM fleet_package_history WHERE captured_hour > now() - make_interval(days => $1) \
         ORDER BY date_trunc($2, captured_hour, 'UTC'), captured_hour DESC",
    )
    .bind(days)
    .bind(bucket)
    .fetch_all(pool)
    .await?)
}

pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM fleet_package_history WHERE captured_hour < now() - make_interval(days => $1::int)",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

/// A package name installed somewhere in the fleet.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FleetPackage {
    pub name: String,
    /// Active hosts with it installed, and distinct installed versions.
    pub hosts: i64,
    pub versions: i64,
    /// Hosts with an update, and with a security update, for it.
    pub outdated_hosts: i64,
    pub security_hosts: i64,
}

#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct PackageFilter {
    /// Case-insensitive match on the package name.
    pub search: Option<String>,
    /// `outdated` (an update is available) or `security`.
    pub status: Option<String>,
    /// `hosts`, `outdated` or `name`. Default: security updates first.
    pub sort: Option<String>,
}

pub async fn packages(
    pool: &PgPool,
    f: &PackageFilter,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<FleetPackage>> {
    #[derive(FromRow)]
    struct Row {
        #[sqlx(flatten)]
        package: FleetPackage,
        total: i64,
    }
    let page = page.clamped();
    let pattern = f
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    // ORDER BY from a fixed allow-list.
    let order = match f.sort.as_deref() {
        Some("hosts") => "hosts DESC, name",
        Some("outdated") => "outdated_hosts DESC, name",
        Some("name") => "name",
        _ => "security_hosts DESC, outdated_hosts DESC, hosts DESC, name",
    };
    let sql = format!(
        "WITH u AS (SELECT u.name, count(DISTINCT u.agent_id) AS outdated_hosts, \
                count(DISTINCT u.agent_id) FILTER (WHERE u.is_security) AS security_hosts \
              FROM package_updates u JOIN agents a ON a.id = u.agent_id AND a.status = 'active' \
              WHERE u.installed_version IS NOT NULL AND ($5::uuid[] IS NULL OR a.id = ANY($5)) \
                AND ($1::text IS NULL OR u.name ILIKE $1) \
              GROUP BY u.name), \
              i AS (SELECT p.name, count(DISTINCT p.agent_id) AS hosts \
              FROM package_inventory p JOIN agents a ON a.id = p.agent_id AND a.status = 'active' \
              WHERE ($1::text IS NULL OR p.name ILIKE $1) AND ($5::uuid[] IS NULL OR a.id = ANY($5)) \
                AND ($2::text IS NULL OR p.name IN (SELECT name FROM u WHERE $2 = 'outdated' OR security_hosts > 0)) \
              GROUP BY p.name), \
              page AS (SELECT i.name, i.hosts, COALESCE(u.outdated_hosts, 0) AS outdated_hosts, \
                COALESCE(u.security_hosts, 0) AS security_hosts, count(*) OVER () AS total \
              FROM i LEFT JOIN u ON u.name = i.name ORDER BY {order} LIMIT $3 OFFSET $4) \
         SELECT page.*, (SELECT count(DISTINCT (p.epoch, p.version, p.release)) FROM package_inventory p \
             JOIN agents a ON a.id = p.agent_id AND a.status = 'active' \
             WHERE p.name = page.name AND ($5::uuid[] IS NULL OR a.id = ANY($5))) AS versions \
         FROM page ORDER BY {order}"
    );
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&pattern)
        .bind(f.status.as_deref())
        .bind(page.limit)
        .bind(page.offset)
        .bind(allowed)
        .fetch_all(pool)
        .await?;
    Ok(Page {
        total: rows.first().map_or(0, |r| r.total),
        items: rows.into_iter().map(|r| r.package).collect(),
        limit: page.limit,
        offset: page.offset,
    })
}

/// One host that has a package installed.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct PackageHost {
    pub agent_id: Uuid,
    pub hostname: String,
    pub os_name: Option<String>,
    pub arch: String,
    pub installed_version: String,
    /// Available update, if any.
    pub available_version: Option<String>,
    pub is_security: bool,
    pub repository: Option<String>,
}

pub async fn package_hosts(
    pool: &PgPool,
    name: &str,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<PackageHost>> {
    let page = page.clamped();
    const FROM: &str = "FROM package_inventory p JOIN agents a ON a.id = p.agent_id AND a.status = 'active' \
        LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
        LEFT JOIN package_updates u ON u.agent_id = p.agent_id AND u.name = p.name AND u.arch = p.arch \
        WHERE p.name = $1 AND ($2::uuid[] IS NULL OR a.id = ANY($2))";
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT p.agent_id, a.hostname, os.name AS os_name, p.arch, \
           CASE WHEN p.epoch > 0 THEN p.epoch || ':' ELSE '' END || p.version \
             || CASE WHEN p.release <> '' THEN '-' || p.release ELSE '' END AS installed_version, \
           u.version AS available_version, COALESCE(u.is_security, false) AS is_security, \
           COALESCE(u.repository, p.repository) AS repository \
         {FROM} ORDER BY COALESCE(u.is_security, false) DESC, u.version IS NULL, lower(a.hostname), p.arch, \
           p.version, p.release LIMIT $3 OFFSET $4"
    )))
    .bind(name)
    .bind(allowed)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) {FROM}")))
        .bind(name)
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

/// A repository configured on one or more hosts (same id, name and URL).
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FleetRepository {
    pub repo_id: String,
    pub name: String,
    pub url: Option<String>,
    pub hosts: i64,
    pub enabled_hosts: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_seen_at: OffsetDateTime,
}

pub async fn repositories(
    pool: &PgPool,
    search: Option<&str>,
    enabled: Option<bool>,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<FleetRepository>> {
    let page = page.clamped();
    let pattern = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    const FROM: &str = "FROM repositories r JOIN agents a ON a.id = r.agent_id AND a.status = 'active' \
        WHERE ($1::text IS NULL OR r.repo_id ILIKE $1 OR r.name ILIKE $1 OR r.url ILIKE $1) \
          AND ($3::uuid[] IS NULL OR a.id = ANY($3)) \
        GROUP BY r.repo_id, r.name, r.url \
        HAVING $2::bool IS NULL OR bool_or(r.enabled) = $2";
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.repo_id, r.name, r.url, count(*) AS hosts, \
           count(*) FILTER (WHERE r.enabled) AS enabled_hosts, max(r.last_seen_at) AS last_seen_at \
         {FROM} ORDER BY enabled_hosts DESC, hosts DESC, r.repo_id, r.name, r.url LIMIT $4 OFFSET $5"
    )))
    .bind(&pattern)
    .bind(enabled)
    .bind(allowed)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM (SELECT 1 {FROM}) x"
    )))
    .bind(&pattern)
    .bind(enabled)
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
