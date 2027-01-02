use invoker_agent_protocol::Instance;
use serde::Serialize;
use sqlx::{FromRow, PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::identity::health_sql;
use super::maintenance::HOST_UNTIL;
use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

/// Installed module stream that no longer receives security fixes.
#[derive(Clone, Debug, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct RetiredModule {
    /// `name:stream`.
    pub module: String,
    /// Retirement date (`YYYY-MM-DD`).
    pub retired_on: String,
}

/// Host as shown in lists. `online` is derived from `last_seen_at`.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Host {
    pub id: Uuid,
    pub hostname: String,
    pub fqdn: Option<String>,
    /// Addresses the agent reported.
    pub ip_addresses: Vec<String>,
    pub status: String,
    pub online: bool,
    pub agent_version: String,
    pub os_distro: Option<String>,
    pub os_version: Option<String>,
    pub os_name: Option<String>,
    pub kernel_version: Option<String>,
    pub architecture: Option<String>,
    pub package_manager: Option<String>,
    /// In maintenance until then.
    #[serde(with = "time::serde::rfc3339::option")]
    pub maintenance_until: Option<OffsetDateTime>,
    pub reboot_required: bool,
    /// Running services that still use files an update replaced; null when
    /// the agent did not check.
    pub services_to_restart: Option<i64>,
    pub package_count: i32,
    pub update_count: i32,
    pub security_update_count: i32,
    /// `ok`, `unavailable`, `error`, or null before the agent reports updates.
    pub updates_state: Option<String>,
    /// When repository metadata was last refreshed on the host.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updates_refreshed_at: Option<OffsetDateTime>,
    pub updates_error: Option<String>,
    /// Open findings (host, CVE, package) without accepted ones.
    pub vulnerability_count: i32,
    pub accepted_count: i32,
    pub cve_count: i32,
    /// `ok`, `unsupported`, `no_data`, `error`, or null before the first run.
    pub assessment_state: Option<String>,
    pub assessment_detail: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub assessed_at: Option<OffsetDateTime>,
    /// Business criticality: `low`, `medium`, `high`, `critical`.
    pub criticality: String,
    /// Internet-facing; null when unknown.
    pub internet_exposed: Option<bool>,
    /// Highest platform risk among open findings, and counts by level.
    pub max_risk_score: i16,
    pub risk_critical_count: i32,
    pub risk_high_count: i32,
    /// Open findings past their SLA target.
    pub sla_overdue_count: i32,
    /// Deployment environment (`production`, ...); null when not set.
    pub environment: Option<String>,
    /// Vendor support of the OS release: `supported`, `ending_soon` (within
    /// 180 days), `ended`, or null when the release is not listed.
    pub os_support: Option<String>,
    /// Last day of regular security updates (`YYYY-MM-DD`).
    pub os_support_ends: Option<String>,
    /// Paid extension of support, if the vendor offers one, and its last day.
    /// Whether the host is subscribed is not known.
    pub os_extended_program: Option<String>,
    pub os_extended_ends: Option<String>,
    /// Installed module streams past their retirement date.
    #[schema(value_type = Vec<RetiredModule>)]
    pub retired_modules: sqlx::types::Json<Vec<RetiredModule>>,
    /// Whether it is certain which machine this is: `ok`, `conflict` (another
    /// one uses its certificate), `warning` (it shares its machine-id, VM UUID
    /// or name with another host), `unknown` (agent before 0.11), or null when
    /// revoked.
    pub identity_health: Option<String>,
    /// Groups the host belongs to (ids and names in the same order).
    pub group_ids: Vec<Uuid>,
    pub group_names: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub enrolled_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_inventory_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostDetail {
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub host: Host,
    pub machine_id: String,
    #[schema(value_type = Object)]
    pub facts: serde_json::Value,
    #[schema(value_type = Object)]
    pub health: serde_json::Value,
}

const HOST_SELECT: &str = "SELECT a.id, a.hostname, a.fqdn, \
    ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(a.facts->'ip_addresses') = 'array' \
          THEN a.facts->'ip_addresses' ELSE '[]' END)) AS ip_addresses, a.status, \
    COALESCE(a.status = 'active' AND a.last_seen_at > now() - make_interval(secs => $1), false) AS online, \
    a.agent_version, os.distro_id AS os_distro, os.version_id AS os_version, os.name AS os_name, \
    a.kernel_version, a.architecture, a.package_manager, a.reboot_required, a.package_count, a.update_count, a.security_update_count, a.updates_state, a.updates_refreshed_at, a.updates_error, \
    a.vulnerability_count, a.accepted_count, a.cve_count, a.assessment_state, a.assessment_detail, a.assessed_at, \
    a.criticality, a.internet_exposed, a.max_risk_score, a.risk_critical_count, a.risk_high_count, \
    a.sla_overdue_count, a.environment, \
    (SELECT count(*) FILTER (WHERE cardinality(s.outdated_files) > 0) FROM host_services s \
     WHERE s.agent_id = a.id HAVING count(s.outdated_files) > 0) AS services_to_restart, \
    (SELECT s.state FROM host_os_support s WHERE s.agent_id = a.id) AS os_support, \
    (SELECT s.support_ends::text FROM host_os_support s WHERE s.agent_id = a.id) AS os_support_ends, \
    (SELECT s.extended_program FROM host_os_support s WHERE s.agent_id = a.id) AS os_extended_program, \
    (SELECT s.extended_ends::text FROM host_os_support s WHERE s.agent_id = a.id) AS os_extended_ends, \
    COALESCE((SELECT jsonb_agg(jsonb_build_object('module', r.module, 'retired_on', r.retired_on) ORDER BY r.module) \
              FROM host_retired_modules r WHERE r.agent_id = a.id), '[]') AS retired_modules, \
    ARRAY(SELECT g.id FROM host_group_members m JOIN host_groups g ON g.id = m.group_id \
          WHERE m.agent_id = a.id ORDER BY lower(g.name)) AS group_ids, \
    ARRAY(SELECT g.name FROM host_group_members m JOIN host_groups g ON g.id = m.group_id \
          WHERE m.agent_id = a.id ORDER BY lower(g.name)) AS group_names, \
    a.enrolled_at, a.last_seen_at, a.last_inventory_at";

#[derive(Clone, Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct HostFilter {
    /// Case-insensitive match on hostname, FQDN or IP address.
    pub search: Option<String>,
    /// `online`, `offline`, `revoked`, or `failed_service` for active hosts
    /// with a failed systemd service.
    pub state: Option<String>,
    pub os_distro: Option<String>,
    pub reboot_required: Option<bool>,
    /// Only hosts with at least one security update.
    pub security_updates: Option<bool>,
    /// Only hosts with at least one open vulnerability finding.
    pub vulnerable: Option<bool>,
    /// Only hosts whose OS release or an installed module stream is past the
    /// end of vendor support.
    pub end_of_life: Option<bool>,
    /// Only hosts in this group.
    pub group_id: Option<Uuid>,
    /// Only hosts in this environment.
    pub environment: Option<String>,
    /// `current` (no update available), `pending` or `problem` (the last
    /// update check failed).
    pub updates: Option<String>,
    /// Only hosts with (or without) an identity conflict or warning.
    pub identity_problem: Option<bool>,
    /// One of [`HOST_SORTS`]; `hostname` by default.
    pub sort: Option<String>,
}

/// Sort keys of the host list. Counts and risk list the highest first.
pub const HOST_SORTS: &[&str] = &[
    "hostname",
    "risk",
    "os",
    "agent_version",
    "updates",
    "security",
    "last_seen",
    "last_inventory",
];

pub async fn list(
    pool: &PgPool,
    f: &HostFilter,
    page: PageRequest,
    offline_after_secs: i64,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<Host>> {
    let page = page.clamped();
    let pattern = f
        .search
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| like_pattern(s.trim()));
    let secs = offline_after_secs as f64;
    const WHERE: &str = " FROM agents a LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
        WHERE ($2::text IS NULL OR a.hostname ILIKE $2 OR a.fqdn ILIKE $2 \
             OR a.facts->>'ip_addresses' ILIKE $2) \
        AND ($3::text IS NULL \
             OR ($3 = 'revoked' AND a.status = 'revoked') \
             OR ($3 = 'failed_service' AND a.status = 'active' \
                 AND EXISTS (SELECT 1 FROM host_services v WHERE v.agent_id = a.id AND v.state = 'failed')) \
             OR ($3 = 'online' AND a.status = 'active' AND a.last_seen_at > now() - make_interval(secs => $1)) \
             OR ($3 = 'offline' AND a.status = 'active' AND (a.last_seen_at IS NULL OR a.last_seen_at <= now() - make_interval(secs => $1)))) \
        AND ($4::text IS NULL OR os.distro_id = $4) \
        AND ($5::bool IS NULL OR a.reboot_required = $5) \
        AND ($6::bool IS NULL OR (a.security_update_count > 0) = $6) \
        AND ($7::bool IS NULL OR (a.vulnerability_count > 0) = $7) \
        AND ($8::uuid IS NULL OR EXISTS (SELECT 1 FROM host_group_members m WHERE m.agent_id = a.id AND m.group_id = $8)) \
        AND ($9::text IS NULL OR a.environment = $9) \
        AND ($10::bool IS NULL OR (EXISTS (SELECT 1 FROM host_os_support s WHERE s.agent_id = a.id AND s.state = 'ended') \
              OR EXISTS (SELECT 1 FROM host_retired_modules r WHERE r.agent_id = a.id)) = $10) \
        AND ($11::text IS NULL \
             OR ($11 = 'current' AND a.updates_state = 'ok' AND a.update_count = 0) \
             OR ($11 = 'pending' AND a.updates_state = 'ok' AND a.update_count > 0) \
             OR ($11 = 'problem' AND a.updates_state <> 'ok')) \
        AND ($12::uuid[] IS NULL OR a.id = ANY($12))";
    let identity = health_sql();
    // Costs a look at other hosts, so only when it is asked for.
    let problem = match f.identity_problem {
        Some(true) => format!(" AND {identity} IN ('conflict', 'warning')"),
        Some(false) => format!(" AND COALESCE({identity}, '') NOT IN ('conflict', 'warning')"),
        None => String::new(),
    };
    // ORDER BY from a fixed allow-list.
    let order = match f.sort.as_deref() {
        Some("risk") => {
            "a.max_risk_score DESC, a.risk_critical_count DESC, lower(a.hostname), a.id"
        }
        Some("os") => "os.name NULLS LAST, lower(a.hostname), a.id",
        Some("agent_version") => "a.agent_version, lower(a.hostname), a.id",
        Some("updates") => "a.update_count DESC, lower(a.hostname), a.id",
        Some("security") => "a.security_update_count DESC, lower(a.hostname), a.id",
        Some("last_seen") => "a.last_seen_at DESC NULLS LAST, a.id",
        Some("last_inventory") => "a.last_inventory_at DESC NULLS LAST, a.id",
        _ => "lower(a.hostname), a.id",
    };
    let items = sqlx::query_as::<_, Host>(sqlx::AssertSqlSafe(format!(
        "{HOST_SELECT}, {HOST_UNTIL} AS maintenance_until, {identity} AS identity_health{WHERE}{problem} \
         ORDER BY {order} LIMIT $13 OFFSET $14"
    )))
    .bind(secs)
    .bind(&pattern)
    .bind(f.state.as_deref())
    .bind(f.os_distro.as_deref())
    .bind(f.reboot_required)
    .bind(f.security_updates)
    .bind(f.vulnerable)
    .bind(f.group_id)
    .bind(f.environment.as_deref())
    .bind(f.end_of_life)
    .bind(f.updates.as_deref())
    .bind(allowed)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*){WHERE}{problem}"
    )))
    .bind(secs)
    .bind(&pattern)
    .bind(f.state.as_deref())
    .bind(f.os_distro.as_deref())
    .bind(f.reboot_required)
    .bind(f.security_updates)
    .bind(f.vulnerable)
    .bind(f.group_id)
    .bind(f.environment.as_deref())
    .bind(f.end_of_life)
    .bind(f.updates.as_deref())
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

pub async fn get(pool: &PgPool, id: Uuid, offline_after_secs: i64) -> DbResult<HostDetail> {
    sqlx::query_as::<_, HostDetail>(sqlx::AssertSqlSafe(format!(
        "{HOST_SELECT}, {HOST_UNTIL} AS maintenance_until, {identity} AS identity_health, a.machine_id, a.facts, a.health \
         FROM agents a LEFT JOIN operating_systems os ON os.id = a.operating_system_id WHERE a.id = $2",
        identity = health_sql()
    )))
    .bind(offline_after_secs as f64)
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)
}

/// What a machine says about itself when it enrolls.
#[derive(Clone, Copy, Debug)]
pub struct Enrolling<'a> {
    pub machine_id: &'a str,
    pub hostname: &'a str,
    pub agent_version: &'a str,
    pub vm_uuid: Option<Uuid>,
    pub token_id: Uuid,
}

/// Add a host. Always a new one, whatever it shares with another: which host a
/// machine is, only its key or a token for that host can show.
pub async fn insert_enrolled(
    tx: &mut Transaction<'_, Postgres>,
    e: &Enrolling<'_>,
) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, enrolled_with, vm_uuid) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(e.machine_id)
    .bind(e.hostname)
    .bind(e.agent_version)
    .bind(e.token_id)
    .bind(e.vm_uuid)
    .fetch_one(&mut **tx)
    .await
    .map_err(DbError::classify)
}

/// Continue a host with its history, after the caller checked that it may.
/// Its earlier certificates stop working.
pub async fn continue_enrolled(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    e: &Enrolling<'_>,
) -> DbResult<()> {
    let res = sqlx::query(
        "UPDATE agents SET machine_id = $2, hostname = $3, agent_version = $4, enrolled_with = $5, \
           vm_uuid = COALESCE($6, vm_uuid), status = 'active', revoked_at = NULL, enrolled_at = now(), \
           updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(e.machine_id)
    .bind(e.hostname)
    .bind(e.agent_version)
    .bind(e.token_id)
    .bind(e.vm_uuid)
    .execute(&mut **tx)
    .await
    .map_err(DbError::classify)?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    revoke_certificates(&mut **tx, id, "re-enrolled").await?;
    Ok(())
}

pub struct NewCertificate<'a> {
    pub serial_hex: &'a str,
    pub fingerprint_sha256: &'a str,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

pub async fn insert_certificate(
    db: impl PgExecutor<'_>,
    agent_id: Uuid,
    c: &NewCertificate<'_>,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO agent_certificates (serial, agent_id, fingerprint_sha256, not_before, not_after) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(c.serial_hex.trim_start_matches("00"))
    .bind(agent_id)
    .bind(c.fingerprint_sha256)
    .bind(c.not_before)
    .bind(c.not_after)
    .execute(db)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Revoke all live certificates of an agent.
pub async fn revoke_certificates(
    db: impl PgExecutor<'_>,
    agent_id: Uuid,
    reason: &str,
) -> DbResult<u64> {
    Ok(sqlx::query(
        "UPDATE agent_certificates SET revoked_at = now(), revocation_reason = $2 \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(agent_id)
    .bind(reason)
    .execute(db)
    .await?
    .rows_affected())
}

/// Once an agent authenticates with a renewed certificate, revoke the
/// certificates issued before it. Until then the old one stays valid, so an
/// agent that failed to save its new certificate is never locked out.
pub async fn supersede_older_certificates(
    db: impl PgExecutor<'_>,
    agent_id: Uuid,
    current_serial: &str,
) -> DbResult<u64> {
    Ok(sqlx::query(
        "UPDATE agent_certificates o SET revoked_at = now(), revocation_reason = 'superseded' \
         FROM agent_certificates cur \
         WHERE cur.serial = $2 AND cur.agent_id = $1 AND o.agent_id = $1 \
           AND o.serial <> cur.serial AND o.revoked_at IS NULL AND o.created_at <= cur.created_at",
    )
    .bind(agent_id)
    .bind(current_serial)
    .execute(db)
    .await?
    .rows_affected())
}

/// The customer of an active agent with this certificate; `None` if the
/// certificate must be refused. And whether the system that sends the request
/// is known to hold the identity: if not, ask [`super::identity::admit`].
pub async fn authenticate_certificate(
    db: impl PgExecutor<'_>,
    agent_id: Uuid,
    serial_hex: &str,
    instance: Option<&Instance>,
) -> DbResult<Option<(Uuid, bool)>> {
    // The name counts only where the system has no UUID, see `name_key` there.
    Ok(sqlx::query_as(
        "SELECT a.tenant_id, EXISTS (SELECT 1 FROM agent_instances n WHERE n.agent_id = a.id AND n.state = 'current' \
             AND n.boot_id = $3 AND n.machine_id = $4 AND n.name_key = $5) \
         FROM agent_certificates c JOIN agents a ON a.id = c.agent_id \
         WHERE c.serial = $2 AND c.agent_id = $1 AND c.revoked_at IS NULL \
           AND c.not_after > now() AND a.status = 'active'",
    )
    .bind(agent_id)
    .bind(serial_hex)
    .bind(instance.map(|i| i.boot_id))
    .bind(instance.map(|i| i.machine_id.as_str()))
    .bind(instance.map(super::identity::name_key))
    .fetch_optional(db)
    .await?)
}

pub async fn revoke_agent(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> DbResult<u64> {
    let res = sqlx::query(
        "UPDATE agents SET status = 'revoked', revoked_at = now(), updated_at = now() \
         WHERE id = $1 AND status = 'active'",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    revoke_certificates(&mut **tx, id, "agent revoked").await
}

pub async fn record_heartbeat(
    db: impl PgExecutor<'_>,
    id: Uuid,
    agent_version: &str,
    reboot_required: bool,
    health: &serde_json::Value,
    runs_checks: bool,
    reads_logs: bool,
) -> DbResult<bool> {
    // Returns whether the server wants a fresh inventory (none received yet).
    let row: Option<bool> = sqlx::query_scalar(
        "UPDATE agents SET last_seen_at = now(), agent_version = $2, reboot_required = $3, health = $4, \
           runs_checks = $5, reads_logs = $6 \
         WHERE id = $1 AND status = 'active' RETURNING last_inventory_at IS NULL",
    )
    .bind(id)
    .bind(agent_version)
    .bind(reboot_required)
    .bind(health)
    .bind(runs_checks)
    .bind(reads_logs)
    .fetch_optional(db)
    .await?;
    row.ok_or(DbError::NotFound)
}

/// Writes only when something changed: the lock on the row would hold up the
/// reports of all other hosts with the same system.
pub async fn upsert_os(
    db: impl PgExecutor<'_>,
    distro_id: &str,
    version_id: &str,
    name: &str,
    family: &str,
    codename: Option<&str>,
) -> DbResult<i32> {
    Ok(sqlx::query_scalar(
        "WITH known AS (SELECT id FROM operating_systems WHERE distro_id = $1 AND version_id = $2 \
             AND name = $3 AND codename IS NOT DISTINCT FROM $5), \
           stored AS (INSERT INTO operating_systems (distro_id, version_id, name, family, codename) \
             SELECT $1, $2, $3, $4, $5 WHERE NOT EXISTS (SELECT 1 FROM known) \
             ON CONFLICT (tenant_id, distro_id, version_id) DO UPDATE SET name = EXCLUDED.name, codename = EXCLUDED.codename \
             RETURNING id) \
         SELECT id FROM known UNION ALL SELECT id FROM stored",
    )
    .bind(distro_id)
    .bind(version_id)
    .bind(name)
    .bind(family)
    .bind(codename)
    .fetch_one(db)
    .await?)
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct FleetSummary {
    pub total: i64,
    pub online: i64,
    pub offline: i64,
    pub revoked: i64,
    pub reboot_required: i64,
    /// Active hosts with at least one security update available.
    pub with_security_updates: i64,
    /// Security updates available across active hosts.
    pub security_updates: i64,
    /// Active hosts whose repository metadata is older than 7 days or missing.
    pub stale_update_data: i64,
    /// Active hosts whose OS release or a module stream is past the end of
    /// vendor support.
    pub end_of_life: i64,
    /// Active hosts whose OS support ends within 180 days.
    pub support_ending_soon: i64,
}

/// Counts over the hosts in `allowed`, or all hosts.
pub async fn summary(
    pool: &PgPool,
    offline_after_secs: i64,
    allowed: Option<&[Uuid]>,
) -> DbResult<FleetSummary> {
    Ok(sqlx::query_as::<_, FleetSummary>(
        "SELECT count(*) AS total, \
           count(*) FILTER (WHERE status = 'active' AND last_seen_at > now() - make_interval(secs => $1)) AS online, \
           count(*) FILTER (WHERE status = 'active' AND (last_seen_at IS NULL OR last_seen_at <= now() - make_interval(secs => $1))) AS offline, \
           count(*) FILTER (WHERE status = 'revoked') AS revoked, \
           count(*) FILTER (WHERE status = 'active' AND reboot_required) AS reboot_required, \
           count(*) FILTER (WHERE status = 'active' AND security_update_count > 0) AS with_security_updates, \
           COALESCE(sum(security_update_count) FILTER (WHERE status = 'active'), 0)::bigint AS security_updates, \
           count(*) FILTER (WHERE status = 'active' AND last_inventory_at IS NOT NULL AND \
             (updates_state IS DISTINCT FROM 'ok' OR updates_refreshed_at IS NULL \
              OR updates_refreshed_at < now() - interval '7 days')) AS stale_update_data, \
           count(*) FILTER (WHERE status = 'active' AND (EXISTS (SELECT 1 FROM host_os_support s WHERE s.agent_id = a.id AND s.state = 'ended') \
              OR EXISTS (SELECT 1 FROM host_retired_modules r WHERE r.agent_id = a.id))) AS end_of_life, \
           count(*) FILTER (WHERE status = 'active' AND EXISTS (SELECT 1 FROM host_os_support s \
             WHERE s.agent_id = a.id AND s.state = 'ending_soon')) AS support_ending_soon \
         FROM agents a WHERE $2::uuid[] IS NULL OR a.id = ANY($2)",
    )
    .bind(offline_after_secs as f64)
    .bind(allowed)
    .fetch_one(pool)
    .await?)
}
