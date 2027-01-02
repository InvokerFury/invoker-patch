//! Package inventory ingest and queries.

use std::collections::BTreeMap;

use invoker_agent_protocol::{InventoryReport, Service};
use invoker_package_inventory::{InventoryChange, Package, diff};
use serde::Serialize;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::repo::agents;
use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOutcome {
    /// Inventory hash matched the stored one; packages were not rewritten.
    pub unchanged: bool,
    pub changes: usize,
    pub packages: usize,
}

#[derive(FromRow)]
struct PkgRow {
    name: String,
    arch: String,
    epoch: i32,
    version: String,
    release: String,
    repository: Option<String>,
    source_name: Option<String>,
    source_version: Option<String>,
    module: Option<String>,
    installed_at: Option<OffsetDateTime>,
}

impl From<PkgRow> for Package {
    fn from(r: PkgRow) -> Self {
        Package {
            name: r.name,
            epoch: u32::try_from(r.epoch).ok().filter(|e| *e > 0),
            version: r.version,
            release: r.release,
            arch: r.arch,
            repository: r.repository,
            installed_at: r.installed_at.map(|t| t.unix_timestamp()),
            source_name: r.source_name,
            source_version: r.source_version,
            module: r.module,
        }
    }
}

/// Store an inventory report. Facts are always refreshed; packages are
/// rewritten only when the inventory hash changed, and a change history is
/// recorded (except for the very first inventory, which is the baseline).
pub async fn apply_report(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    report: &InventoryReport,
    from: Option<&invoker_agent_protocol::Instance>,
) -> DbResult<IngestOutcome> {
    let prev_hash: Option<Option<String>> = sqlx::query_scalar(
        "SELECT inventory_hash FROM agents WHERE id = $1 AND status = 'active' FOR UPDATE",
    )
    .bind(agent_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(prev_hash) = prev_hash else {
        return Err(DbError::NotFound);
    };

    let f = &report.facts;
    let os_id = if f.os.id.is_empty() {
        None
    } else {
        let name = if f.os.pretty_name.is_empty() {
            &f.os.name
        } else {
            &f.os.pretty_name
        };
        Some(
            agents::upsert_os(
                &mut **tx,
                &f.os.id,
                &f.os.version_id,
                name,
                report.format.as_str(),
                f.os.codename.as_deref(),
            )
            .await?,
        )
    };
    super::identity::observe(tx, agent_id, f, from).await?;
    let facts_json = serde_json::to_value(f).map_err(|e| DbError::Constraint(e.to_string()))?;
    sqlx::query(
        "UPDATE agents SET hostname = $2, fqdn = $3, operating_system_id = $4, kernel_version = $5, \
         architecture = $6, package_manager = $7, reboot_required = $8, facts = $9, \
         last_inventory_at = now(), last_seen_at = now(), updated_at = now(), \
         assessment_requested_at = CASE WHEN kernel_version IS DISTINCT FROM $5 \
           OR operating_system_id IS DISTINCT FROM $4 THEN now() ELSE assessment_requested_at END \
         WHERE id = $1",
    )
    .bind(agent_id)
    .bind(&f.hostname)
    .bind(f.fqdn.as_deref())
    .bind(os_id)
    .bind(&f.kernel_version)
    .bind(&f.architecture)
    .bind(f.package_manager.map(|p| p.as_str()))
    .bind(f.reboot_required)
    .bind(&facts_json)
    .execute(&mut **tx)
    .await?;

    if let Some(st) = &report.update_status {
        sqlx::query(
            "UPDATE agents SET updates_state = $2, updates_refreshed_at = $3, updates_error = $4 WHERE id = $1",
        )
        .bind(agent_id)
        .bind(&st.state)
        .bind(st.metadata_refreshed_at.and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok()))
        .bind(st.error.as_deref())
        .execute(&mut **tx)
        .await?;
    }

    if let Some(services) = &report.services {
        replace_services(tx, agent_id, services).await?;
    }
    super::docker::replace(tx, agent_id, report.docker.as_ref()).await?;
    super::benchmarks::set_scanner(tx, agent_id, report.scanner.as_ref()).await?;
    sqlx::query(
        "UPDATE agents SET restarts_services = $2, checks_health = $3, runs_steps = $4, repairs_host = $5 \
         WHERE id = $1 AND (restarts_services, checks_health, runs_steps, repairs_host) <> ($2, $3, $4, $5)",
    )
    .bind(agent_id)
    .bind(report.restarts_services)
    .bind(report.checks_health)
    .bind(report.runs_steps)
    .bind(report.repairs_host)
    .execute(&mut **tx)
    .await?;

    if prev_hash.as_deref() == Some(report.inventory_hash.as_str()) {
        return Ok(IngestOutcome {
            unchanged: true,
            changes: 0,
            packages: report.packages.len(),
        });
    }

    // De-duplicate on the primary key so the batch upsert never touches a row twice.
    let mut uniq: BTreeMap<(String, String, i32, String, String), &Package> = BTreeMap::new();
    for p in &report.packages {
        let epoch = i32::try_from(p.epoch.unwrap_or(0)).unwrap_or(i32::MAX);
        uniq.insert(
            (
                p.name.clone(),
                p.arch.clone(),
                epoch,
                p.version.clone(),
                p.release.clone(),
            ),
            p,
        );
    }
    let new: Vec<Package> = uniq.values().map(|p| (*p).clone()).collect();

    let mut changes = Vec::new();
    if prev_hash.is_some() {
        let old: Vec<Package> = sqlx::query_as::<_, PkgRow>(
            "SELECT name, arch, epoch, version, release, repository, source_name, source_version, \
               module, installed_at FROM package_inventory WHERE agent_id = $1",
        )
        .bind(agent_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(Package::from)
        .collect();
        changes = diff(report.format, &old, &new);
    }

    let mut names = Vec::with_capacity(new.len());
    let mut arches = Vec::with_capacity(new.len());
    let mut epochs = Vec::with_capacity(new.len());
    let mut versions = Vec::with_capacity(new.len());
    let mut releases = Vec::with_capacity(new.len());
    let mut repos = Vec::with_capacity(new.len());
    let mut sources = Vec::with_capacity(new.len());
    let mut source_versions = Vec::with_capacity(new.len());
    let mut modules = Vec::with_capacity(new.len());
    let mut installed = Vec::with_capacity(new.len());
    for ((name, arch, epoch, version, release), p) in &uniq {
        names.push(name.as_str());
        arches.push(arch.as_str());
        epochs.push(*epoch);
        versions.push(version.as_str());
        releases.push(release.as_str());
        repos.push(p.repository.as_deref());
        sources.push(p.source_name.as_deref());
        source_versions.push(p.source_version.as_deref());
        modules.push(p.module.as_deref());
        installed.push(
            p.installed_at
                .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok()),
        );
    }

    sqlx::query(
        "DELETE FROM package_inventory pi WHERE pi.agent_id = $1 AND NOT EXISTS ( \
           SELECT 1 FROM unnest($2::text[], $3::text[], $4::int[], $5::text[], $6::text[]) \
             AS n(name, arch, epoch, version, release) \
           WHERE n.name = pi.name AND n.arch = pi.arch AND n.epoch = pi.epoch \
             AND n.version = pi.version AND n.release = pi.release)",
    )
    .bind(agent_id)
    .bind(&names)
    .bind(&arches)
    .bind(&epochs)
    .bind(&versions)
    .bind(&releases)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO package_inventory (agent_id, name, arch, epoch, version, release, repository, source_name, \
           installed_at, source_version, module) \
         SELECT $1, * FROM unnest($2::text[], $3::text[], $4::int[], $5::text[], $6::text[], $7::text[], $8::text[], \
           $9::timestamptz[], $10::text[], $11::text[]) \
         ON CONFLICT (agent_id, name, arch, epoch, version, release) DO UPDATE SET \
           repository = EXCLUDED.repository, source_name = EXCLUDED.source_name, installed_at = EXCLUDED.installed_at, \
           source_version = EXCLUDED.source_version, module = EXCLUDED.module",
    )
    .bind(agent_id)
    .bind(&names)
    .bind(&arches)
    .bind(&epochs)
    .bind(&versions)
    .bind(&releases)
    .bind(&repos)
    .bind(&sources)
    .bind(&installed)
    .bind(&source_versions)
    .bind(&modules)
    .execute(&mut **tx)
    .await
    .map_err(DbError::classify)?;

    if !changes.is_empty() {
        let fmt = report.format;
        let mut kinds = Vec::new();
        let mut cnames = Vec::new();
        let mut carch = Vec::new();
        let mut from = Vec::new();
        let mut to = Vec::new();
        for c in &changes {
            let (kind, n, a, f, t) = match c {
                InventoryChange::Added { package } => (
                    "added",
                    &package.name,
                    &package.arch,
                    None,
                    Some(package.evr(fmt)),
                ),
                InventoryChange::Removed { package } => (
                    "removed",
                    &package.name,
                    &package.arch,
                    Some(package.evr(fmt)),
                    None,
                ),
                InventoryChange::Upgraded { from, to } => (
                    "upgraded",
                    &to.name,
                    &to.arch,
                    Some(from.evr(fmt)),
                    Some(to.evr(fmt)),
                ),
                InventoryChange::Downgraded { from, to } => (
                    "downgraded",
                    &to.name,
                    &to.arch,
                    Some(from.evr(fmt)),
                    Some(to.evr(fmt)),
                ),
                InventoryChange::Reinstalled { from, to } => (
                    "reinstalled",
                    &to.name,
                    &to.arch,
                    Some(from.evr(fmt)),
                    Some(to.evr(fmt)),
                ),
            };
            kinds.push(kind);
            cnames.push(n.as_str());
            carch.push(a.as_str());
            from.push(f);
            to.push(t);
        }
        sqlx::query(
            "INSERT INTO package_inventory_history (agent_id, change, name, arch, from_evr, to_evr) \
             SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])",
        )
        .bind(agent_id)
        .bind(&kinds)
        .bind(&cnames)
        .bind(&carch)
        .bind(&from)
        .bind(&to)
        .execute(&mut **tx)
        .await?;
    }

    sqlx::query("DELETE FROM repositories WHERE agent_id = $1")
        .bind(agent_id)
        .execute(&mut **tx)
        .await?;
    if !report.repositories.is_empty() {
        let ids: Vec<&str> = report.repositories.iter().map(|r| r.id.as_str()).collect();
        let rnames: Vec<&str> = report
            .repositories
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        let enabled: Vec<bool> = report.repositories.iter().map(|r| r.enabled).collect();
        let urls: Vec<Option<&str>> = report
            .repositories
            .iter()
            .map(|r| r.url.as_deref())
            .collect();
        sqlx::query(
            "INSERT INTO repositories (agent_id, repo_id, name, enabled, url) \
             SELECT DISTINCT ON (r.id) $1, r.id, r.name, r.enabled, r.url \
             FROM unnest($2::text[], $3::text[], $4::bool[], $5::text[]) AS r(id, name, enabled, url)",
        )
        .bind(agent_id)
        .bind(&ids)
        .bind(&rnames)
        .bind(&enabled)
        .bind(&urls)
        .execute(&mut **tx)
        .await?;
    }

    if report.update_status.is_some() {
        replace_updates(tx, agent_id, report).await?;
    }

    sqlx::query(
        "UPDATE agents SET inventory_hash = $2, package_count = $3, \
         assessment_requested_at = now() WHERE id = $1",
    )
    .bind(agent_id)
    .bind(&report.inventory_hash)
    .bind(i32::try_from(new.len()).unwrap_or(i32::MAX))
    .execute(&mut **tx)
    .await?;

    Ok(IngestOutcome {
        unchanged: false,
        changes: changes.len(),
        packages: new.len(),
    })
}

/// Replace a host's available updates, keeping `first_seen_at` for updates
/// that are still offered, and record referenced vendor advisories.
async fn replace_updates(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    report: &InventoryReport,
) -> DbResult<()> {
    let mut uniq: BTreeMap<(&str, &str), &invoker_agent_protocol::AvailableUpdate> =
        BTreeMap::new();
    for u in &report.updates {
        uniq.insert((u.name.as_str(), u.arch.as_str()), u);
    }
    let names: Vec<&str> = uniq.keys().map(|k| k.0).collect();
    let arches: Vec<&str> = uniq.keys().map(|k| k.1).collect();
    let versions: Vec<&str> = uniq.values().map(|u| u.version.as_str()).collect();
    let installed: Vec<Option<&str>> = uniq.values().map(|u| u.installed.as_deref()).collect();
    let repos: Vec<Option<&str>> = uniq.values().map(|u| u.repository.as_deref()).collect();
    let security: Vec<bool> = uniq.values().map(|u| u.security).collect();
    // Postgres has no ragged arrays; pass advisory ids as one comma-joined
    // string per row (ids never contain commas: validated text, vendor format).
    let advisories: Vec<String> = uniq
        .values()
        .map(|u| {
            u.advisories
                .iter()
                .map(|a| a.id.replace(',', ""))
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect();

    sqlx::query(
        "DELETE FROM package_updates pu WHERE pu.agent_id = $1 AND NOT EXISTS ( \
           SELECT 1 FROM unnest($2::text[], $3::text[]) AS n(name, arch) \
           WHERE n.name = pu.name AND n.arch = pu.arch)",
    )
    .bind(agent_id)
    .bind(&names)
    .bind(&arches)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO package_updates (agent_id, name, arch, version, installed_version, repository, is_security, advisory_ids) \
         SELECT $1, n.name, n.arch, n.version, n.installed, n.repo, n.sec, \
                CASE WHEN n.adv = '' THEN '{}'::text[] ELSE string_to_array(n.adv, ',') END \
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bool[], $8::text[]) \
           AS n(name, arch, version, installed, repo, sec, adv) \
         ON CONFLICT (agent_id, name, arch) DO UPDATE SET version = EXCLUDED.version, \
           installed_version = EXCLUDED.installed_version, repository = EXCLUDED.repository, \
           is_security = EXCLUDED.is_security, advisory_ids = EXCLUDED.advisory_ids, \
           first_seen_at = CASE WHEN package_updates.version = EXCLUDED.version \
                                THEN package_updates.first_seen_at ELSE now() END",
    )
    .bind(agent_id)
    .bind(&names)
    .bind(&arches)
    .bind(&versions)
    .bind(&installed)
    .bind(&repos)
    .bind(&security)
    .bind(&advisories)
    .execute(&mut **tx)
    .await
    .map_err(DbError::classify)?;

    let mut adv: BTreeMap<&str, &invoker_agent_protocol::AdvisoryRef> = BTreeMap::new();
    for u in &report.updates {
        for a in &u.advisories {
            adv.insert(a.id.as_str(), a);
        }
    }
    if !adv.is_empty() {
        let ids: Vec<&str> = adv.keys().copied().collect();
        let kinds: Vec<&str> = adv.values().map(|a| a.kind.as_str()).collect();
        let sev: Vec<Option<&str>> = adv.values().map(|a| a.severity.as_deref()).collect();
        sqlx::query(
            "INSERT INTO reported_advisories AS r (id, kind, severity) \
             SELECT * FROM unnest($1::text[], $2::text[], $3::text[]) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET last_seen_at = now(), \
               severity = COALESCE(EXCLUDED.severity, r.severity), \
               kind = CASE WHEN r.kind = 'unknown' THEN EXCLUDED.kind ELSE r.kind END",
        )
        .bind(&ids)
        .bind(&kinds)
        .bind(&sev)
        .execute(&mut **tx)
        .await
        .map_err(DbError::classify)?;
    }

    let total = i32::try_from(uniq.len()).unwrap_or(i32::MAX);
    let sec = i32::try_from(uniq.values().filter(|u| u.security).count()).unwrap_or(i32::MAX);
    sqlx::query("UPDATE agents SET update_count = $2, security_update_count = $3 WHERE id = $1")
        .bind(agent_id)
        .bind(total)
        .bind(sec)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct AvailableUpdateRow {
    pub name: String,
    pub arch: String,
    pub version: String,
    pub installed_version: Option<String>,
    pub repository: Option<String>,
    pub is_security: bool,
    pub advisory_ids: Vec<String>,
    /// Highest vendor severity among the update's advisories.
    pub severity: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen_at: OffsetDateTime,
}

pub async fn list_updates(
    pool: &PgPool,
    agent_id: Uuid,
    search: Option<&str>,
    security_only: bool,
    page: PageRequest,
) -> DbResult<Page<AvailableUpdateRow>> {
    let page = page.clamped();
    let pattern = search
        .filter(|s| !s.trim().is_empty())
        .map(|s| like_pattern(s.trim()));
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM package_updates WHERE agent_id = $1 \
           AND ($2::text IS NULL OR name ILIKE $2) AND (NOT $3 OR is_security)",
    )
    .bind(agent_id)
    .bind(pattern.as_deref())
    .bind(security_only)
    .fetch_one(pool)
    .await?;
    let items = sqlx::query_as::<_, AvailableUpdateRow>(
        "SELECT pu.name, pu.arch, pu.version, pu.installed_version, pu.repository, pu.is_security, \
           pu.advisory_ids, pu.first_seen_at, \
           (SELECT s.severity FROM unnest(pu.advisory_ids) i CROSS JOIN LATERAL (SELECT COALESCE( \
                (SELECT va.severity FROM vendor_advisories va WHERE va.id = i), \
                (SELECT ra.severity FROM reported_advisories ra WHERE ra.id = i)) AS severity) s \
              WHERE s.severity IS NOT NULL \
              ORDER BY array_position(ARRAY['critical','important','moderate','low'], s.severity) LIMIT 1) AS severity \
         FROM package_updates pu WHERE pu.agent_id = $1 \
           AND ($2::text IS NULL OR pu.name ILIKE $2) AND (NOT $3 OR pu.is_security) \
         ORDER BY pu.is_security DESC, pu.name, pu.arch LIMIT $4 OFFSET $5",
    )
    .bind(agent_id)
    .bind(pattern.as_deref())
    .bind(security_only)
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

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct InstalledPackage {
    pub name: String,
    pub arch: String,
    pub epoch: i32,
    pub version: String,
    pub release: String,
    pub repository: Option<String>,
    pub source_name: Option<String>,
    /// RPM module stream, e.g. `nodejs:22`.
    pub module: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub installed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen_at: OffsetDateTime,
}

pub async fn list_packages(
    pool: &PgPool,
    agent_id: Uuid,
    search: Option<&str>,
    page: PageRequest,
) -> DbResult<Page<InstalledPackage>> {
    let page = page.clamped();
    let pattern = search
        .filter(|s| !s.trim().is_empty())
        .map(|s| like_pattern(s.trim()));
    let items = sqlx::query_as::<_, InstalledPackage>(
        "SELECT name, arch, epoch, version, release, repository, source_name, module, installed_at, first_seen_at \
         FROM package_inventory WHERE agent_id = $1 AND ($2::text IS NULL OR name ILIKE $2) \
         ORDER BY name, arch, version, release LIMIT $3 OFFSET $4",
    )
    .bind(agent_id)
    .bind(&pattern)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM package_inventory WHERE agent_id = $1 AND ($2::text IS NULL OR name ILIKE $2)",
    )
    .bind(agent_id)
    .bind(&pattern)
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct PackageChange {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    pub change: String,
    pub name: String,
    pub arch: String,
    pub from_evr: Option<String>,
    pub to_evr: Option<String>,
}

pub async fn list_changes(
    pool: &PgPool,
    agent_id: Uuid,
    page: PageRequest,
) -> DbResult<Page<PackageChange>> {
    let page = page.clamped();
    let items = sqlx::query_as::<_, PackageChange>(
        "SELECT id, observed_at, change, name, arch, from_evr, to_evr FROM package_inventory_history \
         WHERE agent_id = $1 ORDER BY observed_at DESC, id DESC LIMIT $2 OFFSET $3",
    )
    .bind(agent_id)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM package_inventory_history WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_one(pool)
            .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// Changes since then, the newest `limit` of them, and how many there are.
pub async fn changes_since(
    pool: &PgPool,
    agent_id: Uuid,
    since: OffsetDateTime,
    limit: i64,
) -> DbResult<(Vec<PackageChange>, i64)> {
    let items = sqlx::query_as(
        "SELECT id, observed_at, change, name, arch, from_evr, to_evr FROM package_inventory_history \
         WHERE agent_id = $1 AND observed_at >= $2 ORDER BY observed_at DESC, id DESC LIMIT $3",
    )
    .bind(agent_id)
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(
        "SELECT count(*) FROM package_inventory_history WHERE agent_id = $1 AND observed_at >= $2",
    )
    .bind(agent_id)
    .bind(since)
    .fetch_one(pool)
    .await?;
    Ok((items, total))
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostRepository {
    pub repo_id: String,
    pub name: String,
    pub enabled: bool,
    pub url: Option<String>,
}

pub async fn list_repositories(pool: &PgPool, agent_id: Uuid) -> DbResult<Vec<HostRepository>> {
    Ok(sqlx::query_as::<_, HostRepository>(
        "SELECT repo_id, name, enabled, url FROM repositories WHERE agent_id = $1 ORDER BY repo_id",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?)
}

/// Stores the reported services. Rows whose state did not change keep their
/// `since` and are not rewritten.
async fn replace_services(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    services: &[Service],
) -> DbResult<()> {
    let names: Vec<&str> = services.iter().map(|s| s.name.as_str()).collect();
    let descriptions: Vec<&str> = services.iter().map(|s| s.description.as_str()).collect();
    let states: Vec<&str> = services.iter().map(|s| s.state.as_str()).collect();
    // unnest() flattens nested arrays, so each list travels as one text.
    // Validated paths contain no control characters.
    let files: Vec<Option<String>> = services
        .iter()
        .map(|s| s.outdated_files.as_ref().map(|f| f.join("\n")))
        .collect();
    sqlx::query("DELETE FROM host_services WHERE agent_id = $1 AND name <> ALL($2::text[])")
        .bind(agent_id)
        .bind(&names)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO host_services AS h (agent_id, name, description, state, outdated_files) \
         SELECT DISTINCT ON (s.name) $1, s.name, s.description, s.state, \
           string_to_array(s.files, E'\\n') \
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) \
           AS s(name, description, state, files) \
         ON CONFLICT (agent_id, name) DO UPDATE SET \
           description = EXCLUDED.description, state = EXCLUDED.state, \
           outdated_files = EXCLUDED.outdated_files, \
           since = CASE WHEN h.state = EXCLUDED.state THEN h.since ELSE now() END \
         WHERE (h.description, h.state, h.outdated_files) \
           IS DISTINCT FROM (EXCLUDED.description, EXCLUDED.state, EXCLUDED.outdated_files)",
    )
    .bind(agent_id)
    .bind(&names)
    .bind(&descriptions)
    .bind(&states)
    .bind(&files)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE agents SET services_reported_at = now() WHERE id = $1")
        .bind(agent_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostService {
    /// Unit name without `.service`.
    pub name: String,
    pub description: String,
    /// `running` or `failed`.
    pub state: String,
    /// When this state was first reported.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub since: OffsetDateTime,
    /// Program files the service still runs although an update replaced them:
    /// it needs a restart. Null when not checked.
    pub outdated_files: Option<Vec<String>>,
    /// Why this service cannot be restarted from here. Null when it can.
    #[sqlx(skip)]
    pub protected: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct HostServices {
    /// Null when the host never reported services: an older agent, or a host
    /// without systemd.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub reported_at: Option<OffsetDateTime>,
    /// The agent can restart services on request.
    pub can_restart: bool,
    /// Failed services first, then those that need a restart.
    pub services: Vec<HostService>,
}

pub async fn list_services(pool: &PgPool, agent_id: Uuid) -> DbResult<HostServices> {
    let (reported_at, can_restart) =
        sqlx::query_as("SELECT services_reported_at, restarts_services FROM agents WHERE id = $1")
            .bind(agent_id)
            .fetch_optional(pool)
            .await?
            .ok_or(DbError::NotFound)?;
    let mut services: Vec<HostService> = sqlx::query_as(
        "SELECT name, description, state, since, outdated_files FROM host_services \
         WHERE agent_id = $1 \
         ORDER BY state = 'failed' DESC, COALESCE(cardinality(outdated_files), 0) > 0 DESC, name",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    for s in &mut services {
        s.protected = invoker_agent_protocol::services::protected(&s.name);
    }
    Ok(HostServices {
        reported_at,
        can_restart,
        services,
    })
}

/// Retention for the change log.
pub async fn purge_history_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    let cutoff = OffsetDateTime::now_utc() - time::Duration::days(days);
    Ok(
        sqlx::query("DELETE FROM package_inventory_history WHERE observed_at < $1")
            .bind(cutoff)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}
