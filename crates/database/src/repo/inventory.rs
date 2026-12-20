//! Package inventory ingest and queries.

use std::collections::BTreeMap;

use invoker_agent_protocol::InventoryReport;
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
    let facts_json = serde_json::to_value(f).map_err(|e| DbError::Constraint(e.to_string()))?;
    sqlx::query(
        "UPDATE agents SET hostname = $2, fqdn = $3, operating_system_id = $4, kernel_version = $5, \
         architecture = $6, package_manager = $7, reboot_required = $8, facts = $9, \
         last_inventory_at = now(), last_seen_at = now(), updated_at = now() WHERE id = $1",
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
            "SELECT name, arch, epoch, version, release, repository, source_name, installed_at \
             FROM package_inventory WHERE agent_id = $1",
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
    let mut installed = Vec::with_capacity(new.len());
    for ((name, arch, epoch, version, release), p) in &uniq {
        names.push(name.as_str());
        arches.push(arch.as_str());
        epochs.push(*epoch);
        versions.push(version.as_str());
        releases.push(release.as_str());
        repos.push(p.repository.as_deref());
        sources.push(p.source_name.as_deref());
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
        "INSERT INTO package_inventory (agent_id, name, arch, epoch, version, release, repository, source_name, installed_at) \
         SELECT $1, * FROM unnest($2::text[], $3::text[], $4::int[], $5::text[], $6::text[], $7::text[], $8::text[], $9::timestamptz[]) \
         ON CONFLICT (agent_id, name, arch, epoch, version, release) DO UPDATE SET \
           repository = EXCLUDED.repository, source_name = EXCLUDED.source_name, installed_at = EXCLUDED.installed_at",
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

    sqlx::query("UPDATE agents SET inventory_hash = $2, package_count = $3 WHERE id = $1")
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

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct InstalledPackage {
    pub name: String,
    pub arch: String,
    pub epoch: i32,
    pub version: String,
    pub release: String,
    pub repository: Option<String>,
    pub source_name: Option<String>,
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
        "SELECT name, arch, epoch, version, release, repository, source_name, installed_at, first_seen_at \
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
