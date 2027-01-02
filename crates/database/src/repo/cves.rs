//! CVE intelligence storage: per-provider sync state, KEV and EPSS ingest,
//! and the CVE read model.
//!
//! Ingest is transactional: a failed or interrupted run leaves the previous
//! data untouched (last-known-good). Only material changes are written to
//! `cve_history`.

use serde::Serialize;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use time::{Date, OffsetDateTime};

use crate::{DbResult, Page, PageRequest, like_pattern};

/// `Option<Date>` as `"YYYY-MM-DD"` (or null) in JSON.
mod iso_date_opt {
    use serde::Serializer;
    use time::Date;

    pub fn serialize<S: Serializer>(d: &Option<Date>, s: S) -> Result<S::Ok, S::Error> {
        match d {
            Some(d) => s.serialize_str(&d.to_string()),
            None => s.serialize_none(),
        }
    }
}

// ---------------------------------------------------------------- sources

/// Synchronisation state and freshness of one intelligence provider.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct SourceStatus {
    pub provider: String,
    pub display_name: String,
    pub enabled: bool,
    pub interval_secs: i32,
    /// `never`, `running`, `ok` or `failed`.
    pub status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_attempt_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_success_at: Option<OffsetDateTime>,
    pub last_duration_ms: Option<i64>,
    /// Records received in the last successful run.
    pub last_records: Option<i64>,
    pub consecutive_failures: i32,
    pub last_error: Option<String>,
    /// Version of the data last applied (KEV catalogVersion, EPSS score date).
    pub data_version: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub next_run_at: OffsetDateTime,
    /// No successful sync within `stale_after_intervals` x interval.
    pub stale: bool,
}

/// Register a provider or refresh its configuration; sync state is kept.
pub async fn ensure_source(
    pool: &PgPool,
    provider: &str,
    display_name: &str,
    enabled: bool,
    interval_secs: u32,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO cve_sources (provider, display_name, enabled, interval_secs) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (provider) DO UPDATE SET display_name = EXCLUDED.display_name, \
           enabled = EXCLUDED.enabled, interval_secs = EXCLUDED.interval_secs",
    )
    .bind(provider)
    .bind(display_name)
    .bind(enabled)
    .bind(i32::try_from(interval_secs).unwrap_or(i32::MAX))
    .execute(pool)
    .await?;
    Ok(())
}

/// Atomically claim a due run. Returns the stored cursor when this caller
/// owns the run. A `running` claim older than `lease_secs` (crashed worker)
/// can be taken over.
pub async fn claim_due(
    pool: &PgPool,
    provider: &str,
    lease_secs: i64,
) -> DbResult<Option<serde_json::Value>> {
    Ok(sqlx::query_scalar(
        "UPDATE cve_sources SET status = 'running', last_attempt_at = now() \
         WHERE provider = $1 AND enabled AND next_run_at <= now() \
           AND (status <> 'running' OR last_attempt_at < now() - make_interval(secs => $2)) \
         RETURNING cursor",
    )
    .bind(provider)
    .bind(lease_secs as f64)
    .fetch_optional(pool)
    .await?)
}

pub struct SyncSuccess<'a> {
    pub duration_ms: i64,
    /// `None` keeps the previous count (feed not modified).
    pub records: Option<i64>,
    /// `None` keeps the previous data version (e.g. feed not modified).
    pub data_version: Option<&'a str>,
    pub cursor: &'a serde_json::Value,
    /// Run again sooner than the interval (a long initial sync continues).
    pub next_run_in_secs: Option<i64>,
}

pub async fn finish_success(pool: &PgPool, provider: &str, s: &SyncSuccess<'_>) -> DbResult<()> {
    sqlx::query(
        "UPDATE cve_sources SET status = 'ok', last_success_at = now(), last_duration_ms = $2, \
           last_records = COALESCE($3, last_records), consecutive_failures = 0, last_error = NULL, \
           data_version = COALESCE($4, data_version), cursor = $5, \
           next_run_at = now() + make_interval(secs => COALESCE($6, interval_secs)::float8) \
         WHERE provider = $1",
    )
    .bind(provider)
    .bind(s.duration_ms)
    .bind(s.records)
    .bind(s.data_version)
    .bind(s.cursor)
    .bind(s.next_run_in_secs)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record a failed run. Data is not touched; the retry backs off
/// exponentially from 5 minutes up to the regular interval.
pub async fn finish_failure(
    pool: &PgPool,
    provider: &str,
    duration_ms: i64,
    error: &str,
) -> DbResult<()> {
    let error: String = error.chars().take(1000).collect();
    sqlx::query(
        "UPDATE cve_sources SET status = 'failed', last_duration_ms = $2, last_error = $3, \
           consecutive_failures = consecutive_failures + 1, \
           next_run_at = now() + make_interval(secs => LEAST(interval_secs::float8, \
               300 * power(2, LEAST(consecutive_failures, 6)))) \
         WHERE provider = $1",
    )
    .bind(provider)
    .bind(duration_ms)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Persist incremental progress inside a long run, so a crash or restart
/// resumes where it stopped instead of starting over.
pub async fn save_progress(
    pool: &PgPool,
    provider: &str,
    cursor: &serde_json::Value,
) -> DbResult<()> {
    sqlx::query("UPDATE cve_sources SET cursor = $2 WHERE provider = $1 AND status = 'running'")
        .bind(provider)
        .bind(cursor)
        .execute(pool)
        .await?;
    Ok(())
}

/// Ask the worker to run a provider as soon as possible.
pub async fn request_sync(db: impl sqlx::PgExecutor<'_>, provider: &str) -> DbResult<bool> {
    let r =
        sqlx::query("UPDATE cve_sources SET next_run_at = now() WHERE provider = $1 AND enabled")
            .bind(provider)
            .execute(db)
            .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn list_sources(
    pool: &PgPool,
    stale_after_intervals: u32,
) -> DbResult<Vec<SourceStatus>> {
    Ok(sqlx::query_as::<_, SourceStatus>(
        "SELECT provider, display_name, enabled, interval_secs, status, last_attempt_at, \
           last_success_at, last_duration_ms, last_records, consecutive_failures, last_error, \
           data_version, next_run_at, \
           (enabled AND (last_success_at IS NULL \
             OR last_success_at < now() - make_interval(secs => interval_secs::float8 * $1))) AS stale \
         FROM cve_sources ORDER BY provider",
    )
    .bind(f64::from(stale_after_intervals))
    .fetch_all(pool)
    .await?)
}

// ---------------------------------------------------------------- KEV

/// One KEV catalog entry, already validated by the feed adapter.
pub struct KevRecord<'a> {
    pub cve_id: &'a str,
    pub vendor: Option<&'a str>,
    pub product: Option<&'a str>,
    pub name: Option<&'a str>,
    pub date_added: Date,
    pub description: Option<&'a str>,
    pub required_action: Option<&'a str>,
    pub due_date: Option<Date>,
    pub ransomware: Option<bool>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KevOutcome {
    pub added: u64,
    pub removed: u64,
    pub updated: u64,
}

/// Number of CVEs currently flagged as known exploited.
pub async fn kev_count(pool: &PgPool) -> DbResult<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM cves WHERE kev")
        .fetch_one(pool)
        .await?)
}

/// Wait until no other transaction writes CVE rows, and keep others out until
/// this one ends. Every feed updates rows of the same CVEs, in the order its
/// query plan happens to produce, so two of them could otherwise deadlock.
/// Call it before the first write to `cves`; readers are not affected.
pub(crate) async fn lock_catalogue(tx: &mut Transaction<'_, Postgres>) -> DbResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('cves'))")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Replace the KEV flag set with a complete catalog.
pub async fn apply_kev(
    tx: &mut Transaction<'_, Postgres>,
    records: &[KevRecord<'_>],
) -> DbResult<KevOutcome> {
    sqlx::query(
        "CREATE TEMP TABLE kev_in (cve text PRIMARY KEY, vendor text, product text, name text, \
           date_added date NOT NULL, description text, required_action text, due_date date, \
           ransomware bool) ON COMMIT DROP",
    )
    .execute(&mut **tx)
    .await?;
    for chunk in records.chunks(5_000) {
        sqlx::query(
            "INSERT INTO kev_in SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], \
               $5::date[], $6::text[], $7::text[], $8::date[], $9::bool[]) ON CONFLICT DO NOTHING",
        )
        .bind(chunk.iter().map(|r| r.cve_id).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.vendor).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.product).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.name).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.date_added).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.description).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.required_action).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.due_date).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.ransomware).collect::<Vec<_>>())
        .execute(&mut **tx)
        .await?;
    }
    lock_catalogue(tx).await?;
    sqlx::query(
        "INSERT INTO cves (id, description) SELECT cve, description FROM kev_in \
         ON CONFLICT (id) DO NOTHING",
    )
    .execute(&mut **tx)
    .await?;
    let added = sqlx::query(
        "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
         SELECT c.id, 'cisa_kev', 'kev', 'false', 'true' FROM cves c JOIN kev_in k ON k.cve = c.id \
         WHERE NOT c.kev",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let removed = sqlx::query(
        "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
         SELECT c.id, 'cisa_kev', 'kev', 'true', 'false' FROM cves c \
         WHERE c.kev AND NOT EXISTS (SELECT 1 FROM kev_in k WHERE k.cve = c.id)",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE cves c SET kev = false, sources = array_remove(sources, 'cisa_kev'), updated_at = now() \
         WHERE c.kev AND NOT EXISTS (SELECT 1 FROM kev_in k WHERE k.cve = c.id)",
    )
    .execute(&mut **tx)
    .await?;
    let changed = sqlx::query(
        "UPDATE cves c SET kev = true, kev_date_added = k.date_added, kev_due_date = k.due_date, \
           kev_ransomware = k.ransomware, kev_vendor = k.vendor, kev_product = k.product, \
           kev_name = k.name, kev_required_action = k.required_action, \
           description = COALESCE(c.description, k.description), \
           sources = CASE WHEN 'cisa_kev' = ANY(c.sources) THEN c.sources ELSE array_append(c.sources, 'cisa_kev') END, \
           updated_at = now() \
         FROM kev_in k WHERE c.id = k.cve AND (NOT c.kev OR NOT ('cisa_kev' = ANY(c.sources)) \
           OR (c.kev_date_added, c.kev_due_date, c.kev_ransomware, c.kev_vendor, c.kev_product, \
               c.kev_name, c.kev_required_action) \
              IS DISTINCT FROM (k.date_added, k.due_date, k.ransomware, k.vendor, k.product, \
               k.name, k.required_action))",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(KevOutcome {
        added,
        removed,
        updated: changed.saturating_sub(added),
    })
}

// ---------------------------------------------------------------- EPSS

pub struct EpssRecord<'a> {
    pub cve_id: &'a str,
    pub epss: f32,
    pub percentile: f32,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EpssOutcome {
    /// CVE rows created because EPSS knew them first.
    pub new_cves: u64,
    pub updated: u64,
    /// Material moves recorded in history.
    pub material_changes: u64,
}

/// Apply a full daily EPSS snapshot. Score moves of at least
/// `material_delta` are recorded in `cve_history`.
pub async fn apply_epss(
    tx: &mut Transaction<'_, Postgres>,
    score_date: Date,
    records: &[EpssRecord<'_>],
    material_delta: f32,
) -> DbResult<EpssOutcome> {
    sqlx::query(
        "CREATE TEMP TABLE epss_in (cve text PRIMARY KEY, epss real NOT NULL, pct real NOT NULL) \
         ON COMMIT DROP",
    )
    .execute(&mut **tx)
    .await?;
    for chunk in records.chunks(20_000) {
        sqlx::query(
            "INSERT INTO epss_in SELECT * FROM UNNEST($1::text[], $2::real[], $3::real[]) \
             ON CONFLICT DO NOTHING",
        )
        .bind(chunk.iter().map(|r| r.cve_id).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.epss).collect::<Vec<_>>())
        .bind(chunk.iter().map(|r| r.percentile).collect::<Vec<_>>())
        .execute(&mut **tx)
        .await?;
    }
    lock_catalogue(tx).await?;
    let new_cves =
        sqlx::query("INSERT INTO cves (id) SELECT cve FROM epss_in ON CONFLICT (id) DO NOTHING")
            .execute(&mut **tx)
            .await?
            .rows_affected();
    let material_changes = sqlx::query(
        "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
         SELECT c.id, 'first_epss', 'epss', round(c.epss_score::numeric, 5)::text, round(e.epss::numeric, 5)::text \
         FROM cves c JOIN epss_in e ON e.cve = c.id \
         WHERE c.epss_score IS NOT NULL AND abs(c.epss_score - e.epss) >= $1",
    )
    .bind(material_delta)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let updated = sqlx::query(
        "UPDATE cves c SET epss_score = e.epss, epss_percentile = e.pct, epss_date = $1, \
           sources = CASE WHEN 'first_epss' = ANY(c.sources) THEN c.sources ELSE array_append(c.sources, 'first_epss') END, \
           updated_at = now() \
         FROM epss_in e WHERE c.id = e.cve \
           AND (c.epss_score IS DISTINCT FROM e.epss OR c.epss_percentile IS DISTINCT FROM e.pct \
                OR c.epss_date IS DISTINCT FROM $1)",
    )
    .bind(score_date)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(EpssOutcome {
        new_cves,
        updated,
        material_changes,
    })
}

/// Number of CVEs with an EPSS score.
pub async fn epss_count(pool: &PgPool) -> DbResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM cves WHERE epss_score IS NOT NULL")
            .fetch_one(pool)
            .await?,
    )
}

// ---------------------------------------------------------------- NVD

pub struct NvdRecord<'a> {
    pub cve_id: &'a str,
    pub description: Option<&'a str>,
    pub published: Option<OffsetDateTime>,
    pub modified: Option<OffsetDateTime>,
    pub status: Option<&'a str>,
    pub cvss_version: Option<&'a str>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub cvss_source: Option<&'a str>,
    /// JSON array of every score.
    pub cvss_metrics: &'a serde_json::Value,
    pub cwes: &'a [String],
    pub cpes: &'a [String],
    pub references: Vec<NvdReference<'a>>,
}

pub struct NvdReference<'a> {
    pub url: &'a str,
    pub source: Option<&'a str>,
    pub tags: &'a [String],
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NvdOutcome {
    /// CVE rows created by this page.
    pub new_cves: u64,
    /// CVEs whose NVD record changed (or was seen for the first time).
    pub updated: u64,
    /// CVEs that gained a publication date (recorded only when `record_new`).
    pub newly_published: u64,
    pub severity_changes: u64,
    pub cvss_changes: u64,
}

fn json_list(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

/// Apply one NVD page. CVEs whose `lastModified` is unchanged are skipped.
/// `record_new` is false during the initial full sync, so loading the whole
/// catalogue does not flood history with "new CVE" entries.
pub async fn apply_nvd(
    tx: &mut Transaction<'_, Postgres>,
    records: &[NvdRecord<'_>],
    record_new: bool,
) -> DbResult<NvdOutcome> {
    sqlx::query(
        "CREATE TEMP TABLE nvd_in (cve text PRIMARY KEY, description text, published timestamptz, \
           modified timestamptz, status text, cvss_version text, cvss_score numeric(3,1), cvss_vector text, \
           severity text, cvss_source text, cvss_metrics jsonb, cwes text[], cpes text[]) ON COMMIT DROP",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO nvd_in SELECT c, d, p, m, s, v, sc::numeric(3,1), vec, sev, src, met::jsonb, \
           ARRAY(SELECT jsonb_array_elements_text(cw::jsonb)), ARRAY(SELECT jsonb_array_elements_text(cp::jsonb)) \
         FROM UNNEST($1::text[], $2::text[], $3::timestamptz[], $4::timestamptz[], $5::text[], $6::text[], \
           $7::float8[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[]) \
           AS t(c, d, p, m, s, v, sc, vec, sev, src, met, cw, cp) \
         ON CONFLICT DO NOTHING",
    )
    .bind(records.iter().map(|r| r.cve_id).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.description).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.published).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.modified).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.status).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.cvss_version).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.cvss_score).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.cvss_vector).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.severity).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.cvss_source).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.cvss_metrics.to_string()).collect::<Vec<_>>())
    .bind(records.iter().map(|r| json_list(r.cwes)).collect::<Vec<_>>())
    .bind(records.iter().map(|r| json_list(r.cpes)).collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;
    lock_catalogue(tx).await?;
    let new_cves =
        sqlx::query("INSERT INTO cves (id) SELECT cve FROM nvd_in ON CONFLICT (id) DO NOTHING")
            .execute(&mut **tx)
            .await?
            .rows_affected();
    let updated = sqlx::query(
        "CREATE TEMP TABLE nvd_changed ON COMMIT DROP AS SELECT n.cve FROM nvd_in n JOIN cves c ON c.id = n.cve \
         WHERE c.modified_at IS DISTINCT FROM n.modified OR NOT ('nvd' = ANY(c.sources))",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let newly_published = if record_new {
        sqlx::query(
            "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
             SELECT c.id, 'nvd', 'published', NULL, to_char(n.published AT TIME ZONE 'UTC', 'YYYY-MM-DD') \
             FROM nvd_changed x JOIN cves c ON c.id = x.cve JOIN nvd_in n ON n.cve = x.cve \
             WHERE c.published_at IS NULL AND n.published IS NOT NULL",
        )
        .execute(&mut **tx)
        .await?
        .rows_affected()
    } else {
        0
    };
    let severity_changes = sqlx::query(
        "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
         SELECT c.id, 'nvd', 'severity', c.severity, n.severity \
         FROM nvd_changed x JOIN cves c ON c.id = x.cve JOIN nvd_in n ON n.cve = x.cve \
         WHERE c.severity IS NOT NULL AND n.severity IS DISTINCT FROM c.severity",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let cvss_changes = sqlx::query(
        "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
         SELECT c.id, 'nvd', 'cvss_score', c.cvss_score::text, n.cvss_score::text \
         FROM nvd_changed x JOIN cves c ON c.id = x.cve JOIN nvd_in n ON n.cve = x.cve \
         WHERE c.cvss_score IS NOT NULL AND n.cvss_score IS DISTINCT FROM c.cvss_score",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE cves c SET description = COALESCE(n.description, c.description), published_at = n.published, \
           modified_at = n.modified, nvd_status = n.status, cvss_version = n.cvss_version, \
           cvss_score = n.cvss_score, cvss_vector = n.cvss_vector, severity = n.severity, \
           cvss_source = n.cvss_source, cvss_metrics = n.cvss_metrics, cwes = n.cwes, cpes = n.cpes, \
           sources = CASE WHEN 'nvd' = ANY(c.sources) THEN c.sources ELSE array_append(c.sources, 'nvd') END, \
           updated_at = now() \
         FROM nvd_in n JOIN nvd_changed x ON x.cve = n.cve WHERE c.id = n.cve",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM cve_references r USING nvd_changed x WHERE r.cve_id = x.cve")
        .execute(&mut **tx)
        .await?;
    let refs: Vec<(&str, &NvdReference<'_>)> = records
        .iter()
        .flat_map(|r| r.references.iter().map(move |x| (r.cve_id, x)))
        .collect();
    for chunk in refs.chunks(10_000) {
        sqlx::query(
            "INSERT INTO cve_references (cve_id, url, source, tags) \
             SELECT c, u, s, ARRAY(SELECT jsonb_array_elements_text(t::jsonb)) \
             FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[]) AS i(c, u, s, t) \
             WHERE c IN (SELECT cve FROM nvd_changed) ON CONFLICT DO NOTHING",
        )
        .bind(chunk.iter().map(|(c, _)| *c).collect::<Vec<_>>())
        .bind(chunk.iter().map(|(_, r)| r.url).collect::<Vec<_>>())
        .bind(chunk.iter().map(|(_, r)| r.source).collect::<Vec<_>>())
        .bind(
            chunk
                .iter()
                .map(|(_, r)| json_list(r.tags))
                .collect::<Vec<_>>(),
        )
        .execute(&mut **tx)
        .await?;
    }
    Ok(NvdOutcome {
        new_cves,
        updated,
        newly_published,
        severity_changes,
        cvss_changes,
    })
}

// ---------------------------------------------------------------- OSV

pub struct OsvRecord<'a> {
    pub id: &'a str,
    pub summary: Option<&'a str>,
    pub details: Option<&'a str>,
    pub url: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub published: Option<OffsetDateTime>,
    pub modified: OffsetDateTime,
    pub withdrawn: Option<OffsetDateTime>,
    pub cve_ids: &'a [String],
    pub packages: Vec<OsvPackage<'a>>,
}

pub struct OsvPackage<'a> {
    pub distro: &'a str,
    pub distro_version: &'a str,
    pub package: &'a str,
    pub fixed_version: Option<&'a str>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OsvOutcome {
    /// Advisories whose content changed (or appeared).
    pub changed: u64,
    pub new_advisories: u64,
    pub withdrawn: u64,
    /// Affected-package rows written.
    pub packages: u64,
    /// Packages that went from "affected, no fix" to fixed.
    pub new_fixes: u64,
}

/// Apply a batch of distribution advisories from `provider`. Advisories whose
/// `modified` time is unchanged are skipped. With `record_changes`, new
/// advisories and newly available fixes are written to the history of the
/// CVEs they reference.
pub async fn apply_osv(
    tx: &mut Transaction<'_, Postgres>,
    provider: &str,
    records: &[OsvRecord<'_>],
    record_changes: bool,
) -> DbResult<OsvOutcome> {
    sqlx::query(
        "CREATE TEMP TABLE osv_in (id text PRIMARY KEY, summary text, details text, url text, severity text, \
           published timestamptz, modified timestamptz NOT NULL, withdrawn timestamptz, cve_ids text[]) ON COMMIT DROP",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "CREATE TEMP TABLE osv_pkg_in (advisory_id text, distro text, distro_version text, package text, \
           fixed_version text, PRIMARY KEY (advisory_id, distro, distro_version, package)) ON COMMIT DROP",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO osv_in SELECT i, s, d, u, sev, p, m, w, ARRAY(SELECT jsonb_array_elements_text(c::jsonb)) \
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], \
           $7::timestamptz[], $8::timestamptz[], $9::text[]) AS t(i, s, d, u, sev, p, m, w, c) \
         ON CONFLICT DO NOTHING",
    )
    .bind(records.iter().map(|r| r.id).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.summary).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.details).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.url).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.severity).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.published).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.modified).collect::<Vec<_>>())
    .bind(records.iter().map(|r| r.withdrawn).collect::<Vec<_>>())
    .bind(records.iter().map(|r| json_list(r.cve_ids)).collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;
    let pkgs: Vec<(&str, &OsvPackage<'_>)> = records
        .iter()
        .filter(|r| r.withdrawn.is_none())
        .flat_map(|r| r.packages.iter().map(move |p| (r.id, p)))
        .collect();
    for chunk in pkgs.chunks(20_000) {
        sqlx::query(
            "INSERT INTO osv_pkg_in SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) \
             ON CONFLICT DO NOTHING",
        )
        .bind(chunk.iter().map(|(a, _)| *a).collect::<Vec<_>>())
        .bind(chunk.iter().map(|(_, p)| p.distro).collect::<Vec<_>>())
        .bind(chunk.iter().map(|(_, p)| p.distro_version).collect::<Vec<_>>())
        .bind(chunk.iter().map(|(_, p)| p.package).collect::<Vec<_>>())
        .bind(chunk.iter().map(|(_, p)| p.fixed_version).collect::<Vec<_>>())
        .execute(&mut **tx)
        .await?;
    }
    // A record without packages matters only when an earlier revision had
    // some: those are removed below.
    sqlx::query(
        "DELETE FROM osv_in i WHERE i.withdrawn IS NULL \
           AND NOT EXISTS (SELECT 1 FROM osv_pkg_in p WHERE p.advisory_id = i.id) \
           AND NOT EXISTS (SELECT 1 FROM advisory_packages p WHERE p.advisory_id = i.id)",
    )
    .execute(&mut **tx)
    .await?;
    let changed = sqlx::query(
        "CREATE TEMP TABLE osv_changed ON COMMIT DROP AS \
         SELECT i.id, (va.id IS NULL OR va.modified_at IS NULL) AS is_new FROM osv_in i \
         LEFT JOIN vendor_advisories va ON va.id = i.id \
         WHERE va.id IS NULL OR va.modified_at IS DISTINCT FROM i.modified \
            OR va.withdrawn_at IS DISTINCT FROM i.withdrawn",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let new_advisories: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM osv_changed x JOIN osv_in i ON i.id = x.id WHERE x.is_new AND i.withdrawn IS NULL",
    )
    .fetch_one(&mut **tx)
    .await?;
    let withdrawn: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM osv_changed x JOIN osv_in i ON i.id = x.id WHERE i.withdrawn IS NOT NULL",
    )
    .fetch_one(&mut **tx)
    .await?;

    // Advisory-only CVEs (not yet in NVD/KEV) still get a catalogue row so
    // their detail page and history work; NVD fills in the rest later.
    lock_catalogue(tx).await?;
    sqlx::query(
        "INSERT INTO cves (id, sources) \
         SELECT DISTINCT c, ARRAY[$1] FROM osv_changed x JOIN osv_in i ON i.id = x.id, unnest(i.cve_ids) c \
         WHERE i.withdrawn IS NULL \
         ON CONFLICT (id) DO UPDATE SET sources = array_append(cves.sources, $1), updated_at = now() \
         WHERE NOT cves.sources @> ARRAY[$1]",
    )
    .bind(provider)
    .execute(&mut **tx)
    .await?;

    let mut new_fixes = 0;
    if record_changes {
        new_fixes = sqlx::query(
            "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
             SELECT c.id, $1, 'fix_available', NULL, \
               p.distro || ' ' || p.distro_version || ' ' || p.package || ' ' || p.fixed_version || ' (' || p.advisory_id || ')' \
             FROM osv_pkg_in p JOIN osv_changed x ON x.id = p.advisory_id AND NOT x.is_new \
             JOIN advisory_packages old ON old.advisory_id = p.advisory_id AND old.distro = p.distro \
               AND old.distro_version = p.distro_version AND old.package = p.package \
             JOIN osv_in i ON i.id = p.advisory_id JOIN cves c ON c.id = ANY(i.cve_ids) \
             WHERE old.fixed_version IS NULL AND p.fixed_version IS NOT NULL",
        )
        .bind(provider)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        sqlx::query(
            "INSERT INTO cve_history (cve_id, source, field, old_value, new_value) \
             SELECT c.id, $1, 'vendor_advisory', NULL, i.id \
             FROM osv_changed x JOIN osv_in i ON i.id = x.id JOIN cves c ON c.id = ANY(i.cve_ids) \
             WHERE x.is_new AND i.withdrawn IS NULL",
        )
        .bind(provider)
        .execute(&mut **tx)
        .await?;
    }

    // Sorted like the advisories of an inventory report, which can arrive at
    // the same time and must lock the rows in the same order.
    sqlx::query(
        "INSERT INTO vendor_advisories (id, kind, severity, source, summary, details, url, published_at, \
           modified_at, withdrawn_at, cve_ids) \
         SELECT i.id, 'security', i.severity, $1, i.summary, i.details, i.url, i.published, i.modified, \
           i.withdrawn, i.cve_ids FROM osv_in i JOIN osv_changed x ON x.id = i.id \
         ORDER BY i.id COLLATE \"C\" \
         ON CONFLICT (id) DO UPDATE SET \
           kind = CASE WHEN vendor_advisories.kind = 'unknown' THEN 'security' ELSE vendor_advisories.kind END, \
           severity = COALESCE(EXCLUDED.severity, vendor_advisories.severity), source = EXCLUDED.source, \
           summary = EXCLUDED.summary, details = EXCLUDED.details, url = EXCLUDED.url, \
           published_at = EXCLUDED.published_at, modified_at = EXCLUDED.modified_at, \
           withdrawn_at = EXCLUDED.withdrawn_at, cve_ids = EXCLUDED.cve_ids, last_seen_at = now()",
    )
    .bind(provider)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM advisory_packages p USING osv_changed x WHERE p.advisory_id = x.id")
        .execute(&mut **tx)
        .await?;
    let packages = sqlx::query(
        "INSERT INTO advisory_packages (advisory_id, distro, distro_version, package, fixed_version) \
         SELECT p.* FROM osv_pkg_in p JOIN osv_changed x ON x.id = p.advisory_id",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(OsvOutcome {
        changed,
        new_advisories: new_advisories as u64,
        withdrawn: withdrawn as u64,
        packages,
        new_fixes,
    })
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct CveAdvisory {
    pub id: String,
    pub source: String,
    pub summary: Option<String>,
    pub severity: Option<String>,
    pub url: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub published_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub withdrawn_at: Option<OffsetDateTime>,
    /// Releases and fixed versions, e.g. `{"distro":"rhel","distro_version":"9","package":"openssl","fixed_version":"1:3.0.7-28.el9_4"}`.
    #[schema(value_type = Vec<Object>)]
    pub packages: sqlx::types::Json<serde_json::Value>,
}

/// Vendor advisories that reference a CVE, with affected packages.
pub async fn advisories_for_cve(pool: &PgPool, cve_id: &str) -> DbResult<Vec<CveAdvisory>> {
    Ok(sqlx::query_as::<_, CveAdvisory>(
        "SELECT va.id, va.source, va.summary, va.severity, va.url, va.published_at, va.withdrawn_at, \
           COALESCE((SELECT jsonb_agg(jsonb_build_object('distro', p.distro, 'distro_version', p.distro_version, \
             'package', p.package, 'fixed_version', p.fixed_version) ORDER BY p.distro, p.distro_version, p.package) \
             FROM advisory_packages p WHERE p.advisory_id = va.id), '[]'::jsonb) AS packages \
         FROM vendor_advisories va WHERE va.cve_ids @> ARRAY[$1]::text[] \
         ORDER BY va.withdrawn_at IS NOT NULL, va.published_at DESC NULLS LAST, va.id LIMIT 200",
    )
    .bind(cve_id)
    .fetch_all(pool)
    .await?)
}

/// Number of feed-sourced advisories from `provider`.
pub async fn advisory_count(pool: &PgPool, provider: &str) -> DbResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM vendor_advisories WHERE source = $1")
            .bind(provider)
            .fetch_one(pool)
            .await?,
    )
}

// ---------------------------------------------------------------- queries

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct CveSummaryRow {
    pub id: String,
    pub description: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub published_at: Option<OffsetDateTime>,
    pub cvss_score: Option<f64>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub kev: bool,
    #[serde(with = "iso_date_opt")]
    #[schema(value_type = Option<String>)]
    pub kev_date_added: Option<Date>,
    pub kev_ransomware: Option<bool>,
    pub sources: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Cve {
    pub id: String,
    pub description: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub published_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub modified_at: Option<OffsetDateTime>,
    pub cvss_version: Option<String>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub epss_percentile: Option<f32>,
    #[serde(with = "iso_date_opt")]
    #[schema(value_type = Option<String>)]
    pub epss_date: Option<Date>,
    pub kev: bool,
    #[serde(with = "iso_date_opt")]
    #[schema(value_type = Option<String>)]
    pub kev_date_added: Option<Date>,
    #[serde(with = "iso_date_opt")]
    #[schema(value_type = Option<String>)]
    pub kev_due_date: Option<Date>,
    pub kev_ransomware: Option<bool>,
    pub kev_vendor: Option<String>,
    pub kev_product: Option<String>,
    pub kev_name: Option<String>,
    pub kev_required_action: Option<String>,
    pub sources: Vec<String>,
    pub nvd_status: Option<String>,
    pub cvss_source: Option<String>,
    /// Every published score: version, score, vector, severity, source, type.
    #[schema(value_type = Object)]
    pub cvss_metrics: sqlx::types::Json<serde_json::Value>,
    pub cwes: Vec<String>,
    /// CPE 2.3 criteria NVD lists as vulnerable.
    pub cpes: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct CveReference {
    pub url: String,
    pub source: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct CveChange {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub changed_at: OffsetDateTime,
    pub source: String,
    pub field: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

/// A change to any CVE, for the recent changes feed.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct RecentChange {
    pub cve_id: String,
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub change: CveChange,
}

/// Most recent material changes over all CVEs, newest first.
pub async fn recent_changes(pool: &PgPool, page: PageRequest) -> DbResult<Page<RecentChange>> {
    let page = page.clamped();
    // Rows are append-only, so the identity order is the time order and the
    // newest page comes from the primary key.
    let items = sqlx::query_as(
        "SELECT cve_id, changed_at, source, field, old_value, new_value FROM cve_history \
         ORDER BY id DESC LIMIT $1 OFFSET $2",
    )
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar("SELECT count(*) FROM cve_history")
        .fetch_one(pool)
        .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CveDetail {
    #[serde(flatten)]
    pub cve: Cve,
    /// Vendor advisories, patches and exploit references (from NVD).
    pub references: Vec<CveReference>,
    /// Distribution advisories (Debian, Ubuntu, Red Hat, Rocky, Alma) with
    /// fixed package versions per release.
    pub advisories: Vec<CveAdvisory>,
    /// Most recent material changes, newest first.
    pub history: Vec<CveChange>,
}

#[derive(Clone, Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct CveFilter {
    /// CVE id prefix or case-insensitive description match.
    pub search: Option<String>,
    /// Only CVEs in the CISA KEV catalog.
    pub kev: Option<bool>,
    /// `critical`, `high`, `medium`, `low` or `none`.
    pub severity: Option<String>,
    /// Minimum EPSS probability (0-1).
    pub min_epss: Option<f32>,
    /// `epss` (default), `kev_added`, `published`, `cvss` or `id`.
    pub sort: Option<String>,
}

pub const CVE_SORTS: &[&str] = &["epss", "kev_added", "published", "cvss", "id"];

const CVE_SUMMARY_COLS: &str = "id, description, published_at, cvss_score::float8 AS cvss_score, severity, \
    epss_score, epss_percentile, kev, kev_date_added, kev_ransomware, sources, updated_at";

pub async fn list(
    pool: &PgPool,
    f: &CveFilter,
    page: PageRequest,
) -> DbResult<Page<CveSummaryRow>> {
    let page = page.clamped();
    let search = f.search.as_deref().map(str::trim).filter(|s| !s.is_empty());
    // `like_pattern` wraps the escaped term in `%...%`; keep only the trailing one.
    let id_prefix = search.map(|s| {
        let p = like_pattern(&s.to_ascii_uppercase());
        format!("{}%", &p[1..p.len() - 1])
    });
    let pattern = search.map(like_pattern);
    // ORDER BY comes from a fixed allow-list, never from input text.
    // CVE ids compare by year, then sequence number (CVE-2026-10000 is newer
    // than CVE-2026-9999), so a plain text sort is wrong.
    const BY_ID: &str = "substr(id, 5, 4) DESC, length(id) DESC, id DESC";
    let order = match f.sort.as_deref().unwrap_or("epss") {
        "kev_added" => format!("kev_date_added DESC NULLS LAST, {BY_ID}"),
        "published" => format!("published_at DESC NULLS LAST, {BY_ID}"),
        "cvss" => format!("cvss_score DESC NULLS LAST, {BY_ID}"),
        "id" => BY_ID.to_string(),
        // Rows without EPSS fall back to KEV first, then the newest.
        _ => format!("epss_score DESC NULLS LAST, kev DESC, published_at DESC NULLS LAST, {BY_ID}"),
    };
    const WHERE: &str = " FROM cves WHERE ($1::text IS NULL OR id LIKE $1 OR description ILIKE $2) \
        AND ($3::bool IS NULL OR kev = $3) AND ($4::text IS NULL OR severity = $4) \
        AND ($5::real IS NULL OR epss_score >= $5)";
    let items = sqlx::query_as::<_, CveSummaryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {CVE_SUMMARY_COLS}{WHERE} ORDER BY {order} LIMIT $6 OFFSET $7"
    )))
    .bind(&id_prefix)
    .bind(&pattern)
    .bind(f.kev)
    .bind(f.severity.as_deref())
    .bind(f.min_epss)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*){WHERE}")))
        .bind(&id_prefix)
        .bind(&pattern)
        .bind(f.kev)
        .bind(f.severity.as_deref())
        .bind(f.min_epss)
        .fetch_one(pool)
        .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

pub async fn get(pool: &PgPool, id: &str) -> DbResult<CveDetail> {
    let cve = sqlx::query_as::<_, Cve>(
        "SELECT id, description, published_at, modified_at, cvss_version, cvss_score::float8 AS cvss_score, \
           cvss_vector, severity, epss_score, epss_percentile, epss_date, kev, kev_date_added, \
           kev_due_date, kev_ransomware, kev_vendor, kev_product, kev_name, kev_required_action, \
           sources, nvd_status, cvss_source, cvss_metrics, cwes, cpes, created_at, updated_at \
         FROM cves WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or(crate::DbError::NotFound)?;
    let history = sqlx::query_as::<_, CveChange>(
        "SELECT changed_at, source, field, old_value, new_value FROM cve_history \
         WHERE cve_id = $1 ORDER BY changed_at DESC, id DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    let references = sqlx::query_as::<_, CveReference>(
        "SELECT url, source, tags FROM cve_references WHERE cve_id = $1 \
         ORDER BY ('Exploit' = ANY(tags)) DESC, ('Vendor Advisory' = ANY(tags)) DESC, url",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    let advisories = advisories_for_cve(pool, id).await?;
    Ok(CveDetail {
        cve,
        references,
        advisories,
        history,
    })
}

#[derive(Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct IntelSummary {
    pub total: i64,
    pub kev: i64,
    /// KEV entries added in the last 30 days.
    pub kev_recent: i64,
    pub kev_ransomware: i64,
    pub with_epss: i64,
    /// EPSS probability of at least 10%.
    pub epss_high: i64,
    /// CVEs with NVD data.
    pub with_nvd: i64,
    /// Published in the last 7 days.
    pub published_recent: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

pub async fn summary(pool: &PgPool) -> DbResult<IntelSummary> {
    Ok(sqlx::query_as::<_, IntelSummary>(
        "SELECT count(*) AS total, count(*) FILTER (WHERE kev) AS kev, \
           count(*) FILTER (WHERE kev AND kev_date_added >= current_date - 30) AS kev_recent, \
           count(*) FILTER (WHERE kev AND kev_ransomware) AS kev_ransomware, \
           count(epss_score) AS with_epss, count(*) FILTER (WHERE epss_score >= 0.1) AS epss_high, \
           count(*) FILTER (WHERE 'nvd' = ANY(sources)) AS with_nvd, \
           count(*) FILTER (WHERE published_at >= now() - interval '7 days') AS published_recent, \
           count(*) FILTER (WHERE severity = 'critical') AS critical, \
           count(*) FILTER (WHERE severity = 'high') AS high, \
           count(*) FILTER (WHERE severity = 'medium') AS medium, \
           count(*) FILTER (WHERE severity = 'low') AS low FROM cves",
    )
    .fetch_one(pool)
    .await?)
}

/// Delete CVE history older than `days` (retention job).
pub async fn purge_history_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    let cutoff = OffsetDateTime::now_utc() - time::Duration::days(days);
    Ok(sqlx::query("DELETE FROM cve_history WHERE changed_at < $1")
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected())
}
