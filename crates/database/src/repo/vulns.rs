//! Vulnerability assessments: per-host findings, evidence and scheduling.
//!
//! Matching happens in `invoker-vulnerability-engine`; this module loads its
//! inputs and stores its output. Findings are only resolved by a later
//! assessment of the host's real inventory.

use std::collections::BTreeSet;

use invoker_package_inventory::{Package, PackageFormat};
use invoker_vulnerability_engine::risk::{self, Criticality, RiskInput, Sla};
use invoker_vulnerability_engine::{AdvisoryEntry, Finding, Scope};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

// ------------------------------------------------------------ scheduling

/// Ask for a fresh assessment of every active host (after advisory data
/// changed). Returns the number of hosts marked.
pub async fn request_all<'e>(db: impl PgExecutor<'e>) -> DbResult<u64> {
    Ok(
        sqlx::query("UPDATE agents SET assessment_requested_at = now() WHERE status = 'active'")
            .execute(db)
            .await?
            .rows_affected(),
    )
}

/// Ask for a fresh assessment of one host.
pub async fn request<'e>(db: impl PgExecutor<'e>, agent_id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE agents SET assessment_requested_at = now() WHERE id = $1 AND status = 'active'",
    )
    .bind(agent_id)
    .execute(db)
    .await?
    .rows_affected()
        == 1)
}

/// A host leased for assessment, with the request time it answers.
#[derive(Debug, Clone, FromRow)]
pub struct Claim {
    pub agent_id: Uuid,
    pub requested_at: OffsetDateTime,
}

/// Lease up to `limit` due hosts for `lease_secs`. Safe with several workers.
pub async fn claim_due(pool: &PgPool, limit: i64, lease_secs: i64) -> DbResult<Vec<Claim>> {
    Ok(sqlx::query_as::<_, Claim>(
        "UPDATE agents a SET assessment_claimed_until = now() + make_interval(secs => $2) \
         FROM (SELECT id FROM agents \
               WHERE assessment_requested_at IS NOT NULL AND status = 'active' \
                 AND (assessment_claimed_until IS NULL OR assessment_claimed_until < now()) \
               ORDER BY assessment_requested_at LIMIT $1 FOR UPDATE SKIP LOCKED) d \
         WHERE a.id = d.id RETURNING a.id AS agent_id, a.assessment_requested_at AS requested_at",
    )
    .bind(limit)
    .bind(lease_secs as f64)
    .fetch_all(pool)
    .await?)
}

// ------------------------------------------------------------ inputs

/// What the engine needs to know about a host.
#[derive(Debug, Clone)]
pub struct HostInput {
    pub distro_id: Option<String>,
    pub version_id: Option<String>,
    pub kernel_version: Option<String>,
    pub packages: Vec<Package>,
}

#[derive(FromRow)]
struct PkgRow {
    name: String,
    arch: String,
    epoch: i32,
    version: String,
    release: String,
    source_name: Option<String>,
    source_version: Option<String>,
    module: Option<String>,
}

pub async fn load_host(pool: &PgPool, agent_id: Uuid) -> DbResult<HostInput> {
    let (distro_id, version_id, kernel_version): (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT os.distro_id, os.version_id, a.kernel_version FROM agents a \
             LEFT JOIN operating_systems os ON os.id = a.operating_system_id WHERE a.id = $1",
        )
        .bind(agent_id)
        .fetch_optional(pool)
        .await?
        .ok_or(DbError::NotFound)?;
    let rows = sqlx::query_as::<_, PkgRow>(
        "SELECT name, arch, epoch, version, release, source_name, source_version, module FROM package_inventory \
         WHERE agent_id = $1",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    let packages = rows
        .into_iter()
        .map(|r| Package {
            name: r.name,
            epoch: u32::try_from(r.epoch).ok().filter(|e| *e > 0),
            version: r.version,
            release: r.release,
            arch: r.arch,
            repository: None,
            installed_at: None,
            source_name: r.source_name,
            source_version: r.source_version,
            module: r.module,
        })
        .collect();
    Ok(HostInput {
        distro_id,
        version_id,
        kernel_version,
        packages,
    })
}

/// Whether any advisory data exists for a release.
pub async fn has_advisory_data(pool: &PgPool, distro: &str, release: &str) -> DbResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM advisory_packages WHERE distro = $1 AND distro_version = $2)",
    )
    .bind(distro)
    .bind(release)
    .fetch_one(pool)
    .await?)
}

#[derive(FromRow)]
struct EntryRow {
    advisory_id: String,
    source: String,
    package: String,
    fixed_version: Option<String>,
    cve_ids: Vec<String>,
    summary: Option<String>,
}

/// Current (not withdrawn) advisory entries for these packages.
pub async fn load_entries(
    pool: &PgPool,
    distro: &str,
    release: &str,
    keys: &BTreeSet<String>,
) -> DbResult<Vec<AdvisoryEntry>> {
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let rows = sqlx::query_as::<_, EntryRow>(
        "SELECT ap.advisory_id, va.source, ap.package, ap.fixed_version, va.cve_ids, va.summary \
         FROM advisory_packages ap JOIN vendor_advisories va ON va.id = ap.advisory_id \
         WHERE ap.distro = $1 AND ap.distro_version = $2 AND ap.package = ANY($3) \
           AND va.withdrawn_at IS NULL AND cardinality(va.cve_ids) > 0",
    )
    .bind(distro)
    .bind(release)
    .bind(&keys)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| AdvisoryEntry {
            scope: Scope::of(r.fixed_version.as_deref(), r.summary.as_deref()),
            advisory_id: r.advisory_id,
            source: r.source,
            package: r.package,
            fixed_version: r.fixed_version,
            cve_ids: r.cve_ids,
        })
        .collect())
}

// ------------------------------------------------------------ results

/// Outcome of one host assessment.
pub enum Outcome<'a> {
    /// Findings for the host's release.
    Assessed {
        distro: &'a str,
        release: &'a str,
        findings: &'a [Finding],
        detail: String,
    },
    /// No advisory data set covers the host (`unsupported`) or none has been
    /// synchronised yet (`no_data`). Existing findings are left as they are.
    Unavailable { state: &'static str, detail: String },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SaveStats {
    /// Findings that were not open before this run.
    pub new: i64,
    /// Open findings this run no longer reproduced.
    pub resolved: i64,
    /// Open findings after this run.
    pub open: i64,
}

/// SQL rendering of an installed package's version, matching
/// `Package::evr` (epoch only when non-zero, release only when present).
const INSTALLED_EVR: &str = "(CASE WHEN p.epoch > 0 THEN p.epoch || ':' ELSE '' END) || p.version \
    || (CASE WHEN p.release = '' THEN '' ELSE '-' || p.release END)";

/// Store an assessment and release the host's lease. The pending request is
/// cleared only if no newer one arrived while the run was in progress.
pub async fn save(
    pool: &PgPool,
    agent_id: Uuid,
    requested_at: OffsetDateTime,
    outcome: Outcome<'_>,
) -> DbResult<SaveStats> {
    let mut tx = pool.begin().await?;
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM agents WHERE id = $1 FOR UPDATE")
        .bind(agent_id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(DbError::NotFound);
    }
    let mut stats = SaveStats::default();
    let (state, detail) = match outcome {
        Outcome::Unavailable { state, detail } => (state, detail),
        Outcome::Assessed {
            distro,
            release,
            findings,
            detail,
        } => {
            stats = store_findings(&mut tx, agent_id, distro, release, findings).await?;
            ("ok", detail)
        }
    };
    sqlx::query(
        "UPDATE agents SET assessed_at = now(), assessment_state = $2, assessment_detail = $3, \
           assessment_claimed_until = NULL, \
           assessment_requested_at = CASE WHEN assessment_requested_at <= $4 THEN NULL \
                                          ELSE assessment_requested_at END \
         WHERE id = $1",
    )
    .bind(agent_id)
    .bind(state)
    .bind(&detail)
    .bind(requested_at)
    .execute(&mut *tx)
    .await?;
    super::exceptions::mark(&mut tx, agent_id).await?;
    refresh_counts(&mut tx, agent_id).await?;
    tx.commit().await?;
    Ok(stats)
}

async fn store_findings(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: Uuid,
    distro: &str,
    release: &str,
    findings: &[Finding],
) -> DbResult<SaveStats> {
    sqlx::query(
        "CREATE TEMP TABLE va_in (cve_id TEXT, package TEXT, arch TEXT, installed_version TEXT, \
           fixed_version TEXT, fix_available BOOLEAN, fix_sub BOOLEAN, state TEXT, confidence TEXT, notes JSONB, \
           evidence JSONB) ON COMMIT DROP",
    )
    .execute(&mut **tx)
    .await?;
    for chunk in findings.chunks(2000) {
        let col = |f: fn(&Finding) -> String| chunk.iter().map(f).collect::<Vec<_>>();
        let json = |v: serde_json::Result<serde_json::Value>| {
            v.map_err(|e| DbError::Constraint(e.to_string()))
        };
        let mut notes = Vec::with_capacity(chunk.len());
        let mut evidence = Vec::with_capacity(chunk.len());
        for f in chunk {
            notes.push(json(serde_json::to_value(&f.notes))?);
            evidence.push(json(serde_json::to_value(&f.evidence))?);
        }
        sqlx::query(
            "INSERT INTO va_in SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], \
               $5::text[], $6::bool[], $11::bool[], $7::text[], $8::text[], $9::jsonb[], $10::jsonb[])",
        )
        .bind(col(|f| f.cve_id.clone()))
        .bind(col(|f| f.package.clone()))
        .bind(col(|f| f.arch.clone()))
        .bind(col(|f| f.installed_version.clone()))
        .bind(chunk.iter().map(|f| f.fixed_version.clone()).collect::<Vec<_>>())
        .bind(chunk.iter().map(|f| f.fix_available).collect::<Vec<_>>())
        .bind(col(|f| f.state.as_str().to_owned()))
        .bind(col(|f| f.confidence.as_str().to_owned()))
        .bind(notes)
        .bind(evidence)
        .bind(
            chunk
                .iter()
                .map(|f| f.fix_requires_subscription)
                .collect::<Vec<_>>(),
        )
        .execute(&mut **tx)
        .await?;
    }
    // Advisory CVE ids normally already have a catalogue row; add any that
    // do not (valid ids only) so the foreign key holds.
    sqlx::query("DELETE FROM va_in WHERE cve_id !~ '^CVE-[0-9]{4}-[0-9]{4,19}$'")
        .execute(&mut **tx)
        .await?;
    sqlx::query("CREATE INDEX ON va_in (cve_id, package, arch)")
        .execute(&mut **tx)
        .await?;
    let missing: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM va_in i WHERE NOT EXISTS (SELECT 1 FROM cves c WHERE c.id = i.cve_id))",
    )
    .fetch_one(&mut **tx)
    .await?;
    if missing {
        super::cves::lock_catalogue(tx).await?;
        sqlx::query(
            "INSERT INTO cves (id) SELECT DISTINCT cve_id FROM va_in ON CONFLICT (id) DO NOTHING",
        )
        .execute(&mut **tx)
        .await?;
    }

    let new: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM va_in i WHERE NOT EXISTS (SELECT 1 FROM vulnerability_assessments v \
           WHERE v.agent_id = $1 AND v.cve_id = i.cve_id AND v.package = i.package \
             AND v.arch = i.arch AND v.resolved_at IS NULL)",
    )
    .bind(agent_id)
    .fetch_one(&mut **tx)
    .await?;

    let resolved = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE vulnerability_assessments v SET state = 'fixed', resolved_at = now(), \
           resolution = CASE \
             WHEN NOT EXISTS (SELECT 1 FROM package_inventory p WHERE p.agent_id = v.agent_id \
                              AND p.name = v.package AND p.arch = v.arch) THEN 'package_removed' \
             WHEN NOT EXISTS (SELECT 1 FROM package_inventory p WHERE p.agent_id = v.agent_id \
                              AND p.name = v.package AND p.arch = v.arch \
                              AND {INSTALLED_EVR} = v.installed_version) THEN 'package_updated' \
             ELSE 'no_longer_listed' END \
         WHERE v.agent_id = $1 AND v.resolved_at IS NULL AND NOT EXISTS ( \
           SELECT 1 FROM va_in i WHERE i.cve_id = v.cve_id AND i.package = v.package AND i.arch = v.arch)"
    )))
    .bind(agent_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();

    // A finding that reappears after being resolved is a new detection.
    sqlx::query(
        "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, \
           fixed_version, fix_available, fix_requires_subscription, state, confidence, distro, \
           distro_version, notes) \
         SELECT DISTINCT ON (i.cve_id, i.package, i.arch) $1, i.cve_id, i.package, i.arch, \
           i.installed_version, i.fixed_version, i.fix_available, i.fix_sub, i.state, i.confidence, $2, $3, \
           ARRAY(SELECT jsonb_array_elements_text(i.notes)) FROM va_in i \
         ON CONFLICT (agent_id, cve_id, package, arch) DO UPDATE SET \
           installed_version = EXCLUDED.installed_version, fixed_version = EXCLUDED.fixed_version, \
           fix_available = EXCLUDED.fix_available, \
           fix_available_at = CASE \
             WHEN NOT EXCLUDED.fix_available THEN NULL \
             WHEN vulnerability_assessments.resolved_at IS NULL \
               AND NOT vulnerability_assessments.fix_available THEN now() \
             ELSE vulnerability_assessments.fix_available_at END, \
           fix_requires_subscription = EXCLUDED.fix_requires_subscription, state = EXCLUDED.state, \
           confidence = EXCLUDED.confidence, distro = EXCLUDED.distro, \
           distro_version = EXCLUDED.distro_version, notes = EXCLUDED.notes, \
           last_detected_at = now(), \
           first_detected_at = CASE WHEN vulnerability_assessments.resolved_at IS NULL \
             THEN vulnerability_assessments.first_detected_at ELSE now() END, \
           resolved_at = NULL, resolution = NULL \
         WHERE vulnerability_assessments.resolved_at IS NOT NULL \
            OR (vulnerability_assessments.installed_version, vulnerability_assessments.fixed_version, \
                vulnerability_assessments.fix_available, vulnerability_assessments.fix_requires_subscription, \
                vulnerability_assessments.state, vulnerability_assessments.confidence, \
                vulnerability_assessments.distro, vulnerability_assessments.distro_version, \
                vulnerability_assessments.notes) \
               IS DISTINCT FROM (EXCLUDED.installed_version, EXCLUDED.fixed_version, EXCLUDED.fix_available, \
                EXCLUDED.fix_requires_subscription, EXCLUDED.state, EXCLUDED.confidence, EXCLUDED.distro, \
                EXCLUDED.distro_version, EXCLUDED.notes)",
    )
    .bind(agent_id)
    .bind(distro)
    .bind(release)
    .execute(&mut **tx)
    .await?;

    // Evidence is diffed, not rewritten: an unchanged host keeps its rows,
    // which matters at thousands of findings per host.
    sqlx::query(
        "CREATE TEMP TABLE ev_in ON COMMIT DROP AS \
         SELECT DISTINCT ON (v.id, ev->>'advisory_id', ev->>'advisory_package') v.id AS assessment_id, \
           ev->>'advisory_id' AS advisory_id, ev->>'source' AS source, \
           ev->>'advisory_package' AS advisory_package, ev->>'fixed_version' AS fixed_version, \
           ev->>'verdict' AS verdict \
         FROM va_in i JOIN vulnerability_assessments v ON v.agent_id = $1 AND v.cve_id = i.cve_id \
           AND v.package = i.package AND v.arch = i.arch \
         CROSS JOIN LATERAL jsonb_array_elements(i.evidence) ev",
    )
    .bind(agent_id)
    .execute(&mut **tx)
    .await?;
    // Temp tables have no statistics; without them the anti-join below is
    // planned as a nested loop (300 ms per host at 10,000 evidence rows).
    sqlx::query("CREATE INDEX ON ev_in (assessment_id, advisory_id, advisory_package)")
        .execute(&mut **tx)
        .await?;
    sqlx::query("ANALYZE ev_in").execute(&mut **tx).await?;
    sqlx::query(
        // Driven by an id array so the planner uses the evidence primary key;
        // a join here was planned as a scan of the whole evidence table.
        "DELETE FROM vulnerability_evidence e \
         WHERE e.assessment_id = ANY (ARRAY(SELECT id FROM vulnerability_assessments \
                                            WHERE agent_id = $1 AND resolved_at IS NULL)) \
           AND NOT EXISTS (SELECT 1 FROM ev_in n WHERE n.assessment_id = e.assessment_id \
             AND n.advisory_id = e.advisory_id AND n.advisory_package = e.advisory_package)",
    )
    .bind(agent_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO vulnerability_evidence (assessment_id, advisory_id, source, advisory_package, \
           fixed_version, verdict) \
         SELECT assessment_id, advisory_id, source, advisory_package, fixed_version, verdict FROM ev_in \
         ON CONFLICT (assessment_id, advisory_id, advisory_package) DO UPDATE SET \
           source = EXCLUDED.source, fixed_version = EXCLUDED.fixed_version, verdict = EXCLUDED.verdict \
         WHERE (vulnerability_evidence.source, vulnerability_evidence.fixed_version, vulnerability_evidence.verdict) \
           IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.fixed_version, EXCLUDED.verdict)",
    )
    .execute(&mut **tx)
    .await?;

    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vulnerability_assessments WHERE agent_id = $1 AND resolved_at IS NULL",
    )
    .bind(agent_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(SaveStats {
        new,
        resolved: i64::try_from(resolved).unwrap_or(i64::MAX),
        open,
    })
}

/// Record a failed assessment. The request stays pending and the host is
/// retried after `retry_secs`.
pub async fn fail(pool: &PgPool, agent_id: Uuid, error: &str, retry_secs: i64) -> DbResult<()> {
    sqlx::query(
        "UPDATE agents SET assessment_state = 'error', assessment_detail = $2, \
           assessment_claimed_until = now() + make_interval(secs => $3) WHERE id = $1",
    )
    .bind(agent_id)
    .bind(error)
    .bind(retry_secs as f64)
    .execute(pool)
    .await?;
    Ok(())
}

/// Delete resolved findings older than `days` (with their evidence).
pub async fn purge_resolved_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM vulnerability_assessments \
         WHERE resolved_at IS NOT NULL AND resolved_at < now() - make_interval(days => $1)",
    )
    .bind(i32::try_from(days).unwrap_or(i32::MAX))
    .execute(pool)
    .await?
    .rows_affected())
}

// ------------------------------------------------------------ risk

#[derive(FromRow)]
struct RiskRow {
    id: i64,
    cvss_score: Option<f64>,
    vendor_severity: Option<String>,
    epss_score: Option<f32>,
    kev: bool,
    kev_ransomware: Option<bool>,
    criticality: String,
    internet_exposed: Option<bool>,
    fix_available: bool,
    fix_requires_subscription: bool,
    state: String,
    first_detected_at: OffsetDateTime,
    risk_score: Option<i16>,
    risk_level: Option<String>,
    risk_factors: sqlx::types::Json<serde_json::Value>,
    sla_due_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RescoreStats {
    pub scored: u64,
    pub changed: u64,
}

/// Recompute the platform risk of a host's open findings from current
/// source data and host context. Only changed rows are written.
pub async fn rescore_host(pool: &PgPool, agent_id: Uuid, sla: &Sla) -> DbResult<RescoreStats> {
    let mut tx = pool.begin().await?;
    // The same lock as an assessment, so the counts below are never older
    // than what another transaction just wrote.
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query_as::<_, RiskRow>(
        // Highest vendor severity per finding, aggregated once per host
        // (a correlated subquery per row was ~50x slower on real data).
        "SELECT v.id, c.cvss_score::float8 AS cvss_score, \
           (ARRAY['critical', 'important', 'moderate', 'low'])[vs.rank + 1] AS vendor_severity, \
           c.epss_score, c.kev, c.kev_ransomware, a.criticality, a.internet_exposed, v.fix_available, \
           v.fix_requires_subscription, v.state, v.first_detected_at, v.risk_score, v.risk_level, \
           v.risk_factors, v.sla_due_at \
         FROM vulnerability_assessments v JOIN cves c ON c.id = v.cve_id JOIN agents a ON a.id = v.agent_id \
         LEFT JOIN (SELECT e.assessment_id, min(CASE va.severity WHEN 'critical' THEN 0 WHEN 'important' THEN 1 \
                      WHEN 'moderate' THEN 2 ELSE 3 END) AS rank \
                    FROM vulnerability_evidence e \
                    JOIN vulnerability_assessments v2 ON v2.id = e.assessment_id \
                      AND v2.agent_id = $1 AND v2.resolved_at IS NULL \
                    JOIN vendor_advisories va ON va.id = e.advisory_id \
                    WHERE va.severity IS NOT NULL GROUP BY e.assessment_id) vs ON vs.assessment_id = v.id \
         WHERE v.agent_id = $1 AND v.resolved_at IS NULL",
    )
    .bind(agent_id)
    .fetch_all(&mut *tx)
    .await?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut ids = Vec::new();
    let mut scores = Vec::new();
    let mut levels = Vec::new();
    let mut factors = Vec::new();
    let mut dues = Vec::new();
    for r in &rows {
        let risk = risk::score(
            &RiskInput {
                cvss: r.cvss_score,
                vendor_severity: r.vendor_severity.as_deref(),
                epss: r.epss_score,
                kev: r.kev,
                kev_ransomware: r.kev_ransomware,
                criticality: Criticality::parse(&r.criticality).unwrap_or(Criticality::Medium),
                internet_exposed: r.internet_exposed,
                fix_available: r.fix_available,
                fix_requires_subscription: r.fix_requires_subscription,
                state: &r.state,
                first_detected_at: r.first_detected_at.unix_timestamp(),
                now,
            },
            sla,
        );
        let f =
            serde_json::to_value(&risk.factors).map_err(|e| DbError::Constraint(e.to_string()))?;
        let due = OffsetDateTime::from_unix_timestamp(risk.sla_due_at).ok();
        let unchanged = r.risk_score == Some(i16::from(risk.score))
            && r.risk_level.as_deref() == Some(risk.level.as_str())
            && r.sla_due_at == due
            && r.risk_factors.0 == f;
        if unchanged {
            continue;
        }
        ids.push(r.id);
        scores.push(i16::from(risk.score));
        levels.push(risk.level.as_str());
        factors.push(f);
        dues.push(due);
    }
    for i in (0..ids.len()).step_by(2000) {
        let j = (i + 2000).min(ids.len());
        sqlx::query(
            "UPDATE vulnerability_assessments v SET risk_score = u.s, risk_level = u.l, \
               risk_factors = u.f, sla_due_at = u.d \
             FROM unnest($1::bigint[], $2::int2[], $3::text[], $4::jsonb[], $5::timestamptz[]) AS u(id, s, l, f, d) \
             WHERE v.id = u.id",
        )
        .bind(&ids[i..j])
        .bind(&scores[i..j])
        .bind(&levels[i..j])
        .bind(&factors[i..j])
        .bind(&dues[i..j])
        .execute(&mut *tx)
        .await?;
    }
    refresh_counts(&mut tx, agent_id).await?;
    tx.commit().await?;
    Ok(RescoreStats {
        scored: rows.len() as u64,
        changed: ids.len() as u64,
    })
}

/// The counts on the host's row, without accepted findings.
async fn refresh_counts(conn: &mut PgConnection, agent_id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE agents a SET vulnerability_count = s.open, cve_count = s.cves, accepted_count = s.accepted, \
           max_risk_score = COALESCE(s.max_score, 0), risk_critical_count = s.crit, \
           risk_high_count = s.high, sla_overdue_count = s.overdue \
         FROM (SELECT count(*) FILTER (WHERE exception_id IS NULL) AS open, \
                 count(DISTINCT cve_id) FILTER (WHERE exception_id IS NULL) AS cves, \
                 count(*) FILTER (WHERE exception_id IS NOT NULL) AS accepted, \
                 max(risk_score) FILTER (WHERE exception_id IS NULL) AS max_score, \
                 count(*) FILTER (WHERE exception_id IS NULL AND risk_level = 'critical') AS crit, \
                 count(*) FILTER (WHERE exception_id IS NULL AND risk_level = 'high') AS high, \
                 count(*) FILTER (WHERE exception_id IS NULL AND sla_due_at < now()) AS overdue \
               FROM vulnerability_assessments WHERE agent_id = $1 AND resolved_at IS NULL) s \
         WHERE a.id = $1",
    )
    .bind(agent_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Apply the exceptions in force to a host's findings and counts.
pub async fn apply_exceptions(pool: &PgPool, agent_id: Uuid) -> DbResult<u64> {
    let mut tx = pool.begin().await?;
    // The same lock order as an assessment.
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;
    let changed = super::exceptions::mark(&mut tx, agent_id).await?;
    if changed > 0 {
        refresh_counts(&mut tx, agent_id).await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// The SLA policy from configuration.
pub fn sla_from(cfg: &invoker_config::SlaConfig) -> Sla {
    Sla {
        critical_days: cfg.critical_days,
        high_days: cfg.high_days,
        medium_days: cfg.medium_days,
        low_days: cfg.low_days,
    }
}

/// Rescore every active host (after KEV, EPSS or NVD changes, and daily so
/// SLA deadlines are reflected).
pub async fn rescore_all(pool: &PgPool, sla: &Sla) -> DbResult<RescoreStats> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM agents WHERE status = 'active' AND vulnerability_count + accepted_count > 0 ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    let mut total = RescoreStats::default();
    for id in ids {
        let s = rescore_host(pool, id, sla).await?;
        total.scored += s.scored;
        total.changed += s.changed;
    }
    Ok(total)
}

/// Set a host's business context. Returns false when the host does not exist.
pub async fn set_host_context<'e>(
    db: impl PgExecutor<'e>,
    agent_id: Uuid,
    criticality: Option<&str>,
    internet_exposed: Option<Option<bool>>,
) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE agents SET criticality = COALESCE($2, criticality), \
           internet_exposed = CASE WHEN $3 THEN $4 ELSE internet_exposed END, updated_at = now() \
         WHERE id = $1",
    )
    .bind(agent_id)
    .bind(criticality)
    .bind(internet_exposed.is_some())
    .bind(internet_exposed.flatten())
    .execute(db)
    .await?
    .rows_affected()
        == 1)
}

// ------------------------------------------------------------ read model

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostVulnerability {
    pub id: i64,
    pub cve_id: String,
    pub package: String,
    pub arch: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub fix_available: bool,
    /// The only fix is an Ubuntu Pro (ESM) build.
    pub fix_requires_subscription: bool,
    /// `vulnerable`, `potentially_affected`, `unknown` or `fixed`.
    pub state: String,
    pub confidence: String,
    pub distro: String,
    pub distro_version: String,
    pub notes: Vec<String>,
    /// Platform risk (0-100) and level; null until first scored.
    pub risk_score: Option<i16>,
    pub risk_level: Option<String>,
    /// Itemised explanation of the risk score.
    #[schema(value_type = Vec<Object>)]
    pub risk_factors: sqlx::types::Json<serde_json::Value>,
    /// Remediation target under the configured SLA for the risk level.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub sla_due_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub first_detected_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_detected_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub resolved_at: Option<OffsetDateTime>,
    pub resolution: Option<String>,
    /// The approved exception that covers this open finding, and its end.
    pub exception_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub accepted_until: Option<OffsetDateTime>,
    // Source scores, as published.
    pub description: Option<String>,
    pub cvss_score: Option<f64>,
    pub severity: Option<String>,
    pub epss_score: Option<f32>,
    pub kev: bool,
    /// Advisory entries behind the finding.
    #[schema(value_type = Vec<Object>)]
    pub evidence: sqlx::types::Json<serde_json::Value>,
    /// Whether the host's own repositories offer the fix, as of its last
    /// report. Null when that is unknown or there is no fix to look for.
    #[sqlx(default)]
    pub fix_in_repositories: Option<bool>,
    /// When the host last downloaded the metadata of its repositories.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub repositories_refreshed_at: Option<OffsetDateTime>,
    #[serde(skip)]
    offered_version: Option<String>,
    #[serde(skip)]
    updates_known: bool,
}

/// Whether an update the repositories offer contains the fix.
fn offers_fix(distro: &str, offered: Option<&str>, fixed: &str) -> bool {
    let Some(offered) = offered else {
        return false;
    };
    // Debian advisories name source versions, which binary packages may not
    // share, so there any offered update counts.
    if matches!(distro, "debian" | "ubuntu") {
        return true;
    }
    invoker_package_inventory::compare(PackageFormat::Rpm, offered, fixed)
        .map_or(true, |o| o.is_ge())
}

/// Filters for a host's findings.
#[derive(Clone, Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct VulnFilter {
    /// `open` (default, without accepted ones), `accepted`, `resolved` or `all`.
    pub status: Option<String>,
    /// CVE id prefix, package name or description text.
    pub search: Option<String>,
    pub severity: Option<String>,
    pub kev: Option<bool>,
    pub fix_available: Option<bool>,
    /// Platform risk level.
    pub risk_level: Option<String>,
    /// Only findings past (true) or within (false) their SLA target.
    pub overdue: Option<bool>,
    /// `risk` (default), `severity`, `epss`, `detected`, `due`, `cve`, `package`.
    pub sort: Option<String>,
}

pub const VULN_SORTS: &[&str] = &[
    "risk", "severity", "epss", "detected", "due", "cve", "package",
];

fn order_for(sort: Option<&str>) -> &'static str {
    match sort.unwrap_or("risk") {
        "severity" => {
            "c.kev DESC, c.cvss_score DESC NULLS LAST, c.epss_score DESC NULLS LAST, v.id"
        }
        "due" => "v.sla_due_at NULLS LAST, v.risk_score DESC NULLS LAST, v.id",
        "epss" => "c.epss_score DESC NULLS LAST, v.id",
        "detected" => "v.first_detected_at DESC, v.id",
        "cve" => "substr(v.cve_id, 5, 4) DESC, length(v.cve_id) DESC, v.cve_id DESC, v.id",
        "package" => "v.package, v.cve_id, v.id",
        _ => "v.risk_score DESC NULLS LAST, c.kev DESC, c.epss_score DESC NULLS LAST, v.id",
    }
}

const VULN_COLS: &str = "v.id, v.cve_id, v.package, v.arch, v.installed_version, v.fixed_version, \
    v.fix_available, v.fix_requires_subscription, v.state, v.confidence, v.distro, v.distro_version, v.notes, \
    v.risk_score, v.risk_level, v.risk_factors, v.sla_due_at, v.first_detected_at, \
    CASE WHEN v.resolved_at IS NULL \
      THEN GREATEST(v.last_detected_at, (SELECT ag.assessed_at FROM agents ag WHERE ag.id = v.agent_id AND ag.assessment_state = 'ok')) \
      ELSE v.last_detected_at END AS last_detected_at, \
    v.resolved_at, v.resolution, \
    CASE WHEN v.resolved_at IS NULL THEN v.exception_id END AS exception_id, \
    CASE WHEN v.resolved_at IS NULL THEN \
      (SELECT x.expires_at FROM vulnerability_exceptions x WHERE x.id = v.exception_id) END AS accepted_until, left(c.description, 300) AS description, \
    c.cvss_score::float8 AS cvss_score, c.severity, c.epss_score, c.kev, \
    COALESCE((SELECT jsonb_agg(jsonb_build_object('advisory_id', e.advisory_id, 'source', e.source, \
      'advisory_package', e.advisory_package, 'fixed_version', e.fixed_version, 'verdict', e.verdict) \
      ORDER BY e.advisory_id) FROM vulnerability_evidence e WHERE e.assessment_id = v.id), '[]'::jsonb) AS evidence, \
    (SELECT pu.version FROM package_updates pu WHERE pu.agent_id = v.agent_id AND pu.name = v.package \
      AND pu.arch = v.arch) AS offered_version, \
    host.updates_refreshed_at AS repositories_refreshed_at, \
    COALESCE(host.updates_state = 'ok', false) AS updates_known";

pub async fn list_for_host(
    pool: &PgPool,
    agent_id: Uuid,
    f: &VulnFilter,
    page: PageRequest,
) -> DbResult<Page<HostVulnerability>> {
    let page = page.clamped();
    query_findings(pool, agent_id, f, page).await
}

/// Most rows one export returns; the dashboard says when it was cut.
pub const EXPORT_MAX_ROWS: i64 = 20_000;

/// Findings for an export: same filters and order as [`list_for_host`],
/// up to [`EXPORT_MAX_ROWS`].
pub async fn export_for_host(
    pool: &PgPool,
    agent_id: Uuid,
    f: &VulnFilter,
) -> DbResult<Page<HostVulnerability>> {
    let page = PageRequest {
        limit: EXPORT_MAX_ROWS,
        offset: 0,
    };
    query_findings(pool, agent_id, f, page).await
}

async fn query_findings(
    pool: &PgPool,
    agent_id: Uuid,
    f: &VulnFilter,
    page: PageRequest,
) -> DbResult<Page<HostVulnerability>> {
    let search = f.search.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let pattern = search.map(like_pattern);
    let status = f.status.as_deref().unwrap_or("open");
    const WHERE: &str = " FROM vulnerability_assessments v JOIN cves c ON c.id = v.cve_id \
        JOIN agents host ON host.id = v.agent_id \
        WHERE v.agent_id = $1 \
        AND ($2 = 'all' OR ($2 = 'open' AND v.resolved_at IS NULL AND v.exception_id IS NULL) \
          OR ($2 = 'accepted' AND v.resolved_at IS NULL AND v.exception_id IS NOT NULL) OR ($2 = 'resolved' AND v.resolved_at IS NOT NULL)) \
        AND ($3::text IS NULL OR v.cve_id ILIKE $3 OR v.package ILIKE $3 OR c.description ILIKE $3) \
        AND ($4::text IS NULL OR c.severity = $4) AND ($5::bool IS NULL OR c.kev = $5) \
        AND ($6::bool IS NULL OR v.fix_available = $6) \
        AND ($9::text IS NULL OR v.risk_level = $9) \
        AND ($10::bool IS NULL OR (v.resolved_at IS NULL AND v.exception_id IS NULL AND v.sla_due_at < now()) = $10)";
    let order = order_for(f.sort.as_deref());
    let mut items = sqlx::query_as::<_, HostVulnerability>(sqlx::AssertSqlSafe(format!(
        "SELECT {VULN_COLS}{WHERE} ORDER BY {order} LIMIT $7 OFFSET $8"
    )))
    .bind(agent_id)
    .bind(status)
    .bind(&pattern)
    .bind(f.severity.as_deref())
    .bind(f.kev)
    .bind(f.fix_available)
    .bind(page.limit)
    .bind(page.offset)
    .bind(f.risk_level.as_deref())
    .bind(f.overdue)
    .fetch_all(pool)
    .await?;
    for v in &mut items {
        if let Some(fixed) = v.fixed_version.as_deref()
            && v.updates_known
            && v.fix_available
            && v.resolved_at.is_none()
        {
            v.fix_in_repositories =
                Some(offers_fix(&v.distro, v.offered_version.as_deref(), fixed));
        }
    }
    // $7/$8 (limit/offset) are unused by the count but keep the numbering.
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*){WHERE} AND $7::bigint IS NOT NULL AND $8::bigint IS NOT NULL"
    )))
    .bind(agent_id)
    .bind(status)
    .bind(&pattern)
    .bind(f.severity.as_deref())
    .bind(f.kev)
    .bind(f.fix_available)
    .bind(page.limit)
    .bind(page.offset)
    .bind(f.risk_level.as_deref())
    .bind(f.overdue)
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// A host affected by one CVE.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AffectedHost {
    pub agent_id: Uuid,
    pub hostname: String,
    pub os_name: Option<String>,
    pub package: String,
    pub arch: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub fix_available: bool,
    pub fix_requires_subscription: bool,
    pub state: String,
    pub confidence: String,
    pub risk_score: Option<i16>,
    pub risk_level: Option<String>,
    pub criticality: String,
    /// Covered by an approved exception.
    pub accepted: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub first_detected_at: OffsetDateTime,
}

pub async fn affected_hosts(
    pool: &PgPool,
    cve_id: &str,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<AffectedHost>> {
    let page = page.clamped();
    const FROM: &str = " FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
        LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
        WHERE v.cve_id = $1 AND v.resolved_at IS NULL AND a.status = 'active' \
          AND ($2::uuid[] IS NULL OR a.id = ANY($2))";
    let items = sqlx::query_as::<_, AffectedHost>(sqlx::AssertSqlSafe(format!(
        "SELECT v.agent_id, a.hostname, os.name AS os_name, v.package, v.arch, v.installed_version, \
           v.fixed_version, v.fix_available, v.fix_requires_subscription, v.state, v.confidence, \
           v.risk_score, v.risk_level, a.criticality, v.exception_id IS NOT NULL AS accepted, v.first_detected_at{FROM} \
         ORDER BY v.exception_id IS NOT NULL, v.risk_score DESC NULLS LAST, lower(a.hostname), v.package LIMIT $3 OFFSET $4"
    )))
    .bind(cve_id)
    .bind(allowed)
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*){FROM}")))
        .bind(cve_id)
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

/// Fleet-wide vulnerability counts (open findings on active hosts).
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct VulnSummary {
    /// Distinct CVEs with at least one open finding.
    pub cves: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    /// CVEs without a CVSS score from NVD yet.
    pub unscored: i64,
    pub kev: i64,
    /// CVEs with a publicly available vendor fix for at least one affected host.
    pub fixable: i64,
    /// CVEs whose only fixes need a subscription (Ubuntu Pro / ESM).
    pub fixable_with_subscription: i64,
    /// Open findings (host, CVE, package).
    pub findings: i64,
    pub affected_hosts: i64,
    pub resolved_30d: i64,
    /// Open findings covered by an approved exception; no other count has them.
    pub accepted: i64,
    pub hosts_assessed: i64,
    /// Open findings by platform risk level, and past their SLA target.
    pub risk_critical: i64,
    pub risk_high: i64,
    pub risk_medium: i64,
    pub risk_low: i64,
    pub overdue: i64,
    /// Active hosts whose assessment is unsupported, has no data or failed.
    pub hosts_unassessed: i64,
}

/// Counts over the hosts in `allowed`, or all hosts.
pub async fn summary(pool: &PgPool, allowed: Option<&[Uuid]>) -> DbResult<VulnSummary> {
    Ok(sqlx::query_as::<_, VulnSummary>(
        "WITH h AS (SELECT id, status, assessment_state FROM agents WHERE $1::uuid[] IS NULL OR id = ANY($1)), \
              per_cve AS (SELECT v.cve_id, count(*) AS findings, \
                bool_or(v.fix_available AND NOT v.fix_requires_subscription) AS fixable, \
                bool_or(v.fix_requires_subscription) AS sub_fix, \
                count(*) FILTER (WHERE v.risk_level = 'critical') AS critical, \
                count(*) FILTER (WHERE v.risk_level = 'high') AS high, \
                count(*) FILTER (WHERE v.risk_level = 'medium') AS medium, \
                count(*) FILTER (WHERE v.risk_level = 'low') AS low, \
                count(*) FILTER (WHERE v.sla_due_at < now()) AS overdue \
                FROM vulnerability_assessments v JOIN h ON h.id = v.agent_id \
                WHERE v.resolved_at IS NULL AND v.exception_id IS NULL AND h.status = 'active' GROUP BY v.cve_id) \
         SELECT count(*) AS cves, \
           count(*) FILTER (WHERE c.severity = 'critical') AS critical, \
           count(*) FILTER (WHERE c.severity = 'high') AS high, \
           count(*) FILTER (WHERE c.severity = 'medium') AS medium, \
           count(*) FILTER (WHERE c.severity IN ('low', 'none')) AS low, \
           count(*) FILTER (WHERE c.severity IS NULL) AS unscored, \
           count(*) FILTER (WHERE c.kev) AS kev, \
           count(*) FILTER (WHERE p.fixable) AS fixable, \
           count(*) FILTER (WHERE p.sub_fix AND NOT p.fixable) AS fixable_with_subscription, \
           COALESCE(sum(p.findings), 0)::bigint AS findings, \
           (SELECT count(*) FROM h WHERE status = 'active' AND EXISTS (SELECT 1 FROM vulnerability_assessments v \
              WHERE v.agent_id = h.id AND v.resolved_at IS NULL AND v.exception_id IS NULL)) AS affected_hosts, \
           (SELECT count(*) FROM vulnerability_assessments v JOIN h ON h.id = v.agent_id \
              WHERE v.resolved_at > now() - interval '30 days') AS resolved_30d, \
           (SELECT count(*) FROM vulnerability_assessments v JOIN h ON h.id = v.agent_id \
              WHERE v.resolved_at IS NULL AND v.exception_id IS NOT NULL AND h.status = 'active') AS accepted, \
           (SELECT count(*) FROM h WHERE status = 'active' AND assessment_state = 'ok') AS hosts_assessed, \
           COALESCE(sum(p.critical), 0)::bigint AS risk_critical, \
           COALESCE(sum(p.high), 0)::bigint AS risk_high, \
           COALESCE(sum(p.medium), 0)::bigint AS risk_medium, \
           COALESCE(sum(p.low), 0)::bigint AS risk_low, \
           COALESCE(sum(p.overdue), 0)::bigint AS overdue, \
           (SELECT count(*) FROM h WHERE status = 'active' \
              AND (assessment_state IS NULL OR assessment_state <> 'ok')) AS hosts_unassessed \
         FROM per_cve p JOIN cves c ON c.id = p.cve_id",
    )
    .bind(allowed)
    .fetch_one(pool)
    .await?)
}

/// One CVE with open findings somewhere in the fleet.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct FleetVulnerability {
    pub cve_id: String,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f32>,
    pub kev: bool,
    /// Affected hosts and findings (host and package pairs) after filters.
    pub hosts: i64,
    pub findings: i64,
    pub max_risk_score: Option<i16>,
    /// `available` (every finding has a public fix), `partial`,
    /// `subscription` (fixes only in subscription repositories) or `none`.
    pub remediation: String,
    pub overdue: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub first_detected_at: OffsetDateTime,
    /// Up to three affected packages, and how many there are.
    pub packages: Vec<String>,
    pub package_count: i64,
    /// Up to three fixed versions; releases have different ones.
    pub fixed_versions: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct FleetVulnFilter {
    /// Match on CVE id or package name.
    pub search: Option<String>,
    /// CVSS severity: critical, high, medium, low or unscored.
    pub severity: Option<String>,
    pub kev: Option<bool>,
    /// Only findings with (or without) a released fix.
    pub fix_available: Option<bool>,
    /// Distribution id, e.g. `ubuntu`.
    pub os_distro: Option<String>,
    pub agent_id: Option<Uuid>,
    /// `risk` (default), `cvss`, `epss`, `hosts`, `newest` or `cve`.
    pub sort: Option<String>,
}

/// CVEs with open findings on active hosts.
pub async fn list_fleet(
    pool: &PgPool,
    f: &FleetVulnFilter,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
) -> DbResult<Page<FleetVulnerability>> {
    #[derive(FromRow)]
    struct Row {
        #[sqlx(flatten)]
        vuln: FleetVulnerability,
        total: i64,
    }
    let page = page.clamped();
    let pattern = f
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    // ORDER BY from a fixed allow-list; ties always end on the CVE id.
    let order = match f.sort.as_deref() {
        Some("cvss") => "cvss_score DESC NULLS LAST, max_risk_score DESC NULLS LAST, cve_id DESC",
        Some("epss") => "epss_score DESC NULLS LAST, cve_id DESC",
        Some("hosts") => "hosts DESC, max_risk_score DESC NULLS LAST, cve_id DESC",
        Some("newest") => "first_detected_at DESC, cve_id DESC",
        Some("cve") => "cve_id DESC",
        _ => "max_risk_score DESC NULLS LAST, hosts DESC, cve_id DESC",
    };
    const OPEN: &str = "FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
        LEFT JOIN operating_systems os ON os.id = a.operating_system_id \
        WHERE v.resolved_at IS NULL AND v.exception_id IS NULL AND a.status = 'active' \
          AND ($1::text IS NULL OR v.cve_id ILIKE $1 OR v.package ILIKE $1) \
          AND ($2::bool IS NULL OR v.fix_available = $2) \
          AND ($3::text IS NULL OR os.distro_id = $3) \
          AND ($4::uuid IS NULL OR v.agent_id = $4) \
          AND ($9::uuid[] IS NULL OR v.agent_id = ANY($9))";
    let sql = format!(
        "WITH g AS (SELECT v.cve_id, count(DISTINCT v.agent_id) AS hosts, count(*) AS findings, \
                max(v.risk_score) AS max_risk_score, \
                CASE WHEN bool_and(v.fix_available AND NOT v.fix_requires_subscription) THEN 'available' \
                     WHEN bool_or(v.fix_available AND NOT v.fix_requires_subscription) THEN 'partial' \
                     WHEN bool_or(v.fix_requires_subscription) THEN 'subscription' ELSE 'none' END AS remediation, \
                count(*) FILTER (WHERE v.sla_due_at < now()) AS overdue, \
                min(v.first_detected_at) AS first_detected_at \
              {OPEN} GROUP BY v.cve_id), \
              p AS (SELECT g.*, c.severity, c.cvss_score::float8 AS cvss_score, c.epss_score, c.kev, \
                count(*) OVER () AS total \
              FROM g JOIN cves c ON c.id = g.cve_id \
              WHERE ($5::text IS NULL OR c.severity = $5 OR ($5 = 'unscored' AND c.severity IS NULL) \
                  OR ($5 = 'low' AND c.severity = 'none')) \
                AND ($6::bool IS NULL OR c.kev = $6) \
              ORDER BY {order} LIMIT $7 OFFSET $8) \
         SELECT p.*, d.packages[1:3] AS packages, COALESCE(cardinality(d.packages), 0)::bigint AS package_count, \
           COALESCE(d.fixed[1:3], '{{}}') AS fixed_versions \
         FROM p CROSS JOIN LATERAL (SELECT array_agg(DISTINCT v.package) AS packages, \
             array_agg(DISTINCT v.fixed_version) FILTER (WHERE v.fixed_version IS NOT NULL) AS fixed \
           {OPEN} AND v.cve_id = p.cve_id) d \
         ORDER BY {order}"
    );
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&pattern)
        .bind(f.fix_available)
        .bind(f.os_distro.as_deref())
        .bind(f.agent_id)
        .bind(f.severity.as_deref())
        .bind(f.kev)
        .bind(page.limit)
        .bind(page.offset)
        .bind(allowed)
        .fetch_all(pool)
        .await?;
    Ok(Page {
        total: rows.first().map_or(0, |r| r.total),
        items: rows.into_iter().map(|r| r.vuln).collect(),
        limit: page.limit,
        offset: page.offset,
    })
}
