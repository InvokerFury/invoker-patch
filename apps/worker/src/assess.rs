//! Vulnerability assessment loop.
//!
//! Hosts are queued (`agents.assessment_requested_at`) when their inventory,
//! kernel or OS changes and when advisory data changes. Each worker leases a
//! few due hosts at a time, so several replicas share the work; a crashed
//! run's lease expires and the host is picked up again.

use std::time::{Duration, Instant};

use invoker_database::repo::vulns::{self, Claim, Outcome, SaveStats};
use invoker_vulnerability_engine::risk::Sla;
use invoker_vulnerability_engine::{assess, lookup_keys, target_for};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;

/// How long a leased host is reserved for one run.
const LEASE_SECS: i64 = 600;
/// Delay before a failed host is tried again.
const RETRY_SECS: i64 = 900;
/// Hosts leased per round.
const BATCH: i64 = 4;

/// Assess one leased host, store the result and score its findings.
pub async fn assess_host(pool: &PgPool, claim: &Claim, sla: &Sla) -> anyhow::Result<SaveStats> {
    let stats = assess_inner(pool, claim).await?;
    vulns::rescore_host(pool, claim.agent_id, sla).await?;
    Ok(stats)
}

async fn assess_inner(pool: &PgPool, claim: &Claim) -> anyhow::Result<SaveStats> {
    let host = vulns::load_host(pool, claim.agent_id).await?;
    let (Some(distro_id), Some(version_id)) =
        (host.distro_id.as_deref(), host.version_id.as_deref())
    else {
        let outcome = Outcome::Unavailable {
            state: "unsupported",
            detail: "The agent has not reported its operating system yet.".into(),
        };
        return Ok(vulns::save(pool, claim.agent_id, claim.requested_at, outcome).await?);
    };
    let Some(mut target) = target_for(distro_id, version_id) else {
        let outcome = Outcome::Unavailable {
            state: "unsupported",
            detail: format!(
                "No security advisory data set covers {distro_id} {version_id}. Supported: RHEL, Rocky Linux and \
                 AlmaLinux and Oracle Linux 8-10, CentOS Stream (with RHEL data), Debian, Ubuntu LTS."
            ),
        };
        return Ok(vulns::save(pool, claim.agent_id, claim.requested_at, outcome).await?);
    };
    if !vulns::has_advisory_data(pool, target.distro, &target.release).await?
        && let Some(fallback) = target.fallback()
        && vulns::has_advisory_data(pool, fallback.distro, &fallback.release).await?
    {
        target = fallback;
    }
    if !vulns::has_advisory_data(pool, target.distro, &target.release).await? {
        let outcome = Outcome::Unavailable {
            state: "no_data",
            detail: format!(
                "No {} {} advisories have been synchronised yet; check CVE intelligence sources.",
                target.distro, target.release
            ),
        };
        return Ok(vulns::save(pool, claim.agent_id, claim.requested_at, outcome).await?);
    }
    let keys = lookup_keys(target.format, &host.packages);
    let entries = vulns::load_entries(pool, target.distro, &target.release, &keys).await?;
    let started = Instant::now();
    let result = assess(
        &target,
        &host.packages,
        host.kernel_version.as_deref(),
        &entries,
    );
    metrics::histogram!("invoker_assessment_match_seconds").record(started.elapsed().as_secs_f64());
    let detail = format!(
        "{} packages checked against {} {} advisories ({} matching entries){}.",
        result.packages_checked,
        target.distro,
        target.release,
        result.entries_matched,
        if target.exact {
            ""
        } else {
            "; findings are potential only"
        }
    );
    let outcome = Outcome::Assessed {
        distro: target.distro,
        release: &target.release,
        findings: &result.findings,
        detail,
    };
    Ok(vulns::save(pool, claim.agent_id, claim.requested_at, outcome).await?)
}

/// Lease and assess due hosts until there are none left. Returns how many
/// hosts were processed.
pub async fn drain(pool: &PgPool, sla: &Sla) -> anyhow::Result<usize> {
    let mut done = 0;
    loop {
        let claims = vulns::claim_due(pool, BATCH, LEASE_SECS).await?;
        if claims.is_empty() {
            return Ok(done);
        }
        for claim in &claims {
            run_one(pool, claim, sla).await;
            done += 1;
        }
    }
}

async fn run_one(pool: &PgPool, claim: &Claim, sla: &Sla) {
    let started = Instant::now();
    match assess_host(pool, claim, sla).await {
        Ok(stats) => {
            metrics::counter!("invoker_assessments_total", "result" => "ok").increment(1);
            tracing::info!(agent_id = %claim.agent_id, new = stats.new, resolved = stats.resolved,
                open = stats.open, duration_ms = started.elapsed().as_millis() as u64, "host assessed");
        }
        Err(e) => {
            metrics::counter!("invoker_assessments_total", "result" => "failed").increment(1);
            let msg = format!("{e:#}");
            tracing::error!(agent_id = %claim.agent_id, error = %msg, "assessment failed; findings kept");
            if let Err(e) = vulns::fail(pool, claim.agent_id, &msg, RETRY_SECS).await {
                tracing::warn!(error = %e, "could not record assessment failure");
            }
        }
    }
}

/// Latest successful sync of a source that risk scores depend on.
async fn risk_inputs_changed_at(pool: &PgPool) -> anyhow::Result<Option<OffsetDateTime>> {
    Ok(sqlx::query_scalar(
        "SELECT max(last_success_at) FROM cve_sources WHERE provider IN ('cisa_kev', 'first_epss', 'nvd')",
    )
    .fetch_one(pool)
    .await?)
}

/// Rescore all hosts when KEV, EPSS or NVD data changed since the last
/// pass, and at least every 6 hours so SLA deadlines are applied.
async fn rescore_if_due(
    pool: &PgPool,
    sla: &Sla,
    last: &mut Option<(Instant, Option<OffsetDateTime>)>,
) -> anyhow::Result<()> {
    let inputs = risk_inputs_changed_at(pool).await?;
    let due = match last {
        None => true,
        Some((at, seen)) => *seen != inputs || at.elapsed() >= Duration::from_secs(6 * 3600),
    };
    if !due {
        return Ok(());
    }
    let started = Instant::now();
    let stats = vulns::rescore_all(pool, sla).await?;
    tracing::info!(
        scored = stats.scored,
        changed = stats.changed,
        duration_ms = started.elapsed().as_millis() as u64,
        "risk scores refreshed"
    );
    *last = Some((Instant::now(), inputs));
    Ok(())
}

/// Run assessments until `stop` is set.
pub async fn run_loop(pool: PgPool, sla: Sla, mut stop: watch::Receiver<bool>) {
    let mut last_rescore = None;
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            r = drain(&pool, &sla) => {
                if let Err(e) = r {
                    tracing::warn!(error = %e, "could not lease hosts for assessment");
                }
            }
            _ = stop.changed() => break,
        }
        tokio::select! {
            r = rescore_if_due(&pool, &sla, &mut last_rescore) => {
                if let Err(e) = r {
                    tracing::warn!(error = %format!("{e:#}"), "risk rescoring failed; previous scores kept");
                }
            }
            _ = stop.changed() => break,
        }
        tokio::select! {
            r = crate::exceptions::tick(&pool) => match r {
                Ok(0) => {}
                Ok(findings) => tracing::info!(findings, "exceptions applied"),
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "could not apply exceptions"),
            },
            _ = stop.changed() => break,
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stop.changed() => break,
        }
    }
}
