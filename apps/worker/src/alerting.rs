//! Alert scanning: turn the state of the fleet into alert events.
//!
//! Two kinds of events come from here:
//!
//! - **Problems**, one open event per host and kind, listing the CVEs that
//!   meet the condition (KEV, critical risk, high EPSS, past SLA) or the
//!   host's pending reboot. An unchanged scan sends nothing. When the set
//!   grows (a CVE added to KEV, a new critical finding) the event is
//!   replaced by a new one, which is notified; when it shrinks it is updated
//!   in place; when it empties the problem is resolved and a recovery is
//!   sent. One message per host per change, never one per CVE, so a newly
//!   enrolled host does not flood a channel.
//! - **Facts** over a time window (new findings, new fixes, remediations),
//!   one informational event per host per window. A watermark in
//!   `alert_scan_state` makes each window processed once, by one worker.
//!
//! Everything a scan writes for a window is committed in one transaction
//! with the watermark, so a crash repeats a window rather than losing it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use invoker_database::repo::alert_trace;
use invoker_database::repo::alerts::{self, Emitted, NewEvent};
use invoker_database::repo::checks::{self, ASSIGNED, FailedCheck};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

pub const TICK: Duration = Duration::from_secs(60);
/// Facts are scanned this far behind now, so findings written by an
/// assessment transaction that started earlier are not missed.
const WINDOW_LAG_SECS: i64 = 120;
/// CVE ids listed in a message; the rest are counted.
const LIST_MAX: usize = 10;

/// Severity rank used in SQL (platform risk level first, else CVE severity).
const RANK: &str = "max(CASE COALESCE(v.risk_level, c.severity) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 \
    WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)";
/// Findings that count as exposure. Accepted ones do not alert.
const OPEN: &str = "v.resolved_at IS NULL AND v.exception_id IS NULL AND v.state IN ('vulnerable', 'potentially_affected')";

fn severity(rank: i32) -> &'static str {
    match rank {
        4.. => "critical",
        3 => "high",
        2 => "medium",
        1 => "low",
        _ => "info",
    }
}

struct Problem {
    kind: &'static str,
    /// SQL condition on `v` (finding) and `c` (CVE); `$1` is the EPSS threshold.
    condition: &'static str,
    /// Plural description, e.g. "actively exploited vulnerabilities (CISA KEV)".
    what: &'static str,
    /// Fixed severity, or `None` for the highest severity among the CVEs.
    severity: Option<&'static str>,
}

const PROBLEMS: &[Problem] = &[
    Problem {
        kind: "vulnerability.kev",
        condition: "c.kev",
        what: "actively exploited vulnerabilities (CISA KEV)",
        severity: Some("critical"),
    },
    Problem {
        kind: "vulnerability.critical",
        condition: "v.risk_level = 'critical'",
        what: "critical-risk vulnerabilities",
        severity: Some("critical"),
    },
    Problem {
        kind: "vulnerability.epss",
        condition: "c.epss_score >= $1",
        what: "vulnerabilities likely to be exploited (high EPSS)",
        severity: Some("high"),
    },
    Problem {
        kind: "vulnerability.sla_overdue",
        condition: "v.sla_due_at < now()",
        what: "vulnerabilities past their remediation target",
        severity: None,
    },
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanStats {
    pub raised: usize,
    pub updated: usize,
    pub resolved: usize,
    pub facts: usize,
}

/// One scan of everything. `epss_threshold` is in 0..1; `ignored_services`
/// is `notifications.ignored_services`.
pub async fn scan(
    pool: &PgPool,
    epss_threshold: f64,
    ignored_services: &[String],
) -> anyhow::Result<ScanStats> {
    let (mut s, mut parts) = (ScanStats::default(), Parts::default());
    for p in PROBLEMS {
        parts.note(p.kind, scan_problem(pool, p, epss_threshold, &mut s).await);
    }
    parts.note("reboots", scan_reboots(pool, &mut s).await);
    parts.note(
        "outdated services",
        scan_outdated_services(pool, &mut s).await,
    );
    parts.note("end of life", scan_end_of_life(pool, &mut s).await);
    parts.note(
        "failed services",
        scan_services(pool, ignored_services, &mut s).await,
    );
    parts.note("service checks", scan_checks(pool, &mut s).await);
    parts.note("websites", crate::external::scan(pool, &mut s).await);
    parts.note("network devices", crate::network::scan(pool, &mut s).await);
    parts.note("incidents", crate::incidents::scan(pool, &mut s).await);
    parts.note("containers", scan_containers(pool, &mut s).await);
    parts.note("channels", scan_channels(pool, &mut s).await);
    parts.note("vulnerability news", scan_facts(pool, &mut s).await);
    parts.finish(pool, alert_trace::SCAN).await?;
    Ok(s)
}

/// The parts of a scan. One that fails must not keep the others from
/// finding their problems.
#[derive(Default)]
pub(crate) struct Parts {
    failed: Vec<String>,
}

impl Parts {
    pub(crate) fn note(&mut self, name: &'static str, result: anyhow::Result<()>) {
        if let Err(e) = result {
            metrics::counter!("invoker_alert_scan_failures_total", "part" => name).increment(1);
            self.failed.push(format!("{name}: {e:#}"));
        }
    }

    /// Before the first pass: a scan that never succeeds must show as such,
    /// not as a figure that is missing.
    pub(crate) fn not_yet(scan: &'static str) {
        metrics::gauge!("invoker_alert_scan_last_success_timestamp_seconds", "scan" => scan.trim_start_matches("done."))
            .set(0.0);
    }

    /// Note that all went well, or say what did not.
    pub(crate) async fn finish(self, pool: &PgPool, scan: &'static str) -> anyhow::Result<()> {
        if !self.failed.is_empty() {
            anyhow::bail!("{}", self.failed.join("; "));
        }
        alert_trace::done(pool, scan).await?;
        metrics::gauge!("invoker_alert_scan_last_success_timestamp_seconds", "scan" => scan.trim_start_matches("done."))
            .set(time::OffsetDateTime::now_utc().unix_timestamp() as f64);
        Ok(())
    }
}

/// Channels that do not deliver.
async fn scan_channels(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    const KIND: &str = "notifications.failing";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    // Only a message or a test that arrives ends the problem, not one that
    // was queued again and may fail again.
    let mut failing: HashMap<String, (bool, NewEvent)> = alert_trace::unproven_channels(pool)
        .await?
        .iter()
        .map(|c| (c.gave_up, alert_trace::failing_event(c)))
        .map(|(gave_up, e)| (e.dedup_key.clone(), (gave_up, e)))
        .collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        if failing.remove(&ev.dedup_key).is_some() {
            continue;
        }
        let name = ev.details.0["channel"].as_str().unwrap_or("a channel");
        let over = NewEvent {
            kind: KIND.into(),
            title: format!("Messages to {name} are delivered again"),
            summary:
                "The channel works again, or is no longer used. Messages that were given up are \
                listed under Notifications > Delivery history."
                    .into(),
            details: ev.details.0.clone(),
            ..NewEvent::default()
        };
        alerts::resolve(&mut tx, &ev.dedup_key, &over).await?;
        stats.resolved += 1;
    }
    for (_, e) in failing.into_values().filter(|(gave_up, _)| *gave_up) {
        if let Emitted::New(_) = alerts::emit(&mut tx, &e).await? {
            stats.raised += 1;
        }
    }
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Exposure {
    agent_id: Uuid,
    hostname: String,
    cves: Vec<String>,
    rank: i32,
}

fn key(kind: &str, agent: Uuid, cves: &BTreeSet<String>) -> String {
    let mut h = Sha256::new();
    for c in cves {
        h.update(c.as_bytes());
        h.update(b",");
    }
    format!("{kind}:{agent}:{}", &hex::encode(h.finalize())[..16])
}

fn listing(cves: &BTreeSet<String>) -> String {
    let shown: Vec<&str> = cves.iter().take(LIST_MAX).map(String::as_str).collect();
    let more = cves.len().saturating_sub(LIST_MAX);
    let mut out = shown.join(", ");
    if more > 0 {
        out.push_str(&format!(" and {more} more"));
    }
    out
}

/// "1 vulnerability", "3 vulnerabilities".
fn counted(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {}", what.replacen("vulnerabilities", "vulnerability", 1))
    } else {
        format!("{n} {what}")
    }
}

fn stored_cves(details: &serde_json::Value) -> BTreeSet<String> {
    details["cves"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

async fn scan_problem(
    pool: &PgPool,
    p: &Problem,
    epss: f64,
    stats: &mut ScanStats,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    // One scanner per kind at a time.
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(p.kind)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let rows: Vec<Exposure> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT v.agent_id, a.hostname, array_agg(DISTINCT v.cve_id ORDER BY v.cve_id) AS cves, {RANK} AS rank \
         FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id AND a.status = 'active' \
         JOIN cves c ON c.id = v.cve_id \
         WHERE {OPEN} AND ($1::float8 IS NOT NULL) AND {} GROUP BY v.agent_id, a.hostname",
        p.condition
    )))
    .bind(epss)
    .fetch_all(&mut *tx)
    .await?;
    let mut now: HashMap<Uuid, Exposure> = rows.into_iter().map(|r| (r.agent_id, r)).collect();
    let open = alerts::open_problems(&mut tx, p.kind).await?;
    let mut seen = BTreeSet::new();
    for ev in open {
        let Some(agent) = ev.agent_id else { continue };
        if !seen.insert(agent) {
            // A duplicate open event for the host (should not happen):
            // close it quietly.
            alerts::supersede(&mut tx, ev.id, ev.id).await?;
            continue;
        }
        let before = stored_cves(&ev.details.0);
        match now.remove(&agent) {
            None => {
                let host = ev.details.0["hostname"]
                    .as_str()
                    .unwrap_or("host")
                    .to_owned();
                let rec = NewEvent {
                    kind: p.kind.into(),
                    title: format!("{host}: no {} remain", p.what),
                    summary: format!(
                        "The {} listed earlier ({}) were remediated, accepted or are no longer detected.",
                        p.what,
                        listing(&before)
                    ),
                    details: serde_json::json!({ "hostname": host, "cves": [] }),
                    ..NewEvent::default()
                };
                alerts::resolve(&mut tx, &ev.dedup_key, &rec).await?;
                stats.resolved += 1;
            }
            Some(x) => {
                let cves: BTreeSet<String> = x.cves.iter().cloned().collect();
                if cves == before {
                    continue;
                }
                let added: BTreeSet<String> = cves.difference(&before).cloned().collect();
                if added.is_empty() {
                    let e = event(p, &x, &cves, &added);
                    alerts::refresh(
                        &mut tx,
                        ev.id,
                        &e.severity,
                        &e.title,
                        &e.summary,
                        &e.details,
                    )
                    .await?;
                    stats.updated += 1;
                } else {
                    let new = alerts::emit(&mut tx, &event(p, &x, &cves, &added)).await?;
                    if let Emitted::New(id) = new {
                        alerts::supersede(&mut tx, ev.id, id).await?;
                        stats.raised += 1;
                    }
                }
            }
        }
    }
    for x in now.into_values() {
        let cves: BTreeSet<String> = x.cves.iter().cloned().collect();
        if let Emitted::New(_) = alerts::emit(&mut tx, &event(p, &x, &cves, &cves)).await? {
            stats.raised += 1;
        }
    }
    tx.commit().await?;
    Ok(())
}

fn event(p: &Problem, x: &Exposure, cves: &BTreeSet<String>, added: &BTreeSet<String>) -> NewEvent {
    let n = cves.len();
    let summary = if added.len() == n {
        format!("{}: {}.", counted(n, p.what), listing(cves))
    } else {
        format!(
            "New: {}. {} in total: {}.",
            listing(added),
            counted(n, p.what),
            listing(cves)
        )
    };
    NewEvent {
        kind: p.kind.into(),
        severity: p.severity.unwrap_or_else(|| severity(x.rank)).into(),
        dedup_key: key(p.kind, x.agent_id, cves),
        title: format!("{}: {}", x.hostname, counted(n, p.what)),
        summary,
        details: serde_json::json!({
            "hostname": x.hostname,
            "cves": cves,
            "added": added,
        }),
        agent_id: Some(x.agent_id),
        cve_id: (n == 1).then(|| cves.iter().next().cloned()).flatten(),
        kev: p.kind == "vulnerability.kev",
        ..NewEvent::default()
    }
}

async fn scan_reboots(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    const KIND: &str = "host.reboot_required";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let pending: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, hostname FROM agents WHERE status = 'active' AND reboot_required",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut pending: HashMap<Uuid, String> = pending.into_iter().collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        let Some(agent) = ev.agent_id else { continue };
        if pending.remove(&agent).is_none() {
            let host = ev.details.0["hostname"]
                .as_str()
                .unwrap_or("host")
                .to_owned();
            alerts::resolve(
                &mut tx,
                &ev.dedup_key,
                &NewEvent {
                    kind: KIND.into(),
                    title: format!("{host}: rebooted"),
                    summary: "The host no longer reports a pending reboot.".into(),
                    details: serde_json::json!({ "hostname": host }),
                    ..NewEvent::default()
                },
            )
            .await?;
            stats.resolved += 1;
        }
    }
    for (agent, host) in pending {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: KIND.into(),
                severity: "medium".into(),
                dedup_key: format!("{KIND}:{agent}"),
                title: format!("{host}: reboot required"),
                summary: "Updates were installed that only take effect after a reboot (for example a new kernel). \
                          Reboots are never done automatically without an authorised patch job."
                    .into(),
                details: serde_json::json!({ "hostname": host }),
                agent_id: Some(agent),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Fact {
    agent_id: Uuid,
    hostname: String,
    cves: Vec<String>,
    findings: i64,
    rank: i32,
    kev: bool,
}

async fn facts(
    conn: &mut PgConnection,
    condition: &str,
    from: OffsetDateTime,
    to: OffsetDateTime,
) -> anyhow::Result<Vec<Fact>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT v.agent_id, a.hostname, array_agg(DISTINCT v.cve_id ORDER BY v.cve_id) AS cves, \
           count(*) AS findings, {RANK} AS rank, bool_or(c.kev) AS kev \
         FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
         JOIN cves c ON c.id = v.cve_id \
         WHERE {condition} GROUP BY v.agent_id, a.hostname"
    )))
    .bind(from)
    .bind(to)
    .fetch_all(conn)
    .await?)
}

async fn scan_facts(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let Some((from, to)) = alerts::scan_window(&mut tx, "vulnerability", WINDOW_LAG_SECS).await?
    else {
        return Ok(());
    };
    if to <= from {
        return Ok(());
    }
    let kinds: [(&str, String, &str); 3] = [
        (
            "vulnerability.new",
            format!("{OPEN} AND v.first_detected_at > $1 AND v.first_detected_at <= $2"),
            "newly detected vulnerabilities",
        ),
        (
            "vulnerability.fix_available",
            format!(
                "{OPEN} AND v.fix_available_at > $1 AND v.fix_available_at <= $2 \
                 AND v.first_detected_at <= $1"
            ),
            "vulnerabilities with a newly available fix",
        ),
        (
            "vulnerability.remediated",
            "v.resolved_at > $1 AND v.resolved_at <= $2 AND v.resolution = 'package_updated'"
                .into(),
            "vulnerabilities remediated (confirmed by a new assessment)",
        ),
    ];
    for (kind, condition, what) in kinds {
        for f in facts(&mut tx, &condition, from, to).await? {
            let cves: BTreeSet<String> = f.cves.into_iter().collect();
            let n = cves.len();
            alerts::emit(
                &mut tx,
                &NewEvent {
                    kind: kind.into(),
                    severity: severity(f.rank).into(),
                    dedup_key: format!("{kind}:{}:{}", f.agent_id, to.unix_timestamp()),
                    title: format!("{}: {}", f.hostname, counted(n, what)),
                    summary: format!(
                        "{}{} ({} package finding(s)).",
                        if f.kev && kind != "vulnerability.remediated" {
                            "Includes actively exploited (CISA KEV) CVEs. "
                        } else {
                            ""
                        },
                        listing(&cves),
                        f.findings
                    ),
                    details: serde_json::json!({ "hostname": f.hostname, "cves": cves }),
                    agent_id: Some(f.agent_id),
                    cve_id: (n == 1).then(|| cves.iter().next().cloned()).flatten(),
                    kev: f.kev,
                    informational: true,
                    ..NewEvent::default()
                },
            )
            .await?;
            stats.facts += 1;
        }
    }
    alerts::advance_window(&mut tx, "vulnerability", to).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn run_loop(
    pool: PgPool,
    epss_threshold: f64,
    ignored_services: Vec<String>,
    mut stop: watch::Receiver<bool>,
) {
    Parts::not_yet(alert_trace::SCAN);
    loop {
        match scan(&pool, epss_threshold, &ignored_services).await {
            Ok(s) if s != ScanStats::default() => tracing::info!(?s, "alert scan"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %format!("{e:#}"), "alert scan failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}

// ---------------------------------------------------------------- services

#[derive(sqlx::FromRow)]
struct FailedService {
    agent_id: Uuid,
    hostname: String,
    name: String,
    description: String,
    since: String,
    /// A service check on this host looks at it too.
    checked: bool,
}

/// `getty@*` matches `getty@tty1`; without `*` the whole name must match.
pub(crate) fn is_ignored(name: &str, ignored: &[String]) -> bool {
    ignored.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == p,
    })
}

/// One problem per host and failed service, so each can be acknowledged and
/// recovers on its own. A host that stops reporting keeps its open problems.
async fn scan_services(
    pool: &PgPool,
    ignored: &[String],
    stats: &mut ScanStats,
) -> anyhow::Result<()> {
    const KIND: &str = "host.service_failed";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let rows: Vec<FailedService> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.id AS agent_id, a.hostname, s.name, s.description, \
           to_char(s.since AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS since, \
           EXISTS (SELECT 1 FROM service_check_results r \
             JOIN service_checks c ON c.id = r.check_id AND {ASSIGNED} \
             WHERE r.agent_id = a.id AND c.probe->>'kind' = 'service' \
               AND regexp_replace(c.probe->>'name', '\\.service$', '') = s.name) AS checked \
         FROM host_services s JOIN agents a ON a.id = s.agent_id AND a.status = 'active' \
         WHERE s.state = 'failed'"
    )))
    .fetch_all(&mut *tx)
    .await?;
    let mut now: HashMap<String, FailedService> = rows
        .into_iter()
        .filter(|r| !is_ignored(&r.name, ignored))
        .map(|r| (format!("{KIND}:{}:{}", r.agent_id, r.name), r))
        .collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        if now.remove(&ev.dedup_key).is_some() {
            continue;
        }
        let host = ev.details.0["hostname"].as_str().unwrap_or("host");
        let service = ev.details.0["service"].as_str().unwrap_or("service");
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: KIND.into(),
                title: format!("{host}: service {service} is no longer failed"),
                summary: "It was started again, reset or removed, or it is now ignored.".into(),
                details: serde_json::json!({ "hostname": host, "service": service }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    // A service with its own check raises that alert instead of two. One that
    // was open before the check was added stays until the service recovers.
    for (key, r) in now.into_iter().filter(|(_, r)| !r.checked) {
        let what = if r.description.is_empty() {
            String::new()
        } else {
            format!(" ({})", r.description)
        };
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: KIND.into(),
                severity: "high".into(),
                dedup_key: key,
                title: format!("{}: service {} failed", r.hostname, r.name),
                summary: format!(
                    "systemd reports {}.service{what} as failed, first reported {} UTC. \
                     On the host, `systemctl status` and `journalctl -u` show the reason.",
                    r.name, r.since
                ),
                details: serde_json::json!({
                    "hostname": r.hostname, "service": r.name, "description": r.description,
                }),
                agent_id: Some(r.agent_id),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

/// One problem per host and check that failed twice in a row. It ends when
/// the check works, or no longer applies to the host. A host that stops
/// reporting keeps its open problems.
async fn scan_checks(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    const KIND: &str = "host.check_failed";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let mut now: HashMap<(Uuid, Uuid), FailedCheck> = checks::not_working(&mut tx)
        .await?
        .into_iter()
        .map(|r| ((r.agent_id, r.check_id), r))
        .collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        let check = ev.details.0["check_id"]
            .as_str()
            .and_then(|c| c.parse().ok());
        if let Some(r) = ev
            .agent_id
            .zip(check)
            .and_then(|k: (Uuid, Uuid)| now.remove(&k))
        {
            if !r.certain {
                continue;
            }
            let e = failed_check(KIND, &r);
            if e.severity != ev.severity {
                // Another severity can concern other rules, so it is sent.
                if let Emitted::New(id) = alerts::emit(&mut tx, &e).await? {
                    alerts::supersede(&mut tx, ev.id, id).await?;
                    stats.raised += 1;
                }
            } else if alerts::stored_title(&e.title) != ev.title || e.summary != ev.summary {
                alerts::refresh(
                    &mut tx,
                    ev.id,
                    &e.severity,
                    &e.title,
                    &e.summary,
                    &e.details,
                )
                .await?;
                stats.updated += 1;
            }
            continue;
        }
        let host = ev.details.0["hostname"].as_str().unwrap_or("host");
        let check = ev.details.0["check"].as_str().unwrap_or("check");
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: KIND.into(),
                title: format!("{host}: check {check} passes again"),
                summary: "The check passes, or it no longer runs on this host.".into(),
                details: serde_json::json!({ "hostname": host, "check": check }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    for r in now.into_values().filter(|r| r.certain) {
        alerts::emit(&mut tx, &failed_check(KIND, &r)).await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

fn failed_check(kind: &str, r: &FailedCheck) -> NewEvent {
    let since = r.since.to_offset(time::UtcOffset::UTC);
    NewEvent {
        kind: kind.into(),
        severity: r.severity.clone(),
        dedup_key: format!("{kind}:{}:{}:{}", r.agent_id, r.check_id, r.severity),
        title: format!("{}: check {} failed", r.hostname, r.name),
        summary: format!(
            "Found: {}. Failing since {} {:02}:{:02} UTC.",
            r.detail.as_deref().unwrap_or("no reason given"),
            since.date(),
            since.hour(),
            since.minute()
        ),
        details: serde_json::json!({
            "hostname": r.hostname, "check": r.name, "check_id": r.check_id, "found": r.detail,
        }),
        agent_id: Some(r.agent_id),
        ..NewEvent::default()
    }
}

/// One problem per host while any of its services still uses replaced files.
async fn scan_outdated_services(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    const KIND: &str = "host.services_outdated";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let rows: Vec<(Uuid, String, Vec<String>)> = sqlx::query_as(
        "SELECT a.id, a.hostname, array_agg(s.name ORDER BY s.name) FROM host_services s \
           JOIN agents a ON a.id = s.agent_id AND a.status = 'active' \
         WHERE cardinality(s.outdated_files) > 0 GROUP BY a.id, a.hostname",
    )
    .fetch_all(&mut *tx)
    .await?;
    // Without a check there is no news: an open problem stays open.
    let unchecked: HashSet<Uuid> = sqlx::query_scalar(
        "SELECT s.agent_id FROM host_services s JOIN agents a ON a.id = s.agent_id AND a.status = 'active' \
         WHERE s.state = 'running' GROUP BY s.agent_id HAVING count(s.outdated_files) = 0",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let mut now: HashMap<Uuid, (String, Vec<String>)> =
        rows.into_iter().map(|(id, h, s)| (id, (h, s))).collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        let Some(agent) = ev.agent_id else { continue };
        if now.remove(&agent).is_some() || unchecked.contains(&agent) {
            continue;
        }
        let host = ev.details.0["hostname"].as_str().unwrap_or("host");
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: KIND.into(),
                title: format!("{host}: no service needs a restart any more"),
                summary:
                    "The services were restarted or stopped, or the host was rebooted or revoked."
                        .into(),
                details: serde_json::json!({ "hostname": host }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    for (agent, (host, services)) in now {
        let n = services.len();
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: KIND.into(),
                severity: "medium".into(),
                dedup_key: format!("{KIND}:{agent}"),
                title: format!("{host}: {n} service(s) need a restart"),
                summary: format!(
                    "They still run files that an update replaced, so fixed vulnerabilities stay active: {}. \
                     Request a restart on the Services tab of the host, or reboot it.",
                    listing(&services.iter().cloned().collect())
                ),
                details: serde_json::json!({ "hostname": host, "services": services }),
                agent_id: Some(agent),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct BadContainer {
    agent_id: Uuid,
    hostname: String,
    name: String,
    image: String,
    state: String,
    since: String,
}

/// A container that crashes in a loop runs for a moment after each start.
/// Its alert closes once it has run this long without a problem.
const CONTAINER_STABLE_MINUTES: i32 = 15;

/// One problem per host and container name, so a container that Compose
/// creates again under its name keeps the same alert.
async fn scan_containers(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    const KIND: &str = "host.container_unhealthy";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let rows: Vec<BadContainer> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.id AS agent_id, a.hostname, c.name, c.image, c.state, \
           to_char(c.since AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS since \
         FROM host_containers c JOIN agents a ON a.id = c.agent_id AND a.status = 'active' \
         WHERE {}",
        invoker_database::repo::docker::PROBLEM
    )))
    .fetch_all(&mut *tx)
    .await?;
    let mut now: HashMap<String, BadContainer> = rows
        .into_iter()
        .map(|r| (format!("{KIND}:{}:{}", r.agent_id, r.name), r))
        .collect();
    let open = alerts::open_problems(&mut tx, KIND).await?;
    let unsettled: HashSet<String> = sqlx::query_scalar(
        "SELECT k.key FROM host_containers c JOIN agents a ON a.id = c.agent_id AND a.status = 'active' \
           CROSS JOIN LATERAL (SELECT $1 || ':' || c.agent_id || ':' || c.name AS key) k \
         WHERE c.agent_id = ANY($2) AND k.key = ANY($3) AND c.state = 'running' \
           AND (c.health IS NOT DISTINCT FROM 'starting' OR c.since > now() - make_interval(mins => $4))",
    )
    .bind(KIND)
    .bind(open.iter().filter_map(|e| e.agent_id).collect::<Vec<_>>())
    .bind(open.iter().map(|e| e.dedup_key.as_str()).collect::<Vec<_>>())
    .bind(CONTAINER_STABLE_MINUTES)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    for ev in open {
        if now.remove(&ev.dedup_key).is_some() || unsettled.contains(&ev.dedup_key) {
            continue;
        }
        let host = ev.details.0["hostname"].as_str().unwrap_or("host");
        let name = ev.details.0["container"].as_str().unwrap_or("container");
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: KIND.into(),
                title: format!("{host}: container {name} no longer has a problem"),
                summary: "It is healthy again, or it was stopped or removed.".into(),
                details: serde_json::json!({ "hostname": host, "container": name }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    for (key, r) in now {
        let what = if r.state == "restarting" {
            "keeps restarting"
        } else {
            "fails its health check"
        };
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: KIND.into(),
                severity: "high".into(),
                dedup_key: key,
                title: format!("{}: container {} {what}", r.hostname, r.name),
                summary: format!(
                    "Image {}, first reported {} UTC. On the host, `docker logs` and \
                     `docker inspect` show the reason.",
                    r.image, r.since
                ),
                details: serde_json::json!({
                    "hostname": r.hostname, "container": r.name, "image": r.image,
                    "state": r.state,
                }),
                agent_id: Some(r.agent_id),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

// ---------------------------------------------------------------- patching

/// Record a patch job's final status as an alert, in the caller's
/// transaction (the one that closed the job).
pub async fn patch_finished(
    conn: &mut PgConnection,
    job_id: Uuid,
    status: &str,
) -> anyhow::Result<()> {
    let (name, detail): (String, Option<String>) =
        sqlx::query_as("SELECT name, status_detail FROM patch_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&mut *conn)
            .await?;
    let (kind, severity, verb) = match status {
        "completed" => ("patch.completed", "info", "completed"),
        "completed_with_failures" => ("patch.failed", "high", "completed with failures"),
        "failed" => ("patch.failed", "high", "failed"),
        "cancelled" => ("patch.cancelled", "low", "was cancelled"),
        _ => return Ok(()),
    };
    alerts::emit(
        conn,
        &NewEvent {
            kind: kind.into(),
            severity: severity.into(),
            dedup_key: format!("{kind}:{job_id}:{status}"),
            title: format!("Patch job \"{name}\" {verb}"),
            summary: detail.unwrap_or_default(),
            details: serde_json::json!({ "job": name, "status": status }),
            patch_job_id: Some(job_id),
            informational: true,
            ..NewEvent::default()
        },
    )
    .await?;
    Ok(())
}

/// A host's packages did not match the approved plan after patching. Open
/// until acknowledged.
pub async fn verification_failed(
    conn: &mut PgConnection,
    job_id: Uuid,
    target_id: i64,
    agent_id: Uuid,
    mismatches: usize,
    error: Option<&str>,
) -> anyhow::Result<()> {
    let (host, job): (String, String) = sqlx::query_as(
        "SELECT a.hostname, j.name FROM agents a, patch_jobs j WHERE a.id = $1 AND j.id = $2",
    )
    .bind(agent_id)
    .bind(job_id)
    .fetch_one(&mut *conn)
    .await?;
    alerts::emit(
        conn,
        &NewEvent {
            kind: "patch.verification_failed".into(),
            severity: "high".into(),
            dedup_key: format!("patch.verification_failed:{target_id}"),
            title: format!("{host}: post-patch verification failed"),
            summary: match error {
                Some(e) => format!("Patch job \"{job}\": {e}"),
                None => format!(
                    "Patch job \"{job}\": {mismatches} planned package change(s) are not installed. \
                     The host's findings stay open until a new assessment confirms the fix."
                ),
            },
            details: serde_json::json!({ "hostname": host, "job": job, "target": target_id }),
            agent_id: Some(agent_id),
            patch_job_id: Some(job_id),
            ..NewEvent::default()
        },
    )
    .await?;
    Ok(())
}

pub async fn health_failed(
    conn: &mut PgConnection,
    job_id: Uuid,
    target_id: i64,
    agent_id: Uuid,
    error: &str,
) -> anyhow::Result<()> {
    let (host, job): (String, String) = sqlx::query_as(
        "SELECT a.hostname, j.name FROM agents a, patch_jobs j WHERE a.id = $1 AND j.id = $2",
    )
    .bind(agent_id)
    .bind(job_id)
    .fetch_one(&mut *conn)
    .await?;
    alerts::emit(
        conn,
        &NewEvent {
            kind: "patch.health_failed".into(),
            severity: "high".into(),
            dedup_key: format!("patch.health_failed:{target_id}"),
            title: format!("{host}: not healthy after patching"),
            summary: format!("Patch job \"{job}\": {error} The updates are installed."),
            details: serde_json::json!({ "hostname": host, "job": job, "target": target_id }),
            agent_id: Some(agent_id),
            patch_job_id: Some(job_id),
            informational: true,
            ..NewEvent::default()
        },
    )
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct EndOfLife {
    agent_id: Uuid,
    hostname: String,
    /// `os`, or the module stream.
    item: String,
    /// Shown to people, e.g. `Rocky Linux 8.10 (Green Obsidian)`.
    label: String,
    ended: String,
    extended_program: Option<String>,
    extended_ends: Option<String>,
}

/// One problem per host and expired item, because each is fixed separately:
/// an upgrade of the OS release or a switch to another module stream.
async fn scan_end_of_life(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    const KIND: &str = "host.end_of_life";
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let rows: Vec<EndOfLife> = sqlx::query_as(
        "SELECT a.id AS agent_id, a.hostname, 'os' AS item, os.name AS label, \
           s.support_ends::text AS ended, s.extended_program, s.extended_ends::text AS extended_ends \
         FROM host_os_support s JOIN agents a ON a.id = s.agent_id AND a.status = 'active' \
         JOIN operating_systems os ON os.id = a.operating_system_id WHERE s.state = 'ended' \
         UNION ALL \
         SELECT a.id, a.hostname, r.module, 'Module stream ' || r.module, r.retired_on::text, NULL, NULL \
         FROM host_retired_modules r JOIN agents a ON a.id = r.agent_id AND a.status = 'active'",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut now: HashMap<String, EndOfLife> = rows
        .into_iter()
        .map(|r| (format!("{KIND}:{}:{}", r.agent_id, r.item), r))
        .collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        if now.remove(&ev.dedup_key).is_some() {
            continue;
        }
        let host = ev.details.0["hostname"].as_str().unwrap_or("host");
        let label = ev.details.0["label"].as_str().unwrap_or("software");
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: KIND.into(),
                title: format!("{host}: {label} is no longer in use past its end of support"),
                summary: "The host was upgraded, or the vendor's support dates changed.".into(),
                details: serde_json::json!({ "hostname": host, "label": label }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    for (key, r) in now {
        let mut summary = format!(
            "Regular security updates for {} ended on {}. New vulnerabilities may get no advisory and no fix, \
             so a low finding count does not mean the host is safe.",
            r.label, r.ended
        );
        if let (Some(p), Some(until)) = (&r.extended_program, &r.extended_ends) {
            summary.push_str(&format!(
                " {p} covers this release until {until} for subscribers; whether this host has it is not known."
            ));
        }
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: KIND.into(),
                severity: "high".into(),
                dedup_key: key,
                title: format!("{}: {} is past its end of support", r.hostname, r.label),
                summary,
                details: serde_json::json!({
                    "hostname": r.hostname, "label": r.label, "item": r.item, "ended": r.ended,
                }),
                agent_id: Some(r.agent_id),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}
