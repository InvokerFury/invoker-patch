//! Builds the reports from the database, for exports and scheduled emails.

use invoker_compliance::Framework;
use invoker_database::repo::availability;
use invoker_database::repo::compliance;
use invoker_database::repo::frameworks;
use invoker_database::repo::reports::{self, ReportFilter};
use invoker_database::repo::risks;
use invoker_database::{DbError, DbResult};
use sqlx::PgPool;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::{Column, Report};

/// Report kinds.
pub const KINDS: &[&str] = &[
    "vulnerabilities",
    "compliance",
    "patches",
    "inventory",
    "benchmark",
    "availability",
    "pci_dss",
    "iso_27001",
    "risks",
];
/// A report about the whole customer. It takes no filters.
pub fn whole(kind: &str) -> bool {
    kind == "risks" || framework(kind).is_some()
}

/// The framework that a kind of report is about.
fn framework(kind: &str) -> Option<Framework> {
    Framework::ALL.into_iter().find(|f| f.id() == kind)
}

/// Rows in a PDF.
pub const PDF_LIMIT: i64 = 2_000;

/// Timestamps: RFC 3339 in CSV (machine-readable), minutes in the time zone
/// of the installation in PDF.
fn stamp(pdf: bool) -> impl Fn(Option<OffsetDateTime>) -> String {
    move |t| {
        t.and_then(|t| {
            if pdf {
                Some(invoker_localtime::minute(t))
            } else {
                t.format(&Rfc3339).ok()
            }
        })
        .unwrap_or_default()
    }
}

/// `2026-12-24 08:00 WIB`.
pub fn short(t: OffsetDateTime) -> String {
    invoker_localtime::full(t)
}

/// What the columns with times are in, for the lines above the table.
fn zone_line(pdf: bool) -> String {
    let zone = if pdf {
        invoker_localtime::zone()
    } else {
        "UTC".into()
    };
    format!("Times are in {zone}.")
}

fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map(ToString::to_string).unwrap_or_default()
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.to_owned()
}

/// Human-readable filter line, e.g. "Filters: environment production, ...".
async fn describe(pool: &PgPool, kind: &str, f: &ReportFilter) -> DbResult<String> {
    let mut parts = vec![];
    if let Some(g) = f.scope.group_id {
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM host_groups WHERE id = $1")
            .bind(g)
            .fetch_optional(pool)
            .await?;
        parts.push(format!("group {}", name.unwrap_or_else(|| g.to_string())));
    }
    if let Some(a) = f.scope.agent_id {
        let name: Option<String> = sqlx::query_scalar("SELECT hostname FROM agents WHERE id = $1")
            .bind(a)
            .fetch_optional(pool)
            .await?;
        parts.push(format!("host {}", name.unwrap_or_else(|| a.to_string())));
    }
    match f.which.show.as_deref() {
        Some("hosts") => parts.push("hosts only".into()),
        Some("applications") => parts.push("parts of applications only".into()),
        Some(_) => parts.push("websites and ports only".into()),
        None => {}
    }
    if let Some(id) = f.which.application_id {
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM applications WHERE id = $1")
                .bind(id)
                .fetch_optional(pool)
                .await?;
        parts.push(format!(
            "application {}",
            name.unwrap_or_else(|| id.to_string())
        ));
    }
    for (label, v) in [
        ("environment", &f.scope.environment),
        ("OS", &f.scope.os_distro),
        ("severity", &f.severity),
        ("CVE", &f.cve_id),
        ("status", &f.status),
    ] {
        if let Some(v) = v {
            parts.push(format!("{label} {v}"));
        }
    }
    if kind == "vulnerabilities" && f.status.is_none() {
        parts.push("status open".into());
    }
    // The days of an availability report are in UTC.
    let day = |t: OffsetDateTime| match kind {
        "availability" => t.date().to_string(),
        _ => invoker_localtime::day(t),
    };
    match (f.from, f.to) {
        (Some(a), Some(b)) => parts.push(format!("from {} to {}", day(a), day(b))),
        (Some(a), None) => parts.push(format!("from {}", day(a))),
        (None, Some(b)) => parts.push(format!("until {}", day(b))),
        _ => {}
    }
    Ok(if parts.is_empty() {
        "Filters: none".into()
    } else {
        format!("Filters: {}", parts.join(", "))
    })
}

async fn freshness_line(pool: &PgPool, stale_after_intervals: i32) -> DbResult<String> {
    let sources = reports::intel_freshness(pool, stale_after_intervals).await?;
    let stale: Vec<String> = sources
        .iter()
        .filter(|s| s.stale || s.status == "failed")
        .map(|s| s.display_name.clone())
        .collect();
    let oldest = sources.iter().filter_map(|s| s.last_success_at).min();
    Ok(match (stale.is_empty(), oldest) {
        (_, None) if sources.is_empty() => {
            "WARNING: vulnerability intelligence is not current: no source has synchronised yet."
                .into()
        }
        (true, Some(o)) => format!(
            "Vulnerability intelligence is current (oldest successful source sync {}).",
            short(o)
        ),
        _ => format!(
            "WARNING: vulnerability intelligence is not current for: {}. Findings may be incomplete.",
            stale.join(", ")
        ),
    })
}

fn words(status: &str) -> String {
    let mut s = status.replace('_', " ");
    if let Some(first) = s.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    s
}

/// The assessment of a framework. For ISO/IEC 27001 this is also the
/// statement of applicability.
async fn assessment(pool: &PgPool, f: Framework, pdf: bool) -> DbResult<Report> {
    let controls = frameworks::controls(pool, f, None).await?;
    let of = |s: &str| controls.iter().filter(|c| c.counts_as == s).count();
    let day = |d: Option<time::Date>| d.map(|d| d.to_string()).unwrap_or_default();
    // Heading, width, and whether it fits on the page of a PDF.
    let columns = [
        ("Control", 0.8, true),
        ("About", 2.6, true),
        ("Status", 1.3, true),
        ("Why this status", 1.4, false),
        ("Statement", 2.6, true),
        ("Plan", 1.6, true),
        ("Owner", 1.0, true),
        ("Judged by", 0.9, false),
        ("Judged on", 0.8, false),
        ("Agreed by", 1.0, true),
        ("Tested on", 0.8, false),
        ("Review on", 1.1, true),
        ("Valid evidence", 1.3, true),
        ("Expired evidence", 0.7, false),
        ("Open findings", 1.3, true),
    ];
    Ok(Report {
        title: format!("{} assessment", f.edition()),
        context: vec![
            format!("Generated {}", short(OffsetDateTime::now_utc())),
            "An own assessment with evidence, not a certification: only a qualified assessor decides \
             whether the requirements are met. Titles of controls are descriptions by Invoker."
                .into(),
            "The CSV has more columns than the PDF.".into(),
        ],
        summary: ["implemented", "partial", "not_implemented", "not_applicable", "needs_review", "not_assessed"]
            .into_iter()
            .map(|s| (words(s), of(s).to_string()))
            .collect(),
        columns: columns
            .iter()
            .filter(|c| c.2 || !pdf)
            .map(|c| Column::new(c.0, c.1))
            .collect(),
        rows: controls
            .iter()
            .map(|c| {
                let j = c.judgement.as_ref();
                let cells: [String; 15] = [
                    c.control.number.into(),
                    c.control.title.into(),
                    words(c.counts_as),
                    c.because.unwrap_or_default().into(),
                    j.map(|j| j.statement.clone()).unwrap_or_default(),
                    j.map(|j| j.plan.clone()).unwrap_or_default(),
                    j.map(|j| opt(&j.owner_name)).unwrap_or_default(),
                    j.map(|j| j.judge_name.clone()).unwrap_or_default(),
                    day(j.map(|j| j.judged_at.date())),
                    j.map(|j| opt(&j.approver_name)).unwrap_or_default(),
                    day(j.and_then(|j| j.tested_on)),
                    day(j.and_then(|j| j.review_on)),
                    c.evidence.valid.to_string(),
                    c.evidence.expired.to_string(),
                    c.open_findings.to_string(),
                ];
                let shown = cells.into_iter().zip(&columns);
                shown.filter(|(_, c)| c.2 || !pdf).map(|(v, _)| v).collect()
            })
            .collect(),
        omitted_rows: 0,
    })
}

/// Open risks and what is done about them: the risk treatment plan.
async fn register(pool: &PgPool, limit: i64, pdf: bool) -> DbResult<Report> {
    let risks = risks::list(pool, &risks::RiskFilter::default(), limit).await?;
    let total = risks::count(pool, false).await?;
    let of = |f: &dyn Fn(&risks::Risk) -> bool| risks.iter().filter(|r| f(r)).count().to_string();
    // Heading, width, whether it fits on the page of a PDF, and the cell.
    type Cell = fn(&risks::Risk) -> String;
    let all: [(&str, f32, bool, Cell); 18] = [
        ("No.", 0.6, true, |r| r.number.to_string()),
        ("Risk", 2.2, true, |r| r.title.clone()),
        ("Asset", 1.2, true, |r| r.asset.clone()),
        ("Threat", 2.0, true, |r| r.threat.clone()),
        ("Weakness", 1.6, false, |r| r.vulnerability.clone()),
        ("Before", 1.1, true, |r| {
            format!(
                "{} x {} = {}",
                r.likelihood,
                r.impact,
                r.likelihood * r.impact
            )
        }),
        ("Measures", 1.8, false, |r| r.measures.clone()),
        ("What is left", 1.1, true, |r| {
            let left = r.residual_likelihood.zip(r.residual_impact);
            left.map_or("not rated".into(), |(l, i)| {
                format!("{l} x {i} = {}", l * i)
            })
        }),
        ("Level now", 0.9, true, |r| words(r.level)),
        ("Treatment", 0.9, true, |r| {
            r.treatment.as_deref().map(words).unwrap_or_default()
        }),
        ("State", 1.2, true, |r| words(r.state)),
        ("Reason", 1.6, false, |r| r.reason.clone()),
        ("Plan", 1.8, true, |r| r.plan.clone()),
        ("Owner", 1.0, true, |r| opt(&r.owner_name)),
        ("Review on", 1.1, true, |r| opt(&r.review_on)),
        ("Decided by", 0.9, false, |r| r.judge_name.clone()),
        ("Agreed by", 1.0, true, |r| opt(&r.approver_name)),
        ("Controls", 1.2, false, |r| {
            let of = |c: &frameworks::Link| format!("{} {}", c.framework, c.control);
            r.controls.iter().map(of).collect::<Vec<_>>().join(", ")
        }),
    ];
    let mut summary = vec![("Open risks".to_owned(), total.to_string())];
    for l in ["critical", "high", "medium", "low"] {
        summary.push((format!("{} now", words(l)), of(&|r| r.level == l)));
    }
    for s in ["undecided", "waiting"] {
        summary.push((words(s), of(&|r| r.state == s)));
    }
    summary.push(("Review overdue".into(), of(&|r| r.overdue)));
    Ok(Report {
        title: "Risk register".into(),
        context: vec![
            format!("Generated {}", short(OffsetDateTime::now_utc())),
            "Likelihood and impact go from 1 to 5 and are the judgement of people. Their product is low \
             up to 4, medium up to 9, high up to 15 and critical above."
                .into(),
            "The CSV has more columns than the PDF.".into(),
        ],
        summary,
        columns: all
            .iter()
            .filter(|c| c.2 || !pdf)
            .map(|c| Column::new(c.0, c.1))
            .collect(),
        rows: risks
            .iter()
            .map(|r| {
                let cells = all.iter().filter(|c| c.2 || !pdf);
                cells.map(|c| (c.3)(r)).collect()
            })
            .collect(),
        omitted_rows: (total - risks.len() as i64).max(0) as u64,
    })
}

/// `99.95%`, never rounded up to a target that was missed.
fn uptime_percent(v: Option<f64>) -> String {
    v.map_or("not measured".into(), |v| {
        format!("{:.3}%", (v * 1000.0 + 1e-6).floor() / 1000.0)
    })
}

/// `2 h 5 min`.
fn length(secs: f64) -> String {
    let s = secs.round() as i64;
    match (s / 86_400, s / 3600 % 24, s / 60 % 60, s % 60) {
        (0, 0, 0, s) => format!("{s} s"),
        (0, 0, m, 0) => format!("{m} min"),
        (0, 0, m, s) => format!("{m} min {s} s"),
        (0, h, m, _) => format!("{h} h {m} min"),
        (d, h, _, _) => format!("{d} d {h} h"),
    }
}

/// Uptime of hosts, websites and ports against a target.
async fn uptime(
    pool: &PgPool,
    f: &ReportFilter,
    limit: i64,
    pdf: bool,
    mut context: Vec<String>,
) -> DbResult<Report> {
    let to = f.to.unwrap_or_else(OffsetDateTime::now_utc).date();
    let from = f.from.map_or_else(
        || to.saturating_sub(time::Duration::days(29)),
        OffsetDateTime::date,
    );
    let target = f.target.unwrap_or(availability::TARGET);
    let items = availability::list(pool, &f.scope, &f.which, from, to).await?;
    let t = availability::totals(&items, target);
    let since = availability::since(pool, &f.scope).await?;
    if f.from.is_none() || f.to.is_none() {
        context.push(format!("Period: {from} to {to}"));
    }
    context.push(format!(
        "Days are in UTC. Hosts are measured since {}. Time that was not measured, for example while this \
         server was away, counts neither as up nor as down.",
        since.map_or("today".into(), |d| d.to_string())
    ));
    context.push(
        "Planned: the host was down while Invoker patched it. This does not lower the uptime."
            .into(),
    );
    if f.which.is_empty() && !availability::with_checks(&f.scope, &f.which) {
        context.push(
            "Websites and ports are left out: they belong to no host, group or environment.".into(),
        );
    }
    let hosts = f.which.hosts();
    // The PDF has no room for columns that stay empty.
    let grouped = !pdf || items.iter().any(|i| !i.applications.is_empty());
    // People read the PDF, programs the CSV.
    let secs = |s: f64| {
        if pdf { length(s) } else { format!("{s:.0}") }
    };
    let head = |s: &str| {
        if pdf {
            s.to_owned()
        } else {
            format!("{s} (seconds)")
        }
    };
    let mut columns = vec![
        Column::new("Name", 2.0),
        Column::new("Kind", 0.7),
        Column::new("Environment", 1.0),
        Column::new("Uptime", 0.9),
        Column::new("Target", 0.8),
        Column::new(head("Down"), 1.0),
        Column::new(head("Allowed"), 1.0),
        Column::new(head("Planned"), 1.0),
        Column::new("Outages", 0.7),
        Column::new("Period measured", 0.9),
    ];
    if hosts {
        columns.push(Column::new("Addresses", 1.4));
    }
    if grouped {
        columns.push(Column::new("Applications", 1.4));
    }
    Ok(Report {
        title: "Availability (SLA) report".into(),
        context,
        summary: vec![
            ("Target".into(), format!("{target}%")),
            ("Uptime of all together".into(), uptime_percent(t.uptime)),
            ("Target met".into(), t.met.to_string()),
            ("Target missed".into(), t.missed.to_string()),
            ("Not measured".into(), t.not_measured.to_string()),
        ],
        columns,
        rows: items
            .iter()
            .take(limit as usize)
            .map(|i| {
                let mut row = vec![
                    i.name.clone(),
                    words(&i.kind),
                    opt(&i.environment),
                    uptime_percent(i.uptime()),
                    words(i.status(target)),
                    secs(i.down_secs),
                    secs(i.allowed_secs(target)),
                    secs(i.planned_secs),
                    opt(&i.outages),
                    format!("{:.1}%", i.measured_percent),
                ];
                if hosts {
                    row.push(i.addresses.join(", "));
                }
                if grouped {
                    row.push(i.applications.join(", "));
                }
                row
            })
            .collect(),
        omitted_rows: (items.len() as u64).saturating_sub(limit as u64),
    })
}

/// Build a report with at most `limit` rows. Unknown kinds are `NotFound`.
pub async fn build(
    pool: &PgPool,
    stale_after_intervals: i32,
    kind: &str,
    f: &ReportFilter,
    limit: i64,
    pdf: bool,
) -> DbResult<Report> {
    if let Some(f) = framework(kind) {
        return assessment(pool, f, pdf).await;
    }
    if kind == "risks" {
        return register(pool, limit, pdf).await;
    }
    let ts = stamp(pdf);
    let now = OffsetDateTime::now_utc();
    let mut context = vec![
        format!("Generated {}", short(now)),
        describe(pool, kind, f).await?,
    ];
    if kind != "availability" {
        context.push(zone_line(pdf));
    }
    if !matches!(kind, "patches" | "inventory" | "benchmark" | "availability") {
        context.push(freshness_line(pool, stale_after_intervals).await?);
    }
    let report = match kind {
        "vulnerabilities" => {
            let (rows, total) = reports::vulnerabilities(pool, f, limit).await?;
            let kev = rows.iter().filter(|r| r.kev).count();
            let overdue = rows
                .iter()
                .filter(|r| r.resolved_at.is_none() && r.accepted_until.is_none())
                .filter(|r| r.sla_due_at.is_some_and(|d| d < now))
                .count();
            let hosts: std::collections::BTreeSet<&str> =
                rows.iter().map(|r| r.hostname.as_str()).collect();
            let cves: std::collections::BTreeSet<&str> =
                rows.iter().map(|r| r.cve_id.as_str()).collect();
            Report {
                title: "Vulnerability report".into(),
                context,
                summary: vec![
                    ("Findings".into(), total.to_string()),
                    ("Hosts (in report)".into(), hosts.len().to_string()),
                    ("CVEs (in report)".into(), cves.len().to_string()),
                    ("CISA KEV findings (in report)".into(), kev.to_string()),
                    ("Past SLA (in report)".into(), overdue.to_string()),
                ],
                columns: vec![
                    Column::new("Host", 1.6),
                    Column::new("Environment", 1.0),
                    Column::new("Groups", 1.2),
                    Column::new("OS", 1.4),
                    Column::new("CVE", 1.4),
                    Column::new("Severity", 0.8),
                    Column::new("CVSS", 0.5),
                    Column::new("EPSS", 0.6),
                    Column::new("KEV", 0.4),
                    Column::new("Package", 1.4),
                    Column::new("Installed", 1.6),
                    Column::new("Fixed in", 1.6),
                    Column::new("Risk", 0.6),
                    Column::new("Risk level", 0.8),
                    Column::new("State", 1.1),
                    Column::new("First detected", 1.6),
                    Column::new("SLA due", 1.6),
                    Column::new("Resolved", 1.6),
                ],
                rows: rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.hostname.clone(),
                            opt(&r.environment),
                            r.groups.clone(),
                            opt(&r.os_name),
                            r.cve_id.clone(),
                            opt(&r.severity),
                            r.cvss_score.map(|s| format!("{s:.1}")).unwrap_or_default(),
                            r.epss_score.map(|s| format!("{s:.3}")).unwrap_or_default(),
                            yes_no(r.kev),
                            r.package.clone(),
                            r.installed_version.clone(),
                            r.fixed_version.clone().unwrap_or_else(|| {
                                if r.fix_available {
                                    String::new()
                                } else {
                                    "no fix yet".into()
                                }
                            }),
                            opt(&r.risk_score),
                            opt(&r.risk_level),
                            match (&r.resolution, r.accepted_until) {
                                (Some(res), _) => format!("fixed ({})", res.replace('_', " ")),
                                (None, Some(until)) if !pdf => {
                                    format!("accepted until {}", until.date())
                                }
                                (None, Some(until)) => {
                                    format!("accepted until {}", invoker_localtime::day(until))
                                }
                                (None, None) => r.state.replace('_', " "),
                            },
                            ts(Some(r.first_detected_at)),
                            ts(r.sla_due_at),
                            ts(r.resolved_at),
                        ]
                    })
                    .collect(),
                omitted_rows: (total - rows.len() as i64).max(0) as u64,
            }
        }
        "compliance" => {
            let s = compliance::summary(pool, &f.scope).await?;
            let (rows, total) = reports::compliance(pool, f, limit).await?;
            let pct = |v: Option<f64>| {
                v.map(|p| format!("{p:.1}%"))
                    .unwrap_or_else(|| "n/a".into())
            };
            Report {
                title: "Patch compliance report".into(),
                context,
                summary: vec![
                    (
                        "Compliance (assessed hosts)".into(),
                        pct(s.compliance_percent),
                    ),
                    (
                        "Compliant / assessed hosts".into(),
                        format!("{} / {}", s.hosts_compliant, s.hosts_assessed),
                    ),
                    (
                        "Hosts not assessed".into(),
                        (s.hosts - s.hosts_assessed).to_string(),
                    ),
                    ("Findings past SLA".into(), s.overdue.to_string()),
                    (
                        "Accepted findings (not counted)".into(),
                        s.accepted_findings.to_string(),
                    ),
                    (
                        "Critical / high past SLA".into(),
                        format!("{} / {}", s.overdue_critical, s.overdue_high),
                    ),
                    (
                        "Unpatched critical assets".into(),
                        s.unpatched_critical_assets.to_string(),
                    ),
                    (
                        "Open findings older than 90 days".into(),
                        s.age_over_90.to_string(),
                    ),
                    ("Reboot pending".into(), s.reboot_pending.to_string()),
                    (
                        "Remediated in 30 days (within SLA)".into(),
                        format!("{} ({})", s.remediated_30d, s.remediated_within_sla_30d),
                    ),
                    (
                        "Mean days to remediate (90 days)".into(),
                        s.mean_days_to_remediate_90d
                            .map(|d| format!("{d:.1}"))
                            .unwrap_or_else(|| "n/a".into()),
                    ),
                    (
                        "Patch success rate (30 days)".into(),
                        pct(s.patch_success_percent_30d),
                    ),
                    (
                        "Failed patch jobs (30 days)".into(),
                        s.patch_jobs_failed_30d.to_string(),
                    ),
                ],
                columns: vec![
                    Column::new("Host", 1.6),
                    Column::new("Environment", 1.0),
                    Column::new("Groups", 1.4),
                    Column::new("OS", 1.5),
                    Column::new("Criticality", 0.8),
                    Column::new("Compliant", 0.8),
                    Column::new("Open findings", 1.0),
                    Column::new("Past SLA", 0.7),
                    Column::new("Critical risk", 0.9),
                    Column::new("High risk", 0.7),
                    Column::new("KEV", 0.5),
                    Column::new("Oldest SLA missed", 1.3),
                    Column::new("Reboot pending", 1.0),
                    Column::new("Last assessed", 1.3),
                ],
                rows: rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.hostname.clone(),
                            opt(&r.environment),
                            r.groups.clone(),
                            opt(&r.os_name),
                            r.criticality.clone(),
                            match r.compliant {
                                Some(true) => "yes".into(),
                                Some(false) => "no".into(),
                                None => "not assessed".into(),
                            },
                            r.open_findings.to_string(),
                            r.overdue.to_string(),
                            r.risk_critical.to_string(),
                            r.risk_high.to_string(),
                            r.kev.to_string(),
                            ts(r.oldest_overdue_since),
                            yes_no(r.reboot_required),
                            ts(r.assessed_at),
                        ]
                    })
                    .collect(),
                omitted_rows: (total - rows.len() as i64).max(0) as u64,
            }
        }
        "patches" => {
            let (rows, total) = reports::patch_history(pool, f, limit).await?;
            let ok = rows
                .iter()
                .filter(|r| r.target_status == "verified")
                .count();
            let failed = rows
                .iter()
                .filter(|r| {
                    matches!(
                        r.target_status.as_str(),
                        "failed"
                            | "timed_out"
                            | "verification_failed"
                            | "health_failed"
                            | "plan_failed"
                    )
                })
                .count();
            let jobs: std::collections::BTreeSet<Uuid> = rows.iter().map(|r| r.job_id).collect();
            Report {
                title: "Patch history report".into(),
                context,
                summary: vec![
                    ("Host results".into(), total.to_string()),
                    ("Jobs (in report)".into(), jobs.len().to_string()),
                    ("Verified (in report)".into(), ok.to_string()),
                    ("Failed (in report)".into(), failed.to_string()),
                ],
                columns: vec![
                    Column::new("Job", 1.8),
                    Column::new("Job status", 1.2),
                    Column::new("Selection", 0.8),
                    Column::new("Host", 1.4),
                    Column::new("Environment", 0.9),
                    Column::new("Host result", 1.1),
                    Column::new("Changes", 0.6),
                    Column::new("Reboot needed", 0.7),
                    Column::new("Created by", 0.9),
                    Column::new("Approved by", 0.9),
                    Column::new("Started", 1.5),
                    Column::new("Finished", 1.5),
                    Column::new("Verified", 1.5),
                    Column::new("Error", 2.0),
                ],
                rows: rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.job_name.clone(),
                            r.job_status.replace('_', " "),
                            r.selection_kind.clone(),
                            r.hostname.clone(),
                            opt(&r.environment),
                            r.target_status.replace('_', " "),
                            opt(&r.plan_changes),
                            r.reboot_required.map(yes_no).unwrap_or_default(),
                            opt(&r.created_by),
                            opt(&r.approved_by),
                            ts(r.started_at),
                            ts(r.finished_at),
                            ts(r.verified_at),
                            opt(&r.error),
                        ]
                    })
                    .collect(),
                omitted_rows: (total - rows.len() as i64).max(0) as u64,
            }
        }
        "availability" => uptime(pool, f, limit, pdf, context).await?,
        "inventory" => {
            let (rows, total) = reports::inventory(pool, f, limit).await?;
            let count = |p: fn(&reports::InventoryRow) -> bool| {
                rows.iter().filter(|r| p(r)).count().to_string()
            };
            Report {
                title: "Host inventory report".into(),
                context,
                summary: vec![
                    ("Hosts".into(), total.to_string()),
                    (
                        "With security updates (in report)".into(),
                        count(|r| r.security_update_count.is_some_and(|n| n > 0)),
                    ),
                    (
                        "Update status unknown (in report)".into(),
                        count(|r| r.update_count.is_none()),
                    ),
                    (
                        "Reboot pending (in report)".into(),
                        count(|r| r.reboot_required),
                    ),
                ],
                columns: vec![
                    Column::new("Host", 1.6),
                    Column::new("IP addresses", 1.4),
                    Column::new("OS", 1.5),
                    Column::new("Kernel", 1.5),
                    Column::new("Arch", 0.6),
                    Column::new("Environment", 1.0),
                    Column::new("Groups", 1.2),
                    Column::new("Criticality", 0.8),
                    Column::new("Agent", 0.6),
                    Column::new("Packages", 0.7),
                    Column::new("Updates", 0.7),
                    Column::new("Security updates", 0.8),
                    Column::new("Reboot pending", 0.8),
                    Column::new("Last heartbeat", 1.3),
                    Column::new("Last inventory", 1.3),
                ],
                rows: rows
                    .iter()
                    .map(|r| {
                        let known = |n: Option<i32>| {
                            n.map(|n| n.to_string()).unwrap_or_else(|| "unknown".into())
                        };
                        vec![
                            r.hostname.clone(),
                            r.ip_addresses.clone(),
                            opt(&r.os_name),
                            opt(&r.kernel_version),
                            opt(&r.architecture),
                            opt(&r.environment),
                            r.groups.clone(),
                            r.criticality.clone(),
                            r.agent_version.clone(),
                            r.package_count.to_string(),
                            known(r.update_count),
                            known(r.security_update_count),
                            yes_no(r.reboot_required),
                            ts(r.last_seen_at),
                            ts(r.last_inventory_at),
                        ]
                    })
                    .collect(),
                omitted_rows: (total - rows.len() as i64).max(0) as u64,
            }
        }
        "benchmark" => {
            let (rows, total) = reports::benchmark(pool, f, limit).await?;
            let scores: Vec<f64> = rows.iter().filter_map(|r| r.score).collect();
            let number = |n: Option<i32>| n.map(|n| n.to_string()).unwrap_or_default();
            Report {
                title: "CIS benchmark report".into(),
                context,
                summary: vec![
                    ("Results listed".into(), scores.len().to_string()),
                    (
                        "Average score".into(),
                        if scores.is_empty() {
                            "n/a".into()
                        } else {
                            format!("{:.1}", scores.iter().sum::<f64>() / scores.len() as f64)
                        },
                    ),
                    (
                        "Hosts without a result".into(),
                        (rows.len() - scores.len()).to_string(),
                    ),
                    (
                        "Failed rules".into(),
                        rows.iter()
                            .map(|r| i64::from(r.failed.unwrap_or(0)))
                            .sum::<i64>()
                            .to_string(),
                    ),
                ],
                columns: vec![
                    Column::new("Host", 1.6),
                    Column::new("OS", 1.5),
                    Column::new("Environment", 1.0),
                    Column::new("Groups", 1.4),
                    Column::new("Profile", 1.4),
                    Column::new("Score", 0.6),
                    Column::new("Passed", 0.6),
                    Column::new("Failed", 0.6),
                    Column::new("Not decided", 0.9),
                    Column::new("Content version", 1.1),
                    Column::new("Scanned", 1.3),
                ],
                rows: rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.hostname.clone(),
                            opt(&r.os_name),
                            opt(&r.environment),
                            r.groups.clone(),
                            match r.profile.as_deref() {
                                Some("cis_level1_server") => "CIS Level 1 Server".into(),
                                Some("cis_level2_server") => "CIS Level 2 Server".into(),
                                _ => "not scanned".into(),
                            },
                            r.score.map(|s| format!("{s:.1}")).unwrap_or_default(),
                            number(r.passed),
                            number(r.failed),
                            number(r.unclear),
                            opt(&r.content_version),
                            ts(r.finished_at),
                        ]
                    })
                    .collect(),
                omitted_rows: (total - rows.len() as i64).max(0) as u64,
            }
        }
        _ => return Err(DbError::NotFound),
    };
    Ok(report)
}
