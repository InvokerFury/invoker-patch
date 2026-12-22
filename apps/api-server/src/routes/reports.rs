//! Exportable reports (CSV and PDF): vulnerabilities, compliance and patch
//! history. Needs `reports.read`; every export is audited with its filters.
//!
//! Exports are bounded: CSV up to [`CSV_LIMIT`] rows, PDF up to
//! [`PDF_LIMIT`]. When more rows match, the PDF says how many were left
//! out and the response carries `X-Report-Omitted-Rows`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderName, header};
use axum::response::IntoResponse;
use invoker_audit::AuditEvent;
use invoker_database::repo::compliance::{self, Scope};
use invoker_database::repo::reports::{self, ReportFilter};
use invoker_rbac::Permission;
use invoker_reporting::{Column, Report};
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, OffsetDateTime, Time};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::compliance::validate_scope;
use crate::state::AppState;

pub const CSV_LIMIT: i64 = 100_000;
pub const PDF_LIMIT: i64 = 2_000;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ReportQuery {
    /// `csv` (default) or `pdf`.
    pub format: Option<String>,
    /// First day included, `YYYY-MM-DD` (UTC).
    pub from: Option<String>,
    /// Last day included, `YYYY-MM-DD` (UTC).
    pub to: Option<String>,
    pub group_id: Option<Uuid>,
    pub environment: Option<String>,
    pub os_distro: Option<String>,
    pub agent_id: Option<Uuid>,
    /// CVE severity: critical, high, medium or low.
    pub severity: Option<String>,
    pub cve_id: Option<String>,
    /// Vulnerabilities: open (default), resolved or all. Patch history: a
    /// target status (verified, failed, ...).
    pub status: Option<String>,
}

const TARGET_STATUSES: &[&str] = &[
    "planning",
    "planned",
    "nothing_to_do",
    "plan_failed",
    "queued",
    "running",
    "verifying",
    "verified",
    "failed",
    "plan_changed",
    "rejected",
    "timed_out",
    "verification_failed",
    "cancelled",
    "skipped",
];

fn day(s: &str, end: bool) -> ApiResult<OffsetDateTime> {
    let d = Date::parse(s, format_description!("[year]-[month]-[day]"))
        .map_err(|_| ApiError::validation("dates must be YYYY-MM-DD"))?;
    let t = if end {
        Time::from_hms_nano(23, 59, 59, 999_999_999).unwrap_or(Time::MIDNIGHT)
    } else {
        Time::MIDNIGHT
    };
    Ok(d.with_time(t).assume_utc())
}

fn filter(kind: &str, q: &ReportQuery) -> ApiResult<ReportFilter> {
    let scope = Scope {
        group_id: q.group_id,
        environment: q.environment.clone().filter(|e| !e.is_empty()),
        os_distro: q.os_distro.clone().filter(|e| !e.is_empty()),
        agent_id: q.agent_id,
    };
    validate_scope(&scope)?;
    let from = q
        .from
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| day(s, false))
        .transpose()?;
    let to =
        q.to.as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| day(s, true))
            .transpose()?;
    if let (Some(f), Some(t)) = (from, to)
        && f > t
    {
        return Err(ApiError::validation("from must not be after to"));
    }
    let severity = q.severity.clone().filter(|s| !s.is_empty());
    if let Some(s) = severity.as_deref()
        && !matches!(s, "critical" | "high" | "medium" | "low")
    {
        return Err(ApiError::validation(
            "severity must be critical, high, medium or low",
        ));
    }
    let cve_id = q
        .cve_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| {
            invoker_cve_intelligence::normalize_cve_id(s)
                .ok_or_else(|| ApiError::validation("invalid CVE id"))
        })
        .transpose()?;
    let status = q.status.clone().filter(|s| !s.is_empty());
    if let Some(s) = status.as_deref() {
        let ok = match kind {
            "vulnerabilities" => matches!(s, "open" | "resolved" | "all"),
            "patches" => TARGET_STATUSES.contains(&s),
            _ => false,
        };
        if !ok {
            return Err(ApiError::validation(format!(
                "status `{s}` is not valid for this report"
            )));
        }
    }
    Ok(ReportFilter {
        scope,
        from,
        to,
        severity,
        cve_id,
        status,
    })
}

/// Timestamps: RFC 3339 in CSV (machine-readable), minutes in PDF.
fn stamp(pdf: bool) -> impl Fn(Option<OffsetDateTime>) -> String {
    move |t| {
        t.and_then(|t| {
            if pdf {
                t.format(format_description!("[year]-[month]-[day] [hour]:[minute]"))
                    .ok()
            } else {
                t.format(&Rfc3339).ok()
            }
        })
        .unwrap_or_default()
    }
}

fn short(t: OffsetDateTime) -> String {
    t.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute] UTC"
    ))
    .unwrap_or_default()
}

fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map(ToString::to_string).unwrap_or_default()
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.to_owned()
}

/// Human-readable filter line, e.g. "Filters: environment production, ...".
async fn describe(state: &AppState, kind: &str, f: &ReportFilter) -> ApiResult<String> {
    let mut parts = vec![];
    if let Some(g) = f.scope.group_id {
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM host_groups WHERE id = $1")
            .bind(g)
            .fetch_optional(&state.pool)
            .await
            .map_err(invoker_database::DbError::from)?;
        parts.push(format!("group {}", name.unwrap_or_else(|| g.to_string())));
    }
    if let Some(a) = f.scope.agent_id {
        let name: Option<String> = sqlx::query_scalar("SELECT hostname FROM agents WHERE id = $1")
            .bind(a)
            .fetch_optional(&state.pool)
            .await
            .map_err(invoker_database::DbError::from)?;
        parts.push(format!("host {}", name.unwrap_or_else(|| a.to_string())));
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
    let day = |t: OffsetDateTime| t.date().to_string();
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

async fn freshness_line(state: &AppState) -> ApiResult<String> {
    let sources =
        reports::intel_freshness(&state.pool, state.cfg.intel.stale_after_intervals as i32).await?;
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

async fn build(state: &AppState, kind: &str, f: &ReportFilter, pdf: bool) -> ApiResult<Report> {
    let limit = if pdf { PDF_LIMIT } else { CSV_LIMIT };
    let ts = stamp(pdf);
    let now = OffsetDateTime::now_utc();
    let mut context = vec![
        format!("Generated {}", short(now)),
        describe(state, kind, f).await?,
    ];
    if !matches!(kind, "patches" | "inventory") {
        context.push(freshness_line(state).await?);
    }
    let report = match kind {
        "vulnerabilities" => {
            let (rows, total) = reports::vulnerabilities(&state.pool, f, limit).await?;
            let kev = rows.iter().filter(|r| r.kev).count();
            let overdue = rows
                .iter()
                .filter(|r| r.resolved_at.is_none() && r.sla_due_at.is_some_and(|d| d < now))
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
                            match &r.resolution {
                                Some(res) => format!("fixed ({})", res.replace('_', " ")),
                                None => r.state.replace('_', " "),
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
            let s = compliance::summary(&state.pool, &f.scope).await?;
            let (rows, total) = reports::compliance(&state.pool, f, limit).await?;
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
            let (rows, total) = reports::patch_history(&state.pool, f, limit).await?;
            let ok = rows
                .iter()
                .filter(|r| r.target_status == "verified")
                .count();
            let failed = rows
                .iter()
                .filter(|r| {
                    matches!(
                        r.target_status.as_str(),
                        "failed" | "timed_out" | "verification_failed" | "plan_failed"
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
        "inventory" => {
            let (rows, total) = reports::inventory(&state.pool, f, limit).await?;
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
        _ => return Err(ApiError::NotFound),
    };
    Ok(report)
}

/// Export a report. `kind` is `vulnerabilities`, `compliance`, `patches` or
/// `inventory`.
#[utoipa::path(get, path = "/api/v1/reports/{kind}", tag = "reports", params(ReportQuery),
    responses(
        (status = 200, content_type = "text/csv", body = String),
        (status = 200, content_type = "application/pdf", body = Vec<u8>),
        (status = 404), (status = 422)))]
pub async fn export(
    State(state): State<AppState>,
    principal: Principal,
    Path(kind): Path<String>,
    Query(q): Query<ReportQuery>,
) -> ApiResult<impl IntoResponse> {
    principal.require(Permission::ReportsRead)?;
    if !matches!(
        kind.as_str(),
        "vulnerabilities" | "compliance" | "patches" | "inventory"
    ) {
        return Err(ApiError::NotFound);
    }
    let pdf = match q.format.as_deref() {
        None | Some("csv") => false,
        Some("pdf") => true,
        Some(_) => return Err(ApiError::validation("format must be csv or pdf")),
    };
    let f = filter(&kind, &q)?;
    let report = build(&state, &kind, &f, pdf).await?;
    let now = OffsetDateTime::now_utc();

    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("report.export")
            .target("report", kind.clone())
            .details(serde_json::json!({
                "format": if pdf { "pdf" } else { "csv" },
                "rows": report.rows.len(),
                "omitted_rows": report.omitted_rows,
                "filters": {
                    "from": q.from, "to": q.to, "group_id": f.scope.group_id,
                    "environment": f.scope.environment, "os_distro": f.scope.os_distro,
                    "agent_id": f.scope.agent_id, "severity": f.severity,
                    "cve_id": f.cve_id, "status": f.status,
                },
            })),
    )
    .await?;
    metrics::counter!("invoker_report_exports_total", "kind" => kind.clone(),
        "format" => if pdf { "pdf" } else { "csv" })
    .increment(1);

    let stamp = now
        .format(format_description!("[year][month][day]-[hour][minute]"))
        .unwrap_or_default();
    let (body, ctype, ext) = if pdf {
        (
            invoker_reporting::to_pdf(&report, &short(now)),
            "application/pdf",
            "pdf",
        )
    } else {
        (
            invoker_reporting::to_csv(&report).into_bytes(),
            "text/csv; charset=utf-8",
            "csv",
        )
    };
    let file = format!(
        "attachment; filename=\"{}\"",
        invoker_reporting::safe_filename(&format!("invoker-{kind}-{stamp}.{ext}"))
    );
    Ok((
        [
            (header::CONTENT_TYPE, ctype.to_owned()),
            (header::CONTENT_DISPOSITION, file),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (
                HeaderName::from_static("x-report-omitted-rows"),
                report.omitted_rows.to_string(),
            ),
        ],
        body,
    ))
}
