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
use invoker_database::repo::availability::Select;
use invoker_database::repo::compliance::Scope;
use invoker_database::repo::reports::ReportFilter;
use invoker_rbac::Permission;
use invoker_reporting::build::{KINDS, PDF_LIMIT, build, short, whole};
use serde::Deserialize;
use time::macros::format_description;
use time::{Date, OffsetDateTime, Time};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::availability::{check_period, valid_select, valid_target};
use crate::routes::compliance::validate_scope;
use crate::state::AppState;

pub const CSV_LIMIT: i64 = 100_000;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ReportQuery {
    /// `csv` (default) or `pdf`.
    pub format: Option<String>,
    /// First day included, `YYYY-MM-DD`, in the time zone of the installation
    /// (availability: UTC).
    pub from: Option<String>,
    /// Last day included, `YYYY-MM-DD`, like `from`.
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
    /// Availability: percent from 50 to 100, 99.9 when omitted.
    pub target: Option<f64>,
    /// Availability: `hosts`, or `checks` for websites and ports.
    pub show: Option<String>,
    /// Availability: only what belongs to this application.
    pub application_id: Option<Uuid>,
}

const TARGET_STATUSES: &[&str] = &[
    "planning",
    "planned",
    "nothing_to_do",
    "plan_failed",
    "queued",
    "running",
    "verifying",
    "checking",
    "verified",
    "failed",
    "plan_changed",
    "rejected",
    "timed_out",
    "verification_failed",
    "health_failed",
    "cancelled",
    "skipped",
];

fn day(kind: &str, s: &str, end: bool) -> ApiResult<OffsetDateTime> {
    let d = Date::parse(s, format_description!("[year]-[month]-[day]"))
        .map_err(|_| ApiError::validation("dates must be YYYY-MM-DD"))?;
    // Availability is recorded for each UTC day.
    if kind != "availability"
        && let Some((first, last)) = invoker_localtime::day_bounds(d)
    {
        return Ok(if end { last } else { first });
    }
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
        allowed: None,
    };
    validate_scope(&scope)?;
    let from = q
        .from
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| day(kind, s, false))
        .transpose()?;
    let to =
        q.to.as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| day(kind, s, true))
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
            "vulnerabilities" => matches!(s, "open" | "accepted" | "resolved" | "all"),
            "patches" => TARGET_STATUSES.contains(&s),
            _ => false,
        };
        if !ok {
            return Err(ApiError::validation(format!(
                "status `{s}` is not valid for this report"
            )));
        }
    }
    if q.target.is_some() && kind != "availability" {
        return Err(ApiError::validation(
            "a target applies to availability only",
        ));
    }
    q.target.map(valid_target).transpose()?;
    let which = Select {
        show: q.show.clone().filter(|s| !s.is_empty()),
        application_id: q.application_id,
    };
    if !which.is_empty() && kind != "availability" {
        return Err(ApiError::validation(
            "show and application_id apply to availability only",
        ));
    }
    valid_select(&which)?;
    if kind == "availability" {
        let to = to.unwrap_or_else(OffsetDateTime::now_utc).date();
        check_period(from.map_or(to, OffsetDateTime::date), to)?;
    }
    Ok(ReportFilter {
        scope,
        from,
        to,
        severity,
        cve_id,
        status,
        target: q.target,
        which,
    })
}

/// Export a report. `kind` is `vulnerabilities`, `compliance`, `patches`,
/// `inventory`, `benchmark`, `availability`, `pci_dss`, `iso_27001` or `risks`.
/// The last three cover all hosts, take no filters and are not for users limited to host groups.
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
    let allowed = principal.require_hosts(Permission::ReportsRead)?;
    if !KINDS.contains(&kind.as_str()) {
        return Err(ApiError::NotFound);
    }
    if kind == "availability" {
        principal.require_hosts(Permission::MetricsRead)?;
    }
    let pdf = match q.format.as_deref() {
        None | Some("csv") => false,
        Some("pdf") => true,
        Some(_) => return Err(ApiError::validation("format must be csv or pdf")),
    };
    invoker_database::repo::time_settings::apply(&state.pool).await?;
    let mut f = filter(&kind, &q)?;
    if whole(&kind) {
        principal.require(Permission::ReportsRead)?;
        if !f.is_empty() {
            return Err(ApiError::validation("this report takes no filters"));
        }
    }
    f.scope.allowed = allowed.map(<[_]>::to_vec);
    // Applications name hosts that such a user must not know of.
    if f.scope.allowed.is_some() && f.which.by_application() {
        return Err(ApiError::NotFound);
    }
    // The report names the host and the group it was filtered by.
    let host_hidden = |a: Uuid| matches!(&f.scope.allowed, Some(hosts) if !hosts.contains(&a));
    if f.scope.agent_id.is_some_and(host_hidden)
        || f.scope.group_id.is_some_and(|g| !principal.sees_group(g))
    {
        return Err(ApiError::NotFound);
    }
    let limit = if pdf { PDF_LIMIT } else { CSV_LIMIT };
    let stale = state.cfg.intel.stale_after_intervals as i32;
    let report = build(&state.pool, stale, &kind, &f, limit, pdf).await?;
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
                    "cve_id": f.cve_id, "status": f.status, "target": f.target,
                    "show": f.which.show, "application_id": f.which.application_id,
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
        let brand = invoker_database::repo::branding::get(&state.pool)
            .await?
            .into();
        (
            invoker_reporting::to_pdf(&report, &short(now), &brand),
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
