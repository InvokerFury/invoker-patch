//! Vulnerability assessments: per-host findings, affected hosts per CVE and
//! fleet counts. Findings are computed by the worker; this module only
//! reads them and lets operators queue a reassessment.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use invoker_audit::AuditEvent;
use invoker_database::repo::{groups, vulns};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Fleet-wide vulnerability counts.
#[utoipa::path(get, path = "/api/v1/vulnerabilities/summary", tag = "vulnerabilities",
    responses((status = 200, body = vulns::VulnSummary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<vulns::VulnSummary>> {
    let allowed = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    Ok(Json(vulns::summary(&state.pool, allowed).await?))
}

/// CVEs with open findings on active hosts, one row per CVE.
#[utoipa::path(get, path = "/api/v1/vulnerabilities", tag = "vulnerabilities",
    params(vulns::FleetVulnFilter, PageRequest),
    responses((status = 200, body = Page<vulns::FleetVulnerability>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<vulns::FleetVulnFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<vulns::FleetVulnerability>>> {
    let allowed = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    if f.search.as_deref().is_some_and(|s| s.len() > 128)
        || f.os_distro.as_deref().is_some_and(|s| s.len() > 64)
    {
        return Err(ApiError::validation("filter too long"));
    }
    if let Some(s) = f.severity.as_deref()
        && !matches!(s, "critical" | "high" | "medium" | "low" | "unscored")
    {
        return Err(ApiError::validation(
            "severity must be critical, high, medium, low or unscored",
        ));
    }
    if let Some(s) = f.sort.as_deref()
        && !matches!(s, "risk" | "cvss" | "epss" | "hosts" | "newest" | "cve")
    {
        return Err(ApiError::validation(
            "sort must be risk, cvss, epss, hosts, newest or cve",
        ));
    }
    Ok(Json(
        vulns::list_fleet(&state.pool, &f, page, allowed).await?,
    ))
}

/// Findings for one host, with source scores and the evidence behind each.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/vulnerabilities", tag = "vulnerabilities",
    params(vulns::VulnFilter, PageRequest),
    responses((status = 200, body = Page<vulns::HostVulnerability>)))]
pub async fn host_findings(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(filter): Query<vulns::VulnFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<vulns::HostVulnerability>>> {
    principal.require_host(Permission::VulnerabilitiesRead, id)?;
    validate(&filter)?;
    Ok(Json(
        vulns::list_for_host(&state.pool, id, &filter, page).await?,
    ))
}

/// Queue a fresh assessment of a host. The worker picks it up within
/// seconds; findings change only from the host's reported inventory.
#[utoipa::path(post, path = "/api/v1/hosts/{id}/assess", tag = "vulnerabilities",
    responses((status = 202), (status = 404)))]
pub async fn request_assessment(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require_host(Permission::VulnerabilitiesRead, id)?;
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    if !vulns::request(&mut *tx, id).await? {
        return Err(ApiError::NotFound);
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host.assess_request").target("agent", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

/// Hosts with an open finding for a CVE.
#[utoipa::path(get, path = "/api/v1/cves/{id}/hosts", tag = "vulnerabilities", params(PageRequest),
    responses((status = 200, body = Page<vulns::AffectedHost>), (status = 404)))]
pub async fn affected_hosts(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<String>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<vulns::AffectedHost>>> {
    let allowed = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    let id = invoker_cve_intelligence::normalize_cve_id(&id).ok_or(ApiError::NotFound)?;
    Ok(Json(
        vulns::affected_hosts(&state.pool, &id, page, allowed).await?,
    ))
}

/// Business context that feeds the platform risk score.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HostContext {
    /// `low`, `medium`, `high` or `critical`. Omit to keep.
    pub criticality: Option<String>,
    /// true, false, or null for unknown. Omit to keep.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<bool>)]
    pub internet_exposed: Option<Option<bool>>,
    /// Deployment environment (`production`, `staging`, ...), or null to
    /// clear. Omit to keep.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub environment: Option<Option<String>>,
    /// The host's groups (replaces them). Omit to keep.
    pub group_ids: Option<Vec<Uuid>>,
}

/// Distinguish an explicit `null` from an omitted field.
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    use serde::Deserialize;
    Ok(Some(Option::<T>::deserialize(d)?))
}

/// Set a host's criticality and internet exposure, then rescore its
/// findings. Audited.
#[utoipa::path(patch, path = "/api/v1/hosts/{id}/context", tag = "vulnerabilities",
    request_body = HostContext, responses((status = 204), (status = 404), (status = 422)))]
pub async fn set_context(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<HostContext>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    if let Some(c) = body.criticality.as_deref()
        && invoker_vulnerability_engine::risk::Criticality::parse(c).is_none()
    {
        return Err(ApiError::validation(
            "criticality must be low, medium, high or critical",
        ));
    }
    let environment = body
        .environment
        .clone()
        .map(|e| e.map(|e| e.trim().to_owned()).filter(|e| !e.is_empty()));
    if let Some(Some(e)) = &environment
        && !groups::valid_environment(e)
    {
        return Err(ApiError::validation(
            "environment must be lowercase letters, digits, - or _ (start with a letter, at most 32)",
        ));
    }
    let group_ids = body.group_ids.as_ref().map(|g| {
        let mut g = g.clone();
        g.sort();
        g.dedup();
        g
    });
    if group_ids.as_ref().is_some_and(|g| g.len() > 50) {
        return Err(ApiError::validation("at most 50 groups per host"));
    }
    if body.criticality.is_none()
        && body.internet_exposed.is_none()
        && environment.is_none()
        && group_ids.is_none()
    {
        return Err(ApiError::validation("nothing to change"));
    }
    let mut tx = state.pool.begin().await?;
    if !vulns::set_host_context(
        &mut *tx,
        id,
        body.criticality.as_deref(),
        body.internet_exposed,
    )
    .await?
    {
        return Err(ApiError::NotFound);
    }
    if let Some(env) = &environment {
        groups::set_environment(&mut tx, id, env.as_deref()).await?;
    }
    if let Some(g) = &group_ids {
        let unknown = groups::unknown_groups(&mut tx, g).await?;
        if let Some(u) = unknown.first() {
            return Err(ApiError::Validation(format!("unknown host group {u}")));
        }
        groups::set_host_groups(&mut tx, id, g).await?;
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("host.context_update")
            .target("agent", id.to_string())
            .details(serde_json::json!({
                "criticality": body.criticality,
                "internet_exposed": body.internet_exposed,
                "environment": environment,
                "group_ids": group_ids,
            })),
    )
    .await?;
    tx.commit().await?;
    vulns::rescore_host(&state.pool, id, &vulns::sla_from(&state.cfg.risk.sla)).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn validate(filter: &vulns::VulnFilter) -> ApiResult<()> {
    if filter.search.as_deref().is_some_and(|s| s.len() > 200) {
        return Err(ApiError::validation("search term too long"));
    }
    if let Some(s) = filter.status.as_deref()
        && !matches!(s, "open" | "accepted" | "resolved" | "all")
    {
        return Err(ApiError::validation(
            "status must be open, accepted, resolved or all",
        ));
    }
    if let Some(s) = filter.severity.as_deref()
        && !matches!(s, "critical" | "high" | "medium" | "low" | "none")
    {
        return Err(ApiError::validation("unknown severity"));
    }
    if let Some(s) = filter.sort.as_deref()
        && !vulns::VULN_SORTS.contains(&s)
    {
        return Err(ApiError::validation("unknown sort"));
    }
    if let Some(s) = filter.risk_level.as_deref()
        && !matches!(s, "critical" | "high" | "medium" | "low")
    {
        return Err(ApiError::validation("unknown risk level"));
    }
    Ok(())
}

/// The same findings as CSV, with the filters of the list view, up to
/// 20,000 rows. Cells that a spreadsheet would read as a formula are
/// prefixed with `'`.
#[utoipa::path(get, path = "/api/v1/hosts/{id}/vulnerabilities/export", tag = "vulnerabilities",
    params(vulns::VulnFilter),
    responses((status = 200, content_type = "text/csv", body = String), (status = 404)))]
pub async fn export_host_findings(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(filter): Query<vulns::VulnFilter>,
) -> ApiResult<impl IntoResponse> {
    principal.require_host(Permission::VulnerabilitiesRead, id)?;
    validate(&filter)?;
    // NotFound for an unknown host; the hostname names the file.
    let hostname = invoker_database::repo::agents::get(&state.pool, id, 0)
        .await?
        .host
        .hostname;
    let page = vulns::export_for_host(&state.pool, id, &filter).await?;
    let body = findings_csv(&hostname, &page.items);
    let file = format!(
        "attachment; filename=\"vulnerabilities-{}.csv\"",
        safe_filename(&hostname)
    );
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (header::CONTENT_DISPOSITION, file),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        body,
    ))
}

const CSV_HEADER: &[&str] = &[
    "host",
    "cve",
    "package",
    "arch",
    "installed_version",
    "fixed_version",
    "fix_available",
    "fix_requires_subscription",
    "state",
    "confidence",
    "risk_score",
    "risk_level",
    "sla_due_at",
    "cvss",
    "severity",
    "epss",
    "kev",
    "advisories",
    "first_detected_at",
    "last_detected_at",
    "resolved_at",
    "resolution",
    "accepted_until",
];

fn findings_csv(hostname: &str, rows: &[vulns::HostVulnerability]) -> String {
    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    let mut out = String::new();
    push_row(&mut out, CSV_HEADER.iter().map(|h| (*h).to_owned()));
    for v in rows {
        let advisories = v
            .evidence
            .0
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| e["advisory_id"].as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        push_row(
            &mut out,
            [
                hostname.to_owned(),
                v.cve_id.clone(),
                v.package.clone(),
                v.arch.clone(),
                v.installed_version.clone(),
                v.fixed_version.clone().unwrap_or_default(),
                v.fix_available.to_string(),
                v.fix_requires_subscription.to_string(),
                v.state.clone(),
                v.confidence.clone(),
                v.risk_score.map(|s| s.to_string()).unwrap_or_default(),
                v.risk_level.clone().unwrap_or_default(),
                v.sla_due_at.map(fmt).unwrap_or_default(),
                v.cvss_score.map(|s| format!("{s:.1}")).unwrap_or_default(),
                v.severity.clone().unwrap_or_default(),
                v.epss_score.map(|s| format!("{s:.5}")).unwrap_or_default(),
                v.kev.to_string(),
                advisories,
                fmt(v.first_detected_at),
                fmt(v.last_detected_at),
                v.resolved_at.map(fmt).unwrap_or_default(),
                v.resolution.clone().unwrap_or_default(),
                v.accepted_until.map(fmt).unwrap_or_default(),
            ]
            .into_iter(),
        );
    }
    out
}

/// RFC 4180 quoting, plus a `'` before cells a spreadsheet would treat as
/// a formula. Package and advisory data comes from outside sources.
fn csv_cell(raw: &str) -> String {
    let guarded = if raw.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{raw}")
    } else {
        raw.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn push_row(out: &mut String, cells: impl Iterator<Item = String>) {
    let line: Vec<String> = cells.map(|c| csv_cell(&c)).collect();
    out.push_str(&line.join(","));
    out.push_str("\r\n");
}

fn safe_filename(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_are_quoted_and_formula_guarded() {
        assert_eq!(csv_cell("openssl"), "openssl");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_cell("-1+2"), "'-1+2");
        assert_eq!(csv_cell("@x,y"), "\"'@x,y\"");
        assert_eq!(safe_filename("web-01.example/../x"), "web-01.example_.._x");
    }
}
