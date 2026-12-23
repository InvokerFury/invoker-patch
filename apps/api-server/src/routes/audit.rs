use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderName, header};
use axum::response::IntoResponse;
use invoker_audit::{AuditEvent, AuditFilter, AuditRecord};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use invoker_reporting::push_csv_row;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Most rows one export returns; use `from` and `to` for more.
pub const EXPORT_LIMIT: i64 = 100_000;

fn validate(filter: &AuditFilter) -> ApiResult<()> {
    if filter.action.as_deref().is_some_and(|a| a.len() > 64) {
        return Err(ApiError::validation("action filter too long"));
    }
    Ok(())
}

/// Search the audit log, newest first.
#[utoipa::path(get, path = "/api/v1/audit-logs", tag = "audit", params(AuditFilter, PageRequest),
    responses((status = 200, body = Page<AuditRecord>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(filter): Query<AuditFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<AuditRecord>>> {
    principal.require(Permission::AuditRead)?;
    validate(&filter)?;
    Ok(Json(invoker_audit::list(&state.pool, &filter, page).await?))
}

/// The same records as CSV, newest first, up to 100,000 rows. The number of
/// older rows left out is in `X-Report-Omitted-Rows`. The export is audited.
#[utoipa::path(get, path = "/api/v1/audit-logs/export", tag = "audit", params(AuditFilter),
    responses((status = 200, content_type = "text/csv", body = String)))]
pub async fn export(
    State(state): State<AppState>,
    principal: Principal,
    Query(filter): Query<AuditFilter>,
) -> ApiResult<impl IntoResponse> {
    principal.require(Permission::AuditRead)?;
    validate(&filter)?;
    let page = invoker_audit::export(&state.pool, &filter, EXPORT_LIMIT).await?;
    let omitted = page.total.saturating_sub(page.items.len() as i64).max(0);
    let stamp = |t: OffsetDateTime| t.format(&Rfc3339).unwrap_or_default();
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("audit.export").details(serde_json::json!({
            "rows": page.items.len(),
            "omitted_rows": omitted,
            "filters": {
                "actor_id": filter.actor_id, "action": filter.action, "outcome": filter.outcome,
                "target_type": filter.target_type, "target_id": filter.target_id,
                "from": filter.from.map(stamp), "to": filter.to.map(stamp),
            },
        })),
    )
    .await?;
    let day = OffsetDateTime::now_utc()
        .format(format_description!("[year][month][day]-[hour][minute]"))
        .unwrap_or_default();
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"invoker-audit-{day}.csv\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (
                HeaderName::from_static("x-report-omitted-rows"),
                omitted.to_string(),
            ),
        ],
        to_csv(&page.items),
    ))
}

const CSV_HEADER: &[&str] = &[
    "id",
    "occurred_at",
    "actor_type",
    "actor_id",
    "actor_name",
    "action",
    "target_type",
    "target_id",
    "outcome",
    "client_ip",
    "request_id",
    "details",
];

fn to_csv(records: &[AuditRecord]) -> String {
    let mut out = String::new();
    push_csv_row(&mut out, CSV_HEADER);
    for r in records {
        let text = |v: &Option<String>| v.clone().unwrap_or_default();
        push_csv_row(
            &mut out,
            [
                r.id.to_string(),
                r.occurred_at.format(&Rfc3339).unwrap_or_default(),
                r.actor_type.clone(),
                r.actor_id.map(|i| i.to_string()).unwrap_or_default(),
                text(&r.actor_name),
                r.action.clone(),
                text(&r.target_type),
                text(&r.target_id),
                r.outcome.clone(),
                text(&r.client_ip),
                text(&r.request_id),
                r.details.to_string(),
            ],
        );
    }
    out
}
