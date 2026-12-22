use axum::Json;
use axum::extract::{Query, State};
use invoker_audit::{AuditFilter, AuditRecord};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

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
    if filter.action.as_deref().is_some_and(|a| a.len() > 64) {
        return Err(ApiError::validation("action filter too long"));
    }
    Ok(Json(invoker_audit::list(&state.pool, &filter, page).await?))
}
