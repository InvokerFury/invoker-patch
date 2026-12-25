//! Accepted CVEs. One person asks with a reason and an end date, another
//! approves. The findings stay visible and marked; they are only left out of
//! open counts, remediation targets and alerts.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::exceptions::{self as repo, Exception, ExceptionFilter, NewException};
use invoker_database::repo::{agents, groups};
use invoker_database::{DbError, Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// The longest exception. Afterwards somebody has to decide again.
const MAX_DAYS: i32 = 365;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionBody {
    pub cve_id: String,
    /// Only findings in this package. Omit for every affected package.
    pub package: Option<String>,
    /// `host`, `group` or `all`.
    pub scope: String,
    pub agent_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    /// `accepted_risk`, `mitigated` or `not_affected`.
    pub kind: String,
    /// 10 to 2000 characters: why, and what protects the hosts meanwhile.
    pub reason: String,
    /// Days until the exception ends, 1 to 365.
    pub days: i32,
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionDecision {
    pub comment: Option<String>,
}

/// Whether the caller may change an exception with this scope.
fn covers(p: &Principal, scope: &str, agent: Option<Uuid>, group: Option<Uuid>) -> bool {
    match (&p.allowed_hosts, scope) {
        (None, _) => true,
        (Some(hosts), "host") => agent.is_some_and(|a| hosts.contains(&a)),
        (Some(_), "group") => group.is_some_and(|g| p.sees_group(g)),
        _ => false,
    }
}

fn event(action: &'static str, e: &Exception) -> AuditEvent {
    AuditEvent::new(action)
        .target("vulnerability_exception", e.id.to_string())
        .details(serde_json::json!({
            "cve": e.cve_id, "package": e.package, "scope": e.scope, "scope_name": e.scope_name,
            "kind": e.kind, "reason": e.reason, "requested_by": e.requester_name,
            "expires_at": e.expires_at.unix_timestamp(), "comment": e.decision_comment,
        }))
}

/// Exceptions, requests first.
#[utoipa::path(get, path = "/api/v1/vulnerability-exceptions", tag = "vulnerabilities",
    params(ExceptionFilter, PageRequest), responses((status = 200, body = Page<Exception>), (status = 422)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<ExceptionFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<Exception>>> {
    let hosts = principal.require_hosts(Permission::VulnerabilitiesRead)?;
    if let Some(s) = f.status.as_deref()
        && s != "active"
        && !repo::STATUSES.contains(&s)
    {
        return Err(ApiError::validation("unknown status"));
    }
    Ok(Json(
        repo::list(&state.pool, &f, page, hosts, &principal.user.host_group_ids).await?,
    ))
}

/// Ask to accept a CVE. Nothing changes until somebody else approves.
#[utoipa::path(post, path = "/api/v1/vulnerability-exceptions", tag = "vulnerabilities",
    request_body = ExceptionBody,
    responses((status = 201, body = Exception), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<ExceptionBody>,
) -> ApiResult<(StatusCode, Json<Exception>)> {
    principal.require_hosts(Permission::VulnerabilitiesTriage)?;
    let bad = |m: &str| Err(ApiError::validation(m));
    let Some(cve) = invoker_cve_intelligence::normalize_cve_id(&b.cve_id) else {
        return bad("cve_id is not a CVE id");
    };
    let package = b
        .package
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    if package.is_some_and(|p| p.len() > 256 || p.chars().any(char::is_control)) {
        return bad("package is not valid");
    }
    if !repo::REASONS.contains(&b.kind.as_str()) {
        return bad("kind must be accepted_risk, mitigated or not_affected");
    }
    let reason = b.reason.trim();
    if !(10..=2000).contains(&reason.chars().count()) {
        return bad("reason must be 10-2000 characters");
    }
    if !(1..=MAX_DAYS).contains(&b.days) {
        return bad("days must be 1 to 365");
    }
    // Before the transaction, so a request never needs two connections.
    let host = match b.agent_id {
        None => None,
        Some(id) => match agents::get(&state.pool, id, 0).await {
            Err(DbError::NotFound) => None,
            r => Some(r?.host).filter(|h| h.status == "active"),
        },
    };
    let mut tx = state.pool.begin().await?;
    let scope_name = match (b.scope.as_str(), b.agent_id, b.group_id) {
        ("host", Some(id), None) => match host {
            Some(h) if covers(&principal, "host", Some(id), None) => h.hostname,
            _ => return bad("the host does not exist"),
        },
        ("group", None, Some(id)) => match groups::get(&mut tx, id).await {
            Ok(g) if covers(&principal, "group", None, Some(id)) => g.name,
            Ok(_) | Err(DbError::NotFound) => return bad("the group does not exist"),
            Err(e) => return Err(e.into()),
        },
        ("all", None, None) => {
            principal.require(Permission::VulnerabilitiesTriage)?;
            "All hosts".into()
        }
        _ => return bad("scope must be host with agent_id, group with group_id, or all"),
    };
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cves WHERE id = $1)")
        .bind(&cve)
        .fetch_one(&mut *tx)
        .await
        .map_err(DbError::from)?;
    if !known {
        return bad("this CVE is not in the catalogue");
    }
    let id = match repo::request(
        &mut tx,
        &NewException {
            cve_id: &cve,
            package,
            scope: &b.scope,
            agent_id: b.agent_id,
            group_id: b.group_id,
            scope_name: &scope_name,
            kind: &b.kind,
            reason,
            days: b.days,
            user_id: principal.user.id,
            user_name: &principal.user.username,
        },
    )
    .await
    {
        Err(DbError::Conflict(_)) => {
            return Err(ApiError::Conflict(
                "the same exception already waits for approval".into(),
            ));
        }
        r => r?,
    };
    let e = repo::get(&mut tx, id, false).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("vulnerability_exception.request", &e),
    )
    .await?;
    let host_ids = repo::hosts(&mut tx, id).await?;
    alerts::emit(
        &mut tx,
        &NewEvent {
            kind: "exception.approval_needed".into(),
            severity: "info".into(),
            dedup_key: format!("exception.approval_needed:{id}"),
            title: format!("Accepting {cve} waits for approval"),
            summary: format!(
                "{} asks to accept {cve} on {scope_name} for {} day(s). Someone else must decide.",
                principal.user.username, b.days
            ),
            details: serde_json::json!({ "exception": id, "scope": scope_name }),
            agent_id: b.agent_id,
            host_ids,
            cve_id: Some(cve),
            informational: true,
            ..NewEvent::default()
        },
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(e)))
}

#[derive(Clone, Copy)]
enum Action {
    Approve,
    Reject,
    End,
}

async fn change(
    state: AppState,
    principal: Principal,
    id: Uuid,
    body: ExceptionDecision,
    action: Action,
) -> ApiResult<Json<Exception>> {
    principal.require_hosts(Permission::VulnerabilitiesTriage)?;
    let comment = body
        .comment
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if comment.is_some_and(|c| c.chars().count() > 2000) {
        return Err(ApiError::validation("comment is too long"));
    }
    let mut tx = state.pool.begin().await?;
    let e = repo::get(&mut tx, id, true).await?;
    if !covers(&principal, &e.scope, e.agent_id, e.group_id) {
        // One for all hosts is visible to limited users, the others are not.
        return Err(if e.scope == "all" {
            ApiError::Denied("your account is limited to some host groups".into())
        } else {
            ApiError::NotFound
        });
    }
    let me = &principal.user;
    let own = e.requested_by == Some(me.id);
    let name = match (action, e.status.as_str()) {
        (Action::Approve | Action::Reject, "requested") => {
            if own && !state.cfg.patching.allow_self_approval {
                return Err(ApiError::Denied(
                    "a second person must decide: you asked for this exception".into(),
                ));
            }
            if matches!(action, Action::Approve) {
                if e.expires_at <= time::OffsetDateTime::now_utc() {
                    return Err(ApiError::Conflict("the exception has already ended".into()));
                }
                repo::decide(&mut tx, id, "approved", me.id, &me.username, comment).await?;
                "vulnerability_exception.approve"
            } else {
                repo::decide(&mut tx, id, "rejected", me.id, &me.username, comment).await?;
                "vulnerability_exception.reject"
            }
        }
        (Action::End, "requested") if own => {
            repo::decide(&mut tx, id, "withdrawn", me.id, &me.username, comment).await?;
            "vulnerability_exception.withdraw"
        }
        // Counting a CVE again is always safe, so anyone who may triage can.
        (Action::End, "approved") => {
            repo::revoke(&mut tx, id).await?;
            "vulnerability_exception.revoke"
        }
        (Action::End, "requested") => {
            return Err(ApiError::Conflict(
                "only its author can withdraw a request; reject it instead".into(),
            ));
        }
        (_, status) => {
            return Err(ApiError::Conflict(format!(
                "the exception is already {status}"
            )));
        }
    };
    let e = repo::get(&mut tx, id, false).await?;
    let mut audit = event(name, &e);
    if matches!(action, Action::End) {
        audit.details["comment"] = serde_json::json!(comment);
    }
    invoker_audit::record(&mut *tx, &principal.actor(), &audit).await?;
    tx.commit().await?;
    Ok(Json(e))
}

/// Approve a request. The worker marks the findings within seconds.
#[utoipa::path(post, path = "/api/v1/vulnerability-exceptions/{id}/approve", tag = "vulnerabilities",
    request_body = ExceptionDecision,
    responses((status = 200, body = Exception), (status = 403), (status = 404), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ExceptionDecision>,
) -> ApiResult<Json<Exception>> {
    change(state, principal, id, body, Action::Approve).await
}

#[utoipa::path(post, path = "/api/v1/vulnerability-exceptions/{id}/reject", tag = "vulnerabilities",
    request_body = ExceptionDecision,
    responses((status = 200, body = Exception), (status = 403), (status = 404), (status = 409)))]
pub async fn reject(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ExceptionDecision>,
) -> ApiResult<Json<Exception>> {
    change(state, principal, id, body, Action::Reject).await
}

/// End an approved exception now, or withdraw your own request.
#[utoipa::path(post, path = "/api/v1/vulnerability-exceptions/{id}/end", tag = "vulnerabilities",
    request_body = ExceptionDecision,
    responses((status = 200, body = Exception), (status = 404), (status = 409)))]
pub async fn end(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ExceptionDecision>,
) -> ApiResult<Json<Exception>> {
    change(state, principal, id, body, Action::End).await
}
