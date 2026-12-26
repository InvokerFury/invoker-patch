//! Restarting services that still use files an update replaced. Needs the
//! same permissions as patching: `patches.plan` asks, `patches.approve`
//! decides, and the requester cannot approve. Only services that the host
//! reported as outdated can be named, and the agent checks again.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_agent_protocol::services::{MAX_RESTARTS, ServiceName, protected};
use invoker_audit::AuditEvent;
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::restarts::{self as repo, Restart, RestartFilter};
use invoker_database::{DbError, Page, PageRequest};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestartBody {
    pub agent_id: Uuid,
    /// Names without `.service`, 1 to 50.
    pub services: Vec<String>,
    /// For the person who decides, at most 1000 characters.
    pub note: Option<String>,
}

fn event(action: &'static str, r: &Restart) -> AuditEvent {
    AuditEvent::new(action)
        .target("service_restart", r.id.to_string())
        .details(serde_json::json!({
            "host": r.hostname, "agent": r.agent_id, "services": r.services, "note": r.note,
            "requested_by": r.requester_name,
        }))
}

/// Requests, undecided ones first.
#[utoipa::path(get, path = "/api/v1/service-restarts", tag = "patching",
    params(RestartFilter, PageRequest), responses((status = 200, body = Page<Restart>), (status = 422)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<RestartFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<Restart>>> {
    let allowed = principal.require_hosts(Permission::PatchesRead)?;
    if let Some(s) = f.status.as_deref()
        && s != "open"
        && !repo::STATUSES.contains(&s)
    {
        return Err(ApiError::validation("unknown status"));
    }
    Ok(Json(repo::list(&state.pool, &f, page, allowed).await?))
}

/// Ask to restart services of a host. Nothing happens until somebody else
/// approves.
#[utoipa::path(post, path = "/api/v1/service-restarts", tag = "patching", request_body = RestartBody,
    responses((status = 201, body = Restart), (status = 404), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<RestartBody>,
) -> ApiResult<(StatusCode, Json<Restart>)> {
    principal.require_host(Permission::PatchesPlan, b.agent_id)?;
    let mut services = b
        .services
        .into_iter()
        .map(ServiceName::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    services.sort();
    services.dedup();
    if services.is_empty() || services.len() > MAX_RESTARTS {
        return Err(ApiError::validation("choose 1 to 50 services"));
    }
    let note = b.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > 1000) {
        return Err(ApiError::validation("note is too long"));
    }
    let mut tx = state.pool.begin().await?;
    let Some((able, outdated)) = repo::candidates(&mut tx, b.agent_id).await? else {
        return Err(ApiError::NotFound);
    };
    if !able {
        return Err(ApiError::validation(
            "the agent of this host cannot restart services: update it to 0.6 or later",
        ));
    }
    for s in services.iter().map(ServiceName::as_str) {
        if let Some(why) = protected(s) {
            return Err(ApiError::validation(format!(
                "{s} is not restarted from here: {why}"
            )));
        }
        if !outdated.iter().any(|o| o == s) {
            return Err(ApiError::validation(format!(
                "{s} does not run replaced files on this host"
            )));
        }
    }
    let me = (principal.user.id, principal.user.username.as_str());
    let id = match repo::request(&mut tx, b.agent_id, &services, note, me).await {
        Err(DbError::Conflict(_)) => {
            return Err(ApiError::Conflict(
                "a restart for this host is already waiting or running".into(),
            ));
        }
        r => r?,
    };
    let r = repo::get(&mut tx, id, false).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("service_restart.request", &r),
    )
    .await?;
    alerts::emit(
        &mut tx,
        &NewEvent {
            kind: "service_restart.approval_needed".into(),
            severity: "info".into(),
            dedup_key: format!("service_restart.approval_needed:{id}"),
            title: format!("{}: restarting services waits for approval", r.hostname),
            summary: format!(
                "{} asks to restart {}. Someone else must decide.",
                r.requester_name,
                r.services.join(", ")
            ),
            details: serde_json::json!({ "hostname": r.hostname, "services": r.services }),
            agent_id: Some(r.agent_id),
            informational: true,
            ..NewEvent::default()
        },
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(r)))
}

#[derive(Clone, Copy)]
enum Action {
    Approve,
    Reject,
    Cancel,
}

async fn change(
    state: AppState,
    principal: Principal,
    id: Uuid,
    action: Action,
) -> ApiResult<Json<Restart>> {
    let needed = match action {
        Action::Cancel => Permission::PatchesPlan,
        _ => Permission::PatchesApprove,
    };
    principal.require_hosts(needed)?;
    let mut tx = state.pool.begin().await?;
    if matches!(action, Action::Cancel) {
        repo::lock_job(&mut tx, id).await?;
    }
    let r = repo::get(&mut tx, id, true).await?;
    principal.require_host(needed, r.agent_id)?;
    let me = (principal.user.id, principal.user.username.as_str());
    let taken = |s: &str| ApiError::Conflict(format!("the request is already {s}"));
    let name = match action {
        Action::Cancel => {
            if !repo::cancel(&mut tx, id).await? {
                return Err(taken(&r.status));
            }
            "service_restart.cancel"
        }
        _ if r.status != "requested" => return Err(taken(&r.status)),
        _ if r.requested_by == Some(me.0) && !state.cfg.patching.allow_self_approval => {
            return Err(ApiError::Denied(
                "a second person must decide: you asked for this restart".into(),
            ));
        }
        Action::Approve => {
            match repo::candidates(&mut tx, r.agent_id).await? {
                None => return Err(ApiError::Conflict("the host was revoked".into())),
                Some((false, _)) => {
                    return Err(ApiError::Conflict(
                        "the agent of this host can no longer restart services".into(),
                    ));
                }
                Some((true, _)) => {}
            }
            repo::approve(&mut tx, &r, me).await?;
            "service_restart.approve"
        }
        Action::Reject => {
            repo::reject(&mut tx, id, me).await?;
            "service_restart.reject"
        }
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &event(name, &r)).await?;
    let r = repo::get(&mut tx, id, false).await?;
    tx.commit().await?;
    Ok(Json(r))
}

/// Approve: the host restarts the services as soon as it checks in.
#[utoipa::path(post, path = "/api/v1/service-restarts/{id}/approve", tag = "patching",
    responses((status = 200, body = Restart), (status = 403), (status = 404), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Restart>> {
    change(state, principal, id, Action::Approve).await
}

#[utoipa::path(post, path = "/api/v1/service-restarts/{id}/reject", tag = "patching",
    responses((status = 200, body = Restart), (status = 403), (status = 404), (status = 409)))]
pub async fn reject(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Restart>> {
    change(state, principal, id, Action::Reject).await
}

/// Withdraw a request, also an approved one until the host collects it.
#[utoipa::path(post, path = "/api/v1/service-restarts/{id}/cancel", tag = "patching",
    responses((status = 200, body = Restart), (status = 404), (status = 409)))]
pub async fn cancel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Restart>> {
    change(state, principal, id, Action::Cancel).await
}
