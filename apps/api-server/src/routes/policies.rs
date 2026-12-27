//! Approvals in one place: what waits for a person, the record of decisions,
//! and the policies that say how an action is approved. Requests themselves
//! are decided at the patch job, the restart or the exception.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::decisions::{
    self, By, Decision, DecisionFilter, NewDecision, Waiting, WaitingFilter,
};
use invoker_database::repo::policies::{self as repo, ActionPolicy, PolicyInput};
use invoker_database::{Page, PageRequest};
use invoker_policy::{Mode, POLICY_ACTIONS, can_be_autonomous, is_production};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct WaitingItem {
    #[serde(flatten)]
    pub request: Waiting,
    /// Whether the caller may decide it: has the permission and did not ask
    /// for it. The request can have further conditions.
    pub can_decide: bool,
}

/// What the caller may see of the requests that wait, if anything.
pub(crate) fn waiting_filter(principal: &Principal) -> Option<WaitingFilter<'_>> {
    let has = |p| principal.permissions.contains(p);
    let f = WaitingFilter {
        patches: has(Permission::PatchesRead),
        exceptions: has(Permission::VulnerabilitiesRead),
        runbooks: has(Permission::RunbooksRead),
        policies: principal.require(Permission::PoliciesRead).is_ok(),
        hosts: principal.allowed_hosts.as_deref(),
        groups: &principal.user.host_group_ids,
    };
    (f.patches || f.exceptions || f.runbooks).then_some(f)
}

/// Requests that wait for a person, oldest first, as far as the caller may
/// see them.
#[utoipa::path(get, path = "/api/v1/approvals", tag = "policies", params(PageRequest),
    responses((status = 200, body = Page<WaitingItem>), (status = 403)))]
pub async fn waiting(
    State(state): State<AppState>,
    principal: Principal,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<WaitingItem>>> {
    let has = |p| principal.permissions.contains(p);
    let filter = waiting_filter(&principal)
        .ok_or_else(|| ApiError::Forbidden(Permission::PatchesRead.to_string()))?;
    let found = decisions::waiting(&state.pool, filter, page).await?;
    let items = found.items.into_iter().map(|request| {
        let needed = match request.action.as_str() {
            "exception.accept" => Permission::VulnerabilitiesTriage,
            "policy.activate" => Permission::PoliciesWrite,
            "runbook.run" => Permission::RunbooksApprove,
            _ => Permission::PatchesApprove,
        };
        WaitingItem {
            can_decide: has(needed)
                && (state.cfg.patching.allow_self_approval
                    || request.requested_by != Some(principal.user.id)),
            request,
        }
    });
    Ok(Json(Page {
        items: items.collect(),
        total: found.total,
        limit: found.limit,
        offset: found.offset,
    }))
}

/// Who or what approved or rejected each action, newest first.
#[utoipa::path(get, path = "/api/v1/decisions", tag = "policies", params(DecisionFilter, PageRequest),
    responses((status = 200, body = Page<Decision>), (status = 403), (status = 422)))]
pub async fn list_decisions(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<DecisionFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<Decision>>> {
    principal.require(Permission::PoliciesRead)?;
    if f.action
        .as_deref()
        .is_some_and(|a| !decisions::ACTIONS.contains(&a))
    {
        return Err(ApiError::validation("unknown action"));
    }
    if f.basis
        .as_deref()
        .is_some_and(|b| !["person", "policy", "direct"].contains(&b))
    {
        return Err(ApiError::validation("unknown basis"));
    }
    Ok(Json(decisions::list(&state.pool, &f, page).await?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyBody {
    pub name: String,
    /// `service.restart`, `patch.apply`, or `runbook.run` for runbooks that
    /// change a host.
    pub action: String,
    /// `recommend`: nothing is carried out. `approval`: a person approves.
    /// `autonomous`: the policy approves; not for `patch.apply`, only with
    /// an environment, and after a second person approved the policy.
    pub mode: String,
    /// Only hosts of this group. Omit for every group.
    pub group_id: Option<Uuid>,
    /// Only hosts of this environment. Omit for every environment.
    pub environment: Option<String>,
    /// The policy approves only while this window is open.
    pub maintenance_window_id: Option<Uuid>,
    /// The most approvals by this policy in 24 hours, 1 to 1000.
    #[serde(default = "ten")]
    pub max_per_day: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn ten() -> i32 {
    10
}

fn yes() -> bool {
    true
}

fn input(b: &PolicyBody) -> ApiResult<PolicyInput<'_>> {
    let bad = |m: &str| Err(ApiError::validation(m));
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return bad("the name must have 1 to 100 printable characters");
    }
    if !POLICY_ACTIONS.contains(&b.action.as_str()) {
        return bad("action must be service.restart, patch.apply or runbook.run");
    }
    let Some(mode) = Mode::parse(&b.mode) else {
        return bad("mode must be recommend, approval or autonomous");
    };
    if !(1..=1000).contains(&b.max_per_day) {
        return bad("max_per_day must be 1 to 1000");
    }
    let environment = b.environment.as_deref().filter(|e| !e.is_empty());
    let autonomous = mode == Mode::Autonomous;
    if autonomous {
        if !can_be_autonomous(&b.action) {
            return bad("patch jobs always need a person: choose recommend or approval");
        }
        match environment {
            None => return bad("an autonomous policy must name an environment"),
            Some(e) if is_production(e) => {
                return bad("actions in production always need a person");
            }
            Some(_) => {}
        }
    }
    if b.maintenance_window_id.is_some() && !autonomous {
        return bad("a maintenance window only limits an autonomous policy");
    }
    Ok(PolicyInput {
        name,
        action: &b.action,
        mode: &b.mode,
        group_id: b.group_id,
        environment,
        maintenance_window_id: b.maintenance_window_id,
        max_per_day: b.max_per_day,
        status: match (b.enabled, autonomous) {
            (false, _) => "disabled",
            (true, true) => "waiting",
            (true, false) => "active",
        },
    })
}

fn event(action: &'static str, p: &ActionPolicy) -> AuditEvent {
    AuditEvent::new(action)
        .target("action_policy", p.id.to_string())
        .details(serde_json::json!({
            "name": p.name, "action": p.action, "mode": p.mode, "group": p.group_name,
            "environment": p.environment, "window": p.window_name, "max_per_day": p.max_per_day,
            "status": p.status, "changed_by": p.updater_name,
        }))
}

/// Policies are changed by people at the dashboard, never by a program that
/// holds a token of one.
fn require_write(principal: &Principal) -> ApiResult<()> {
    principal.require(Permission::PoliciesWrite)?;
    if principal.session_id().is_none() {
        return Err(ApiError::Denied(
            "policies cannot be changed with an API token".into(),
        ));
    }
    Ok(())
}

#[utoipa::path(get, path = "/api/v1/policies", tag = "policies",
    responses((status = 200, body = [ActionPolicy]), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<ActionPolicy>>> {
    principal.require(Permission::PoliciesRead)?;
    Ok(Json(repo::list(&state.pool).await?))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Option<Uuid>,
    body: PolicyBody,
) -> ApiResult<ActionPolicy> {
    require_write(&principal)?;
    let new = input(&body)?;
    let mut tx = state.pool.begin().await?;
    if let Some(id) = id {
        repo::lock(&mut tx, id).await?;
    }
    for (table, what, wanted) in [
        ("host_groups", "the group", new.group_id),
        (
            "maintenance_windows",
            "the maintenance window",
            new.maintenance_window_id,
        ),
    ] {
        let Some(wanted) = wanted else { continue };
        // Locked, so that the times of a window do not change meanwhile.
        let found: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT id FROM {table} WHERE id = $1 FOR SHARE"
        )))
        .bind(wanted)
        .fetch_optional(&mut *tx)
        .await?;
        if found.is_none() {
            return Err(ApiError::validation(format!("{what} does not exist")));
        }
    }
    let me = (principal.user.id, principal.user.username.as_str());
    let saved = repo::save(&mut tx, id, &new, me).await?;
    let p = repo::lock(&mut tx, saved).await?;
    let name = if id.is_some() {
        "action_policy.update"
    } else {
        "action_policy.create"
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &event(name, &p)).await?;
    tx.commit().await?;
    Ok(p)
}

/// Create a policy. An autonomous one waits until somebody else approves it.
#[utoipa::path(post, path = "/api/v1/policies", tag = "policies", request_body = PolicyBody,
    responses((status = 201, body = ActionPolicy), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<PolicyBody>,
) -> ApiResult<(StatusCode, Json<ActionPolicy>)> {
    let p = save(state, principal, None, body).await?;
    Ok((StatusCode::CREATED, Json(p)))
}

/// Replace a policy. An autonomous one has to be approved again.
#[utoipa::path(put, path = "/api/v1/policies/{id}", tag = "policies", request_body = PolicyBody,
    responses((status = 200, body = ActionPolicy), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<PolicyBody>,
) -> ApiResult<Json<ActionPolicy>> {
    Ok(Json(save(state, principal, Some(id), body).await?))
}

#[utoipa::path(delete, path = "/api/v1/policies/{id}", tag = "policies",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_write(&principal)?;
    let mut tx = state.pool.begin().await?;
    let p = repo::lock(&mut tx, id).await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("action_policy.delete", &p),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionBody {
    /// `updated_at` of the policy as it was reviewed. If somebody changed it
    /// since, the answer is 409.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

async fn decide(
    state: AppState,
    principal: Principal,
    id: Uuid,
    reviewed: OffsetDateTime,
    approve: bool,
) -> ApiResult<Json<ActionPolicy>> {
    require_write(&principal)?;
    let mut tx = state.pool.begin().await?;
    let p = repo::lock(&mut tx, id).await?;
    if p.status != "waiting" {
        return Err(ApiError::Conflict(format!(
            "the policy is {}, not waiting for approval",
            p.status
        )));
    }
    principal.require_second_person(
        &state,
        p.updated_by,
        "a second person must decide: you changed this policy last",
    )?;
    if p.updated_at != reviewed {
        return Err(ApiError::Conflict(
            "the policy was changed after you opened it: review it again".into(),
        ));
    }
    let me = (principal.user.id, principal.user.username.as_str());
    repo::decide(&mut tx, id, approve, me.1).await?;
    decisions::record(
        &mut tx,
        &NewDecision {
            action: "policy.activate",
            subject: id,
            title: &p.name,
            high_risk: true,
            approved: approve,
            by: By::Person(me.0, me.1),
            requested_by: p.updated_by,
            requester_name: &p.updater_name,
            comment: None,
            scope: serde_json::json!({}),
            reboot: false,
        },
    )
    .await?;
    let p = repo::lock(&mut tx, id).await?;
    let name = if approve {
        "action_policy.approve"
    } else {
        "action_policy.reject"
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &event(name, &p)).await?;
    tx.commit().await?;
    Ok(Json(p))
}

/// Let an autonomous policy act. Not by the person who changed it last.
#[utoipa::path(post, path = "/api/v1/policies/{id}/approve", tag = "policies", request_body = PolicyDecisionBody,
    responses((status = 200, body = ActionPolicy), (status = 403), (status = 404), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<PolicyDecisionBody>,
) -> ApiResult<Json<ActionPolicy>> {
    decide(state, principal, id, body.updated_at, true).await
}

#[utoipa::path(post, path = "/api/v1/policies/{id}/reject", tag = "policies", request_body = PolicyDecisionBody,
    responses((status = 200, body = ActionPolicy), (status = 403), (status = 404), (status = 409)))]
pub async fn reject(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<PolicyDecisionBody>,
) -> ApiResult<Json<ActionPolicy>> {
    decide(state, principal, id, body.updated_at, false).await
}
