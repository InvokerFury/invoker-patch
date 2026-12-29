//! Runbooks: lists of typed steps that a host carries out in one signed job.
//! Whoever may run them starts those that only read; one that restarts a
//! service waits for a second person or a policy, under the same rules as
//! any other restart. There is no step for a command.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_agent_protocol::runbook::Step;
use invoker_agent_protocol::services::ServiceName;
use invoker_audit::{Actor, ActorType, AuditEvent};
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::decisions::By;
use invoker_database::repo::policies;
use invoker_database::repo::runbooks::{
    self as repo, NewRun, RunFilter, Runbook, RunbookInput, RunbookRun, RunbookVersion,
};
use invoker_database::{DbError, Page, PageRequest};
use invoker_policy::{Risk, Verdict};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Most runbooks of one customer.
const MAX_RUNBOOKS: i64 = 200;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunbookBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// 1 to 10 steps, each with `step` and its fields: `service_status` and
    /// `restart_service` (`service`), `turn_off_service` and
    /// `turn_on_service` (`service`), `service_log` (`service`, `lines` 1 to
    /// 500), `top_processes`, `disk_usage` (`directory`), `test_config`
    /// (`program`), `clean_package_cache`, `trim_journal`, `sync_clock` and `check` (`check`, a health check). `{service}` as the
    /// service is filled in for each run.
    #[schema(value_type = Vec<Object>)]
    pub steps: serde_json::Value,
    /// The version that was edited; needed to change a runbook. If somebody
    /// changed it since, the answer is 409.
    pub version: Option<i32>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunBody {
    pub agent_id: Uuid,
    pub runbook_id: Uuid,
    /// The version that was looked at. If the runbook changed since, the
    /// answer is 409.
    pub version: i32,
    /// Without `.service`, for a runbook that needs one.
    pub service: Option<String>,
    /// For the person who decides, at most 1000 characters.
    pub note: Option<String>,
    /// Approve it yourself in the same step, if it changes the host. Refused
    /// with 403 unless you may approve and the server allows people to approve
    /// their own requests.
    #[serde(default)]
    pub approve: bool,
}

fn runbook_event(action: &'static str, r: &Runbook) -> AuditEvent {
    AuditEvent::new(action)
        .target("runbook", r.id.to_string())
        .details(serde_json::json!({ "name": r.name, "version": r.version, "steps": r.steps }))
}

fn run_event(action: &'static str, r: &RunbookRun) -> AuditEvent {
    AuditEvent::new(action)
        .target("runbook_run", r.id.to_string())
        .details(serde_json::json!({
            "host": r.hostname, "agent": r.agent_id, "runbook": r.name, "version": r.version,
            "steps": r.steps, "note": r.note, "requested_by": r.requester_name,
        }))
}

/// Runbooks of the customer, then those of the platform.
#[utoipa::path(get, path = "/api/v1/runbooks", tag = "runbooks",
    responses((status = 200, body = [Runbook]), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Runbook>>> {
    principal.require_hosts(Permission::RunbooksRead)?;
    Ok(Json(
        repo::list(&state.pool, principal.user.tenant_id).await?,
    ))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Option<Uuid>,
    b: RunbookBody,
) -> ApiResult<Runbook> {
    principal.require(Permission::RunbooksWrite)?;
    let (name, description) = (b.name.trim(), b.description.trim());
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "the name must have 1 to 100 printable characters",
        ));
    }
    if description.chars().count() > 1000 || description.contains('\0') {
        return Err(ApiError::validation(
            "the description must have at most 1000 characters",
        ));
    }
    repo::check_template(&b.steps).map_err(ApiError::validation)?;
    let tenant = principal.user.tenant_id;
    let mut tx = state.pool.begin().await?;
    if let Some(id) = id {
        let old = repo::get(&mut tx, tenant, id).await?;
        if old.builtin {
            return Err(ApiError::Conflict(
                "runbooks of the platform cannot be changed: save a copy".into(),
            ));
        }
        if b.version != Some(old.version) {
            return Err(ApiError::Conflict(
                "somebody changed this runbook: load it again".into(),
            ));
        }
    } else if repo::count(&mut tx, tenant).await? >= MAX_RUNBOOKS {
        return Err(ApiError::Conflict(format!(
            "there are already {MAX_RUNBOOKS} runbooks"
        )));
    }
    let new = RunbookInput {
        name,
        description,
        steps: &b.steps,
    };
    let saved = repo::save(&mut tx, tenant, id, &new, &principal.user.username).await;
    let saved = match saved {
        Err(DbError::Conflict(_)) => {
            return Err(ApiError::Conflict("a runbook with this name exists".into()));
        }
        r => r?,
    };
    let r = repo::get(&mut tx, tenant, saved).await?;
    let action = match id {
        Some(_) => "runbook.update",
        None => "runbook.create",
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &runbook_event(action, &r)).await?;
    tx.commit().await?;
    Ok(r)
}

#[utoipa::path(post, path = "/api/v1/runbooks", tag = "runbooks", request_body = RunbookBody,
    responses((status = 201, body = Runbook), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<RunbookBody>,
) -> ApiResult<(StatusCode, Json<Runbook>)> {
    let r = save(state, principal, None, b).await?;
    Ok((StatusCode::CREATED, Json(r)))
}

/// Save a new version. Runs that were already asked for keep their steps.
#[utoipa::path(put, path = "/api/v1/runbooks/{id}", tag = "runbooks", request_body = RunbookBody,
    responses((status = 200, body = Runbook), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<RunbookBody>,
) -> ApiResult<Json<Runbook>> {
    Ok(Json(save(state, principal, Some(id), b).await?))
}

/// Delete a runbook with its versions. Its runs stay.
#[utoipa::path(delete, path = "/api/v1/runbooks/{id}", tag = "runbooks",
    responses((status = 204), (status = 403), (status = 404), (status = 409)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::RunbooksWrite)?;
    let tenant = principal.user.tenant_id;
    let mut tx = state.pool.begin().await?;
    let r = repo::get(&mut tx, tenant, id).await?;
    if r.builtin {
        return Err(ApiError::Conflict(
            "runbooks of the platform cannot be deleted".into(),
        ));
    }
    repo::delete(&mut tx, tenant, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &runbook_event("runbook.delete", &r),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The versions of a runbook, newest first. Empty for one of the platform.
#[utoipa::path(get, path = "/api/v1/runbooks/{id}/versions", tag = "runbooks",
    responses((status = 200, body = [RunbookVersion]), (status = 403)))]
pub async fn versions(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<RunbookVersion>>> {
    principal.require_hosts(Permission::RunbooksRead)?;
    Ok(Json(
        repo::versions(&state.pool, principal.user.tenant_id, id).await?,
    ))
}

/// Runs, undecided ones first, without what they found.
#[utoipa::path(get, path = "/api/v1/runbook-runs", tag = "runbooks",
    params(RunFilter, PageRequest), responses((status = 200, body = Page<RunbookRun>), (status = 403), (status = 422)))]
pub async fn list_runs(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<RunFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<RunbookRun>>> {
    let allowed = principal.require_hosts(Permission::RunbooksRead)?;
    if let Some(s) = f.status.as_deref()
        && s != "open"
        && !repo::STATUSES.contains(&s)
    {
        return Err(ApiError::validation("unknown status"));
    }
    Ok(Json(
        repo::runs(&state.pool, &f, page, allowed, false).await?,
    ))
}

/// One run with what each step found.
#[utoipa::path(get, path = "/api/v1/runbook-runs/{id}", tag = "runbooks",
    responses((status = 200, body = RunView), (status = 403), (status = 404)))]
pub async fn get_run(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RunView>> {
    principal.require_hosts(Permission::RunbooksRead)?;
    let mut c = state.pool.acquire().await?;
    let r = repo::run(&mut c, id, false).await?;
    principal.require_host(Permission::RunbooksRead, r.agent_id)?;
    Ok(Json(view(&state, &principal, r)))
}

/// A run as the caller sees it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RunView {
    #[serde(flatten)]
    pub run: RunbookRun,
    /// Whether the caller may approve or reject it.
    pub can_decide: bool,
}

fn view(state: &AppState, principal: &Principal, run: RunbookRun) -> RunView {
    RunView {
        can_decide: run.status == "requested"
            && principal
                .require_host(Permission::RunbooksApprove, run.agent_id)
                .is_ok()
            && principal
                .require_second_person(state, run.requested_by, "")
                .is_ok(),
        run,
    }
}

const SECOND_PERSON: &str = "a second person must decide: you asked for this run";

fn blocked(policy: &str) -> ApiError {
    ApiError::Conflict(format!(
        "the policy \"{policy}\" does not allow this runbook on this host"
    ))
}

/// How a run that changes the host is approved, and whether its risk is high.
async fn assess(
    tx: &mut sqlx::PgConnection,
    agent: Uuid,
    steps: &[Step],
) -> ApiResult<(bool, Verdict)> {
    let runbooks = policies::active(&mut *tx, "runbook.run").await?;
    // Those for restarts say nothing about a disk or a clock.
    let touched = repo::touched(steps);
    let restarts = match touched.is_empty() {
        true => vec![],
        false => policies::active(&mut *tx, "service.restart").await?,
    };
    let rules = invoker_policy::runbook_rules(runbooks, restarts);
    let host = policies::hosts(tx, &[agent])
        .await?
        .pop()
        .ok_or(ApiError::NotFound)?;
    let (risk, why) = invoker_policy::restart_risk(&host, &touched);
    let mut verdict = invoker_policy::decide(risk, why.as_deref(), &host, &rules);
    // Policies are about restarts. A service that stays off or a log that is
    // shortened is more than that, so a policy can only forbid it.
    if repo::repairs(steps) && matches!(verdict, Verdict::Policy { .. }) {
        verdict = Verdict::Person {
            why: Some("this change always needs a person".into()),
        };
    }
    Ok((risk == Risk::High, verdict))
}

/// Run a runbook on a host. One that only reads starts when the host checks
/// in; one that changes the host waits until somebody else or a policy
/// approves it.
#[utoipa::path(post, path = "/api/v1/runbook-runs", tag = "runbooks", request_body = RunBody,
    responses((status = 201, body = RunView), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn start(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<RunBody>,
) -> ApiResult<(StatusCode, Json<RunbookRun>)> {
    principal.require_host(Permission::RunbooksRun, b.agent_id)?;
    if b.approve {
        principal.require_host(Permission::RunbooksApprove, b.agent_id)?;
        principal.require_second_person(&state, Some(principal.user.id), SECOND_PERSON)?;
    }
    let service = b
        .service
        .filter(|s| !s.is_empty())
        .map(ServiceName::try_from)
        .transpose()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    let note = b.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > 1000 || n.contains('\0')) {
        return Err(ApiError::validation(
            "the note must have at most 1000 characters",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let able = repo::able(&mut tx, b.agent_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(why) = able.refuses(false) {
        return Err(ApiError::validation(why));
    }
    let runbook = repo::get(&mut tx, principal.user.tenant_id, b.runbook_id).await?;
    if runbook.version != b.version {
        return Err(ApiError::Conflict(
            "somebody changed this runbook: load it again".into(),
        ));
    }
    if service.is_some() && !runbook.needs_service {
        return Err(ApiError::validation("this runbook takes no service"));
    }
    let steps = repo::resolve(&runbook.steps, service.as_ref()).map_err(ApiError::validation)?;
    if let Some(why) = able.refuses(repo::repairs(&steps)) {
        return Err(ApiError::validation(why));
    }
    let changes = repo::changes_host(&steps);
    let me = (principal.user.id, principal.user.username.as_str());
    let (high, policy, why) = if changes {
        match assess(&mut tx, b.agent_id, &steps).await? {
            (_, Verdict::Blocked { name }) => return Err(blocked(&name)),
            (high, Verdict::Policy { id, name, until }) => (high, Some((id, name, until)), None),
            (high, Verdict::Person { why }) => (high, None, why),
        }
    } else {
        (false, None, None)
    };
    let new = NewRun {
        agent_id: b.agent_id,
        runbook: &runbook,
        steps: &steps,
        note,
        user: me,
        high_risk: high,
        policy_note: why.as_deref(),
    };
    let id = match repo::request(&mut tx, &new).await {
        Err(DbError::Conflict(_)) => {
            return Err(ApiError::Conflict(
                "a runbook for this host is already waiting or running".into(),
            ));
        }
        r => r?,
    };
    let r = repo::run(&mut tx, id, false).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &run_event("runbook_run.request", &r),
    )
    .await?;
    if !changes {
        repo::approve(&mut tx, &r, By::Direct(me.0, me.1), None).await?;
    } else if let Some((policy, name, until)) = &policy {
        repo::approve(&mut tx, &r, By::Policy(*policy, name), *until).await?;
        let actor = Actor {
            kind: ActorType::System,
            id: None,
            name: Some(format!("policy {name}")),
            client_ip: None,
            request_id: principal.ctx.request_id.clone(),
        };
        invoker_audit::record(&mut *tx, &actor, &run_event("runbook_run.approve", &r)).await?;
    } else if b.approve {
        repo::approve(&mut tx, &r, By::Person(me.0, me.1), None).await?;
        let event = run_event("runbook_run.approve", &r);
        invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    } else {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "runbook.approval_needed".into(),
                severity: "info".into(),
                dedup_key: format!("runbook.approval_needed:{id}"),
                title: format!(
                    "{}: the runbook \"{}\" waits for approval",
                    r.hostname, r.name
                ),
                summary: format!(
                    "{} asks to run it. It {}. Someone else must decide.",
                    r.requester_name,
                    repo::effects(&steps)
                ),
                details: serde_json::json!({ "hostname": r.hostname, "runbook": r.name }),
                agent_id: Some(r.agent_id),
                informational: true,
                ..NewEvent::default()
            },
        )
        .await?;
    }
    let r = repo::run(&mut tx, id, false).await?;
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
) -> ApiResult<Json<RunView>> {
    let needed = match action {
        Action::Cancel => Permission::RunbooksRun,
        _ => Permission::RunbooksApprove,
    };
    principal.require_hosts(needed)?;
    let mut tx = state.pool.begin().await?;
    if matches!(action, Action::Cancel) {
        repo::lock_job(&mut tx, id).await?;
    }
    let r = repo::run(&mut tx, id, true).await?;
    principal.require_host(needed, r.agent_id)?;
    let me = By::Person(principal.user.id, &principal.user.username);
    let taken = |s: &str| ApiError::Conflict(format!("the run is already {s}"));
    if !matches!(action, Action::Cancel) {
        if r.status != "requested" {
            return Err(taken(&r.status));
        }
        principal.require_second_person(&state, r.requested_by, SECOND_PERSON)?;
    }
    let name = match action {
        Action::Cancel => {
            if !repo::cancel(&mut tx, id).await? {
                return Err(taken(&r.status));
            }
            "runbook_run.cancel"
        }
        Action::Approve => {
            let steps = repo::resolve(&r.steps, None).map_err(ApiError::Conflict)?;
            if let (_, Verdict::Blocked { name }) = assess(&mut tx, r.agent_id, &steps).await? {
                return Err(blocked(&name));
            }
            match repo::able(&mut tx, r.agent_id).await? {
                None => return Err(ApiError::Conflict("the host was revoked".into())),
                Some(able) => {
                    if let Some(why) = able.refuses(repo::repairs(&steps)) {
                        return Err(ApiError::Conflict(why.into()));
                    }
                }
            }
            repo::approve(&mut tx, &r, me, None).await?;
            "runbook_run.approve"
        }
        Action::Reject => {
            repo::reject(&mut tx, &r, me).await?;
            "runbook_run.reject"
        }
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &run_event(name, &r)).await?;
    let r = repo::run(&mut tx, id, false).await?;
    tx.commit().await?;
    Ok(Json(view(&state, &principal, r)))
}

/// Approve: the host carries out the steps as soon as it checks in.
#[utoipa::path(post, path = "/api/v1/runbook-runs/{id}/approve", tag = "runbooks",
    responses((status = 200, body = RunView), (status = 403), (status = 404), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RunView>> {
    change(state, principal, id, Action::Approve).await
}

#[utoipa::path(post, path = "/api/v1/runbook-runs/{id}/reject", tag = "runbooks",
    responses((status = 200, body = RunView), (status = 403), (status = 404), (status = 409)))]
pub async fn reject(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RunView>> {
    change(state, principal, id, Action::Reject).await
}

/// Withdraw a request, also an approved one until the host collects it.
#[utoipa::path(post, path = "/api/v1/runbook-runs/{id}/cancel", tag = "runbooks",
    responses((status = 200, body = RunView), (status = 403), (status = 404), (status = 409)))]
pub async fn cancel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RunView>> {
    change(state, principal, id, Action::Cancel).await
}
