//! Patch jobs: plan (dry-run on every host), approve, start, cancel,
//! re-plan; and maintenance windows.
//!
//! Rules enforced here:
//! - Planning needs `patches.plan`, approving `patches.approve`, starting
//!   `patches.execute`.
//! - The approver must not be the job's creator unless
//!   `patching.allow_self_approval` is set.
//! - A job that may reboot hosts needs an approver who also holds
//!   `reboot.authorize` and ticks the reboot authorization.
//! - A plan that removes packages can only be approved for a job created
//!   with `allow_removals`.
//! - Nothing is ever executed without an approved plan: hosts receive the
//!   approved digest and refuse a different transaction.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use invoker_audit::AuditEvent;
use invoker_database::repo::patches::{self, NewJob, NewTarget, WindowInput};
use invoker_database::{Page, PageRequest};
use invoker_patch_engine::Selection;
use invoker_rbac::Permission;
use serde::Deserialize;
use time::Duration;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

pub const MAX_TARGETS: usize = 5000;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct JobFilter {
    /// planning, awaiting_approval, approved, rejected, running, completed,
    /// completed_with_failures, failed or cancelled.
    pub status: Option<String>,
    /// Match on the job name.
    pub search: Option<String>,
}

const STATUSES: &[&str] = &[
    "planning",
    "awaiting_approval",
    "approved",
    "rejected",
    "running",
    "completed",
    "completed_with_failures",
    "failed",
    "cancelled",
];

/// Patch job counts by state.
#[utoipa::path(get, path = "/api/v1/patch-jobs/summary", tag = "patching",
    responses((status = 200, body = patches::JobSummary)))]
pub async fn summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<patches::JobSummary>> {
    let allowed = principal.require_hosts(Permission::PatchesRead)?;
    Ok(Json(patches::summary(&state.pool, allowed).await?))
}

/// Patch jobs, newest first.
#[utoipa::path(get, path = "/api/v1/patch-jobs", tag = "patching",
    params(JobFilter, PageRequest), responses((status = 200, body = Page<patches::PatchJob>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(filter): Query<JobFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<patches::PatchJob>>> {
    let allowed = principal.require_hosts(Permission::PatchesRead)?;
    if let Some(s) = filter.status.as_deref()
        && !STATUSES.contains(&s)
    {
        return Err(ApiError::validation("unknown status"));
    }
    Ok(Json(
        patches::list(
            &state.pool,
            filter.status.as_deref(),
            filter.search.as_deref(),
            page,
            allowed,
        )
        .await?,
    ))
}

/// Require a permission for one job. Users limited to host groups reach only
/// jobs whose hosts are all theirs.
async fn require_job(
    state: &AppState,
    principal: &Principal,
    permission: Permission,
    id: Uuid,
) -> ApiResult<()> {
    let allowed = principal.require_hosts(permission)?;
    if allowed.is_some() && !patches::is_visible(&state.pool, id, allowed).await? {
        return Err(ApiError::NotFound);
    }
    Ok(())
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateJob {
    pub name: String,
    pub description: Option<String>,
    pub agent_ids: Vec<Uuid>,
    /// `{"kind": "security"}`, `{"kind": "all"}`, `{"kind": "packages", "names": [...]}`,
    /// `{"kind": "advisories", "ids": [...]}`, `{"kind": "cves", "ids": [...]}`,
    /// `{"kind": "kernel"}`, `{"kind": "install", "names": [...]}` or
    /// `{"kind": "remove", "names": [...]}` (needs `allow_removals`).
    #[schema(value_type = Object)]
    pub selection: Selection,
    #[serde(default)]
    pub allow_removals: bool,
    /// `never` (default) or `if_required`. Reboots also need an approver
    /// with `reboot.authorize`.
    #[serde(default = "never")]
    pub reboot: String,
    pub maintenance_window_id: Option<Uuid>,
    #[serde(default = "one")]
    pub canary_count: i32,
    #[serde(default = "ten")]
    pub batch_size: i32,
    #[serde(default = "five")]
    pub max_parallel: i32,
    #[serde(default)]
    pub max_failures: i32,
    #[serde(default = "two_hours")]
    pub apply_timeout_minutes: i32,
}

fn never() -> String {
    "never".into()
}
fn one() -> i32 {
    1
}
fn ten() -> i32 {
    10
}
fn five() -> i32 {
    5
}
fn two_hours() -> i32 {
    120
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct Created {
    pub id: Uuid,
    /// True when an `Idempotency-Key` matched an earlier request.
    pub existing: bool,
}

/// Create a patch job. Every host runs a dry-run; the job then waits for
/// approval. Send `Idempotency-Key` to make retries safe.
#[utoipa::path(post, path = "/api/v1/patch-jobs", tag = "patching", request_body = CreateJob,
    responses((status = 201, body = Created), (status = 200, body = Created), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
    Json(body): Json<CreateJob>,
) -> ApiResult<(StatusCode, Json<Created>)> {
    let allowed = principal.require_hosts(Permission::PatchesPlan)?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(ApiError::validation("name must be 1 to 200 characters"));
    }
    if body.description.as_deref().is_some_and(|d| d.len() > 2000) {
        return Err(ApiError::validation("description is too long"));
    }
    body.selection
        .validate()
        .map_err(|e| ApiError::validation(e.to_string()))?;
    if matches!(body.selection, Selection::Remove { .. }) && !body.allow_removals {
        return Err(ApiError::validation(
            "removing packages needs allow_removals",
        ));
    }
    let mut ids = body.agent_ids.clone();
    ids.sort();
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_TARGETS {
        return Err(ApiError::validation(format!(
            "select 1 to {MAX_TARGETS} hosts"
        )));
    }
    if !matches!(body.reboot.as_str(), "never" | "if_required") {
        return Err(ApiError::validation("reboot must be never or if_required"));
    }
    let key = headers
        .get("idempotency-key")
        .map(|v| v.to_str().map(str::to_owned))
        .transpose()
        .map_err(|_| ApiError::validation("Idempotency-Key must be text"))?;
    if key
        .as_deref()
        .is_some_and(|k| k.is_empty() || k.len() > 100)
    {
        return Err(ApiError::validation(
            "Idempotency-Key must be 1 to 100 characters",
        ));
    }
    if let Some(k) = key.as_deref()
        && let Some(id) = patches::find_idempotent(&state.pool, principal.user.id, k).await?
    {
        return Ok((StatusCode::OK, Json(Created { id, existing: true })));
    }

    let mut tx = state.pool.begin().await?;
    if let Some(w) = body.maintenance_window_id {
        patches::get_window(&mut *tx, w)
            .await
            .map_err(|_| ApiError::validation("maintenance window not found"))?;
    }
    let hosts = patches::target_hosts(&mut *tx, &ids).await?;
    let hidden = |id: &Uuid| allowed.is_some_and(|a| !a.contains(id));
    if hosts.len() != ids.len() || ids.iter().any(hidden) {
        return Err(ApiError::validation("one or more hosts do not exist"));
    }
    if let Some((id, _, _)) = hosts.iter().find(|(_, _, st)| st != "active") {
        return Err(ApiError::validation(format!("host {id} is revoked")));
    }
    let mut targets = Vec::with_capacity(hosts.len());
    for (agent_id, pm, _) in &hosts {
        let Some(pm) = pm.as_deref() else {
            return Err(ApiError::validation(format!(
                "host {agent_id} has not reported its package manager yet"
            )));
        };
        let apt = pm == "apt";
        let selection = match (&body.selection, apt) {
            (Selection::Cves { ids }, _) => invoker_patch_engine::packages_selection(
                patches::packages_for_cves(&mut *tx, *agent_id, ids).await?,
            ),
            (Selection::Advisories { ids }, true) => {
                let ids: Vec<String> = ids.iter().map(|i| i.as_str().to_owned()).collect();
                invoker_patch_engine::packages_selection(
                    patches::packages_for_deb_advisories(&mut *tx, *agent_id, &ids).await?,
                )
            }
            (Selection::Advisories { ids }, false) => {
                Some(invoker_agent_protocol::jobs::PackageSelection::Advisories {
                    ids: ids.clone(),
                })
            }
            (other, _) => other.direct(),
        };
        targets.push(NewTarget {
            agent_id: *agent_id,
            selection,
        });
    }
    let selection_json =
        serde_json::to_value(&body.selection).map_err(|e| ApiError::Internal(e.into()))?;
    let job = NewJob {
        name,
        description: body.description.as_deref(),
        selection: selection_json.clone(),
        allow_removals: body.allow_removals,
        reboot: &body.reboot,
        maintenance_window_id: body.maintenance_window_id,
        canary_count: body.canary_count,
        batch_size: body.batch_size,
        max_parallel: body.max_parallel,
        max_failures: body.max_failures,
        apply_timeout_minutes: body.apply_timeout_minutes,
        idempotency_key: key.as_deref(),
        created_by: principal.user.id,
    };
    let dry_run_for = Duration::minutes(state.cfg.patching.dry_run_deadline_minutes.into());
    let id = patches::create(&mut tx, &job, &targets, dry_run_for).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("patch_job.create")
            .target("patch_job", id.to_string())
            .details(serde_json::json!({
                "name": name,
                "hosts": ids.len(),
                "selection": selection_json,
                "allow_removals": body.allow_removals,
                "reboot": body.reboot,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(Created {
            id,
            existing: false,
        }),
    ))
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct JobDetail {
    #[serde(flatten)]
    pub job: patches::PatchJob,
    pub targets: Vec<patches::PatchTarget>,
    pub approvals: Vec<patches::Approval>,
    /// What could be undone afterwards, for the approver.
    #[schema(value_type = Object)]
    pub rollback: invoker_patch_engine::Rollback,
}

#[utoipa::path(get, path = "/api/v1/patch-jobs/{id}", tag = "patching",
    responses((status = 200, body = JobDetail), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<JobDetail>> {
    require_job(&state, &principal, Permission::PatchesRead, id).await?;
    let job = patches::get(&state.pool, id).await?;
    let targets = patches::targets(&state.pool, id).await?;
    let mut families: Vec<&str> = targets
        .iter()
        .filter_map(|t| t.os_family.as_deref())
        .collect();
    families.sort_unstable();
    families.dedup();
    let rollback = invoker_patch_engine::rollback(
        &families,
        patches::plans_touch_kernel(&state.pool, id).await?,
        job.planned_removals > 0,
    );
    Ok(Json(JobDetail {
        approvals: patches::approvals(&state.pool, id).await?,
        targets,
        job,
        rollback,
    }))
}

/// One host of a job: its plan, output and recorded transaction.
#[utoipa::path(get, path = "/api/v1/patch-jobs/{id}/targets/{target_id}", tag = "patching",
    responses((status = 200, body = patches::TargetDetail), (status = 404)))]
pub async fn target(
    State(state): State<AppState>,
    principal: Principal,
    Path((id, target_id)): Path<(Uuid, i64)>,
) -> ApiResult<Json<patches::TargetDetail>> {
    require_job(&state, &principal, Permission::PatchesRead, id).await?;
    Ok(Json(
        patches::target_detail(&state.pool, id, target_id).await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub comment: Option<String>,
    /// Required for jobs with `reboot = if_required`; needs `reboot.authorize`.
    #[serde(default)]
    pub authorize_reboot: bool,
}

/// Approve the plans of a job awaiting approval. A job of a schedule with
/// `auto_start` also starts, in its maintenance window.
#[utoipa::path(post, path = "/api/v1/patch-jobs/{id}/approve", tag = "patching", request_body = Decision,
    responses((status = 204), (status = 403), (status = 409)))]
pub async fn approve(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<Decision>,
) -> ApiResult<StatusCode> {
    decide(state, principal, id, body, true).await
}

/// Reject a job awaiting approval.
#[utoipa::path(post, path = "/api/v1/patch-jobs/{id}/reject", tag = "patching", request_body = Decision,
    responses((status = 204), (status = 403), (status = 409)))]
pub async fn reject(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<Decision>,
) -> ApiResult<StatusCode> {
    decide(state, principal, id, body, false).await
}

/// A policy can forbid carrying out patch jobs, for example in a freeze.
async fn refuse_when_blocked(tx: &mut sqlx::PgConnection, job: Uuid) -> ApiResult<()> {
    match invoker_database::repo::policies::blocks_patch_job(tx, job).await? {
        Some(policy) => Err(ApiError::Conflict(format!(
            "the policy \"{policy}\" allows plans for these hosts, but not their installation"
        ))),
        None => Ok(()),
    }
}

async fn decide(
    state: AppState,
    principal: Principal,
    id: Uuid,
    body: Decision,
    approve: bool,
) -> ApiResult<StatusCode> {
    require_job(&state, &principal, Permission::PatchesApprove, id).await?;
    if body.comment.as_deref().is_some_and(|c| c.len() > 2000) {
        return Err(ApiError::validation("comment is too long"));
    }
    let mut tx = state.pool.begin().await?;
    let job = patches::lock(&mut tx, id).await?;
    if job.status != "awaiting_approval" {
        return Err(ApiError::Conflict(format!(
            "the job is {}, not awaiting approval",
            job.status.replace('_', " ")
        )));
    }
    principal.require_second_person(
        &state,
        Some(job.created_by),
        "a second person must approve this job: its creator cannot approve it",
    )?;
    let mut reboot_authorized = false;
    if approve {
        refuse_when_blocked(&mut tx, id).await?;
        if job.reboot == "if_required" {
            if !body.authorize_reboot {
                return Err(ApiError::validation(
                    "this job may reboot hosts: authorize the reboot to approve it",
                ));
            }
            principal.require_hosts(Permission::RebootAuthorize)?;
            reboot_authorized = true;
        }
        let removals: i64 = sqlx::query_scalar(
            "SELECT COALESCE(sum(plan_removals), 0)::bigint FROM patch_job_targets \
             WHERE job_id = $1 AND status = 'planned'",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(invoker_database::DbError::from)?;
        if removals > 0 && !job.allow_removals {
            return Err(ApiError::Conflict(format!(
                "the plans remove {removals} package(s); create a job that allows removals to apply them"
            )));
        }
    }
    patches::record_decision(
        &mut tx,
        id,
        principal.user.id,
        approve,
        body.comment.as_deref(),
        reboot_authorized,
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new(if approve {
            "patch_job.approve"
        } else {
            "patch_job.reject"
        })
        .target("patch_job", id.to_string())
        .details(serde_json::json!({
            "comment": body.comment,
            "reboot_authorized": reboot_authorized,
        })),
    )
    .await?;
    // The schedule's owner asked for this when saving it. If the owner may no
    // longer save such a schedule, the job waits for someone who may start it.
    if approve && job.auto_start {
        let owner =
            invoker_database::repo::users::permission_codes(&mut *tx, job.created_by).await?;
        if [Permission::PatchesExecute, Permission::MaintenanceWrite]
            .iter()
            .all(|p| owner.iter().any(|o| o == p.code()))
        {
            start_locked(&mut tx, &principal, &job).await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Start a job that was just locked and checked.
async fn start_locked(
    tx: &mut sqlx::PgConnection,
    principal: &Principal,
    job: &patches::JobState,
) -> ApiResult<()> {
    let hosts = patches::start(&mut *tx, job, principal.user.id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("patch_job.start")
            .target("patch_job", job.id.to_string())
            .details(serde_json::json!({ "hosts": hosts })),
    )
    .await?;
    let name: String = sqlx::query_scalar("SELECT name FROM patch_jobs WHERE id = $1")
        .bind(job.id)
        .fetch_one(&mut *tx)
        .await?;
    invoker_database::repo::alerts::emit(
        &mut *tx,
        &invoker_database::repo::alerts::NewEvent {
            kind: "patch.started".into(),
            severity: "info".into(),
            dedup_key: format!("patch.started:{}", job.id),
            title: format!("Patch job \"{name}\" started"),
            summary: format!("Started by {} on {hosts} host(s).", principal.user.username),
            details: serde_json::json!({ "job": name, "hosts": hosts }),
            patch_job_id: Some(job.id),
            informational: true,
            ..Default::default()
        },
    )
    .await?;
    Ok(())
}

/// Start an approved job. Hosts are patched in the maintenance window (if
/// any), canaries first, then in batches.
#[utoipa::path(post, path = "/api/v1/patch-jobs/{id}/start", tag = "patching",
    responses((status = 204), (status = 409)))]
pub async fn start(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_job(&state, &principal, Permission::PatchesExecute, id).await?;
    let mut tx = state.pool.begin().await?;
    let job = patches::lock(&mut tx, id).await?;
    if job.status != "approved" {
        return Err(ApiError::Conflict(format!(
            "only an approved job can start; this one is {}",
            job.status.replace('_', " ")
        )));
    }
    refuse_when_blocked(&mut tx, id).await?;
    start_locked(&mut tx, &principal, &job).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Cancel a job. Queued work is withdrawn; hosts already applying finish.
#[utoipa::path(post, path = "/api/v1/patch-jobs/{id}/cancel", tag = "patching",
    responses((status = 204), (status = 409)))]
pub async fn cancel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let needed = if principal.permissions.contains(Permission::PatchesExecute) {
        Permission::PatchesExecute
    } else {
        Permission::PatchesPlan
    };
    require_job(&state, &principal, needed, id).await?;
    let mut tx = state.pool.begin().await?;
    let job = patches::lock(&mut tx, id).await?;
    if !matches!(
        job.status.as_str(),
        "planning" | "awaiting_approval" | "approved" | "running"
    ) {
        return Err(ApiError::Conflict(format!(
            "the job is already {}",
            job.status.replace('_', " ")
        )));
    }
    let n = patches::cancel(&mut tx, id, principal.user.id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("patch_job.cancel")
            .target("patch_job", id.to_string())
            .details(serde_json::json!({ "hosts_cancelled": n })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Run the dry-runs again (after a failure, a rejection or changed
/// repositories). Any earlier approval no longer applies.
#[utoipa::path(post, path = "/api/v1/patch-jobs/{id}/replan", tag = "patching",
    responses((status = 204), (status = 409)))]
pub async fn replan(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_job(&state, &principal, Permission::PatchesPlan, id).await?;
    let mut tx = state.pool.begin().await?;
    let job = patches::lock(&mut tx, id).await?;
    if !matches!(
        job.status.as_str(),
        "awaiting_approval" | "approved" | "rejected" | "failed"
    ) {
        return Err(ApiError::Conflict(format!(
            "a {} job cannot be planned again",
            job.status.replace('_', " ")
        )));
    }
    let dry_run_for = Duration::minutes(state.cfg.patching.dry_run_deadline_minutes.into());
    let n = patches::replan(&mut tx, id, dry_run_for).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("patch_job.replan")
            .target("patch_job", id.to_string())
            .details(serde_json::json!({ "hosts": n })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Create a new job for the hosts of a finished job that failed, with the
/// same settings. It is a normal job: planned from scratch and approved
/// again, because the hosts may have changed since. Calling it twice returns
/// the same new job.
#[utoipa::path(post, path = "/api/v1/patch-jobs/{id}/retry", tag = "patching",
    responses((status = 201, body = Created), (status = 200, body = Created), (status = 409)))]
pub async fn retry(
    state: State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Created>)> {
    require_job(&state, &principal, Permission::PatchesPlan, id).await?;
    let job = patches::get(&state.pool, id).await?;
    if job.finished_at.is_none() {
        return Err(ApiError::Conflict("the job has not finished yet".into()));
    }
    let agent_ids = patches::retryable_hosts(&state.pool, id).await?;
    if agent_ids.is_empty() {
        return Err(ApiError::Conflict(
            "no active host of this job failed or was skipped".into(),
        ));
    }
    let selection = serde_json::from_value(job.selection.0)
        .map_err(|e| ApiError::Internal(anyhow::Error::new(e)))?;
    let base: String = job.name.chars().take(180).collect();
    let mut headers = HeaderMap::new();
    if let Ok(v) = format!("retry-{id}").parse() {
        headers.insert("idempotency-key", v);
    }
    let body = CreateJob {
        name: format!("{base} (retry)"),
        description: Some(format!("Retry of the failed hosts of patch job {id}.")),
        agent_ids,
        selection,
        allow_removals: job.allow_removals,
        reboot: job.reboot,
        maintenance_window_id: job.maintenance_window_id,
        canary_count: job.canary_count,
        batch_size: job.batch_size,
        max_parallel: job.max_parallel,
        max_failures: job.max_failures,
        apply_timeout_minutes: job.apply_timeout_minutes,
    };
    create(state, principal, headers, Json(body)).await
}

// ---------------------------------------------------------------- windows

#[utoipa::path(get, path = "/api/v1/maintenance-windows", tag = "patching",
    responses((status = 200, body = Vec<patches::MaintenanceWindow>)))]
pub async fn list_windows(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<patches::MaintenanceWindow>>> {
    let allowed = principal.require_hosts(Permission::PatchesRead)?;
    Ok(Json(patches::list_windows(&state.pool, allowed).await?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowBody {
    pub name: String,
    pub description: Option<String>,
    /// ISO weekdays, 1 = Monday … 7 = Sunday.
    pub days_of_week: Vec<i16>,
    /// Local start time `HH:MM`.
    pub start_time: String,
    pub duration_minutes: i32,
    /// Offset of local time from UTC in minutes (420 for UTC+7).
    #[serde(default)]
    pub utc_offset_minutes: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// Check the times of something weekly, and read when it starts.
pub(super) fn weekly_start(
    days_of_week: &[i16],
    start_time: &str,
    duration_minutes: i32,
    utc_offset_minutes: i32,
) -> ApiResult<time::Time> {
    if days_of_week.is_empty() || days_of_week.iter().any(|d| !(1..=7).contains(d)) {
        return Err(ApiError::validation(
            "days_of_week must list days 1 (Monday) to 7 (Sunday)",
        ));
    }
    let fmt = time::macros::format_description!("[hour]:[minute]");
    let start = time::Time::parse(start_time, fmt)
        .map_err(|_| ApiError::validation("start_time must be HH:MM"))?;
    if !(15..=1440).contains(&duration_minutes) {
        return Err(ApiError::validation("duration_minutes must be 15 to 1440"));
    }
    if !(-840..=840).contains(&utc_offset_minutes) {
        return Err(ApiError::validation(
            "utc_offset_minutes must be -840 to 840",
        ));
    }
    Ok(start)
}

fn window_input(b: &WindowBody) -> ApiResult<WindowInput<'_>> {
    let name = b.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::validation("name must be 1 to 100 characters"));
    }
    if b.description.as_deref().is_some_and(|d| d.len() > 1000) {
        return Err(ApiError::validation("description is too long"));
    }
    let start_time = weekly_start(
        &b.days_of_week,
        &b.start_time,
        b.duration_minutes,
        b.utc_offset_minutes,
    )?;
    Ok(WindowInput {
        name,
        description: b.description.as_deref(),
        days_of_week: &b.days_of_week,
        start_time,
        duration_minutes: b.duration_minutes,
        utc_offset_minutes: b.utc_offset_minutes,
        enabled: b.enabled,
    })
}

#[utoipa::path(post, path = "/api/v1/maintenance-windows", tag = "patching", request_body = WindowBody,
    responses((status = 201, body = patches::MaintenanceWindow), (status = 409), (status = 422)))]
pub async fn create_window(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<WindowBody>,
) -> ApiResult<(StatusCode, Json<patches::MaintenanceWindow>)> {
    principal.require(Permission::MaintenanceWrite)?;
    let input = window_input(&body)?;
    let mut tx = state.pool.begin().await?;
    let id = patches::create_window(&mut tx, &input, principal.user.id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("maintenance_window.create")
            .target("maintenance_window", id.to_string())
            .details(serde_json::json!({ "name": input.name })),
    )
    .await?;
    let w = patches::get_window(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(w)))
}

#[utoipa::path(put, path = "/api/v1/maintenance-windows/{id}", tag = "patching", request_body = WindowBody,
    responses((status = 200, body = patches::MaintenanceWindow), (status = 404)))]
pub async fn update_window(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<WindowBody>,
) -> ApiResult<Json<patches::MaintenanceWindow>> {
    principal.require(Permission::MaintenanceWrite)?;
    let input = window_input(&body)?;
    let mut tx = state.pool.begin().await?;
    patches::update_window(&mut tx, id, &input).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("maintenance_window.update")
            .target("maintenance_window", id.to_string())
            .details(serde_json::json!({ "name": input.name, "enabled": input.enabled })),
    )
    .await?;
    let w = patches::get_window(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(w))
}

#[utoipa::path(delete, path = "/api/v1/maintenance-windows/{id}", tag = "patching",
    responses((status = 204), (status = 404), (status = 422)))]
pub async fn delete_window(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::MaintenanceWrite)?;
    let mut tx = state.pool.begin().await?;
    patches::delete_window(&mut tx, id)
        .await
        .map_err(|e| match e {
            invoker_database::DbError::Constraint(_) => {
                ApiError::Conflict("patch jobs still use this window".into())
            }
            other => other.into(),
        })?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("maintenance_window.delete").target("maintenance_window", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
