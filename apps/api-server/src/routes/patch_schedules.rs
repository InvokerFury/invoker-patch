//! Patch schedules: patch jobs planned per host group on a rhythm. A
//! schedule is a patch policy, so changing one needs `maintenance.write`
//! next to `patches.plan`. It never installs anything by itself: every job
//! waits for the approval of a second person.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::patch_schedules::{self as repo, Definition, Schedule};
use invoker_database::repo::{groups, patches};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::report_schedules::timing;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchScheduleBody {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub group_id: Uuid,
    /// security, all or kernel.
    pub selection: String,
    #[serde(default)]
    pub allow_removals: bool,
    /// `never` (default) or `if_required`; the approver authorizes reboots.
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
    /// The approval also starts the job. Needs a maintenance window, and
    /// `patches.execute` to set.
    #[serde(default)]
    pub auto_start: bool,
    /// daily, weekly or monthly: when the job is created and planned.
    pub frequency: String,
    /// 1 (Monday) to 7, for weekly.
    pub weekday: Option<i32>,
    /// 1 to 31, for monthly. Shorter months use their last day.
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    /// IANA name, e.g. `Asia/Jakarta`.
    pub timezone: String,
}

fn yes() -> bool {
    true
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

async fn validate(state: &AppState, b: PatchScheduleBody) -> ApiResult<Definition> {
    let bad = |m: &str| Err(ApiError::validation(m));
    let name = b.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return bad("name must be 1-100 characters");
    }
    if !matches!(b.selection.as_str(), "all" | "security" | "kernel") {
        return bad("selection must be security, all or kernel");
    }
    if !matches!(b.reboot.as_str(), "never" | "if_required") {
        return bad("reboot must be never or if_required");
    }
    for (what, value, range) in [
        ("canary_count", b.canary_count, 0..=100),
        ("batch_size", b.batch_size, 1..=1000),
        ("max_parallel", b.max_parallel, 1..=200),
        ("max_failures", b.max_failures, 0..=1000),
        ("apply_timeout_minutes", b.apply_timeout_minutes, 10..=720),
    ] {
        if !range.contains(&value) {
            return Err(ApiError::validation(format!(
                "{what} must be {} to {}",
                range.start(),
                range.end()
            )));
        }
    }
    if b.auto_start && b.maintenance_window_id.is_none() {
        return bad("starting on approval needs a maintenance window");
    }
    let mut conn = state.pool.acquire().await?;
    match groups::get(&mut conn, b.group_id).await {
        Err(invoker_database::DbError::NotFound) => return bad("the group does not exist"),
        r => r?,
    };
    if let Some(w) = b.maintenance_window_id {
        match patches::get_window(&mut *conn, w).await {
            Err(invoker_database::DbError::NotFound) => {
                return bad("the maintenance window does not exist");
            }
            r => r?,
        };
    }
    drop(conn);
    let (weekday, month_day) = timing(
        state,
        &b.frequency,
        b.weekday,
        b.month_day,
        (b.hour, b.minute),
        &b.timezone,
    )
    .await?;
    Ok(Definition {
        name,
        enabled: b.enabled,
        group_id: b.group_id,
        selection: b.selection,
        allow_removals: b.allow_removals,
        reboot: b.reboot,
        maintenance_window_id: b.maintenance_window_id,
        canary_count: b.canary_count,
        batch_size: b.batch_size,
        max_parallel: b.max_parallel,
        max_failures: b.max_failures,
        apply_timeout_minutes: b.apply_timeout_minutes,
        auto_start: b.auto_start,
        frequency: b.frequency,
        weekday,
        month_day,
        hour: b.hour,
        minute: b.minute,
        timezone: b.timezone,
    })
}

fn require_write(p: &Principal) -> ApiResult<()> {
    p.require(Permission::PatchesPlan)?;
    p.require(Permission::MaintenanceWrite)?;
    Ok(())
}

fn event(action: &'static str, id: Uuid, d: &Definition) -> AuditEvent {
    AuditEvent::new(action)
        .target("patch_schedule", id.to_string())
        .details(serde_json::json!({
            "name": d.name, "enabled": d.enabled, "group_id": d.group_id, "selection": d.selection,
            "allow_removals": d.allow_removals, "reboot": d.reboot, "auto_start": d.auto_start,
            "maintenance_window_id": d.maintenance_window_id, "frequency": d.frequency,
        }))
}

#[utoipa::path(get, path = "/api/v1/patch-schedules", tag = "patching",
    responses((status = 200, body = Vec<Schedule>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Schedule>>> {
    principal.require_hosts(Permission::PatchesRead)?;
    let mut all = repo::list(&state.pool).await?;
    all.retain(|s| principal.sees_group(s.group_id));
    Ok(Json(all))
}

#[utoipa::path(get, path = "/api/v1/patch-schedules/{id}", tag = "patching",
    responses((status = 200, body = Schedule), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Schedule>> {
    principal.require_hosts(Permission::PatchesRead)?;
    let s = repo::get(&state.pool, id).await?;
    if !principal.sees_group(s.group_id) {
        return Err(ApiError::NotFound);
    }
    Ok(Json(s))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Uuid,
    body: PatchScheduleBody,
    create: bool,
) -> ApiResult<Json<Schedule>> {
    require_write(&principal)?;
    if body.auto_start {
        principal.require(Permission::PatchesExecute)?;
    }
    let d = validate(&state, body).await?;
    let mut tx = state.pool.begin().await?;
    if !repo::save(&mut tx, id, &d, principal.user.id, create).await? {
        return Err(ApiError::NotFound);
    }
    let action = if create {
        "patch_schedule.create"
    } else {
        "patch_schedule.update"
    };
    invoker_audit::record(&mut *tx, &principal.actor(), &event(action, id, &d)).await?;
    let s = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(s))
}

#[utoipa::path(post, path = "/api/v1/patch-schedules", tag = "patching", request_body = PatchScheduleBody,
    responses((status = 201, body = Schedule), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<PatchScheduleBody>,
) -> ApiResult<(StatusCode, Json<Schedule>)> {
    let s = save(state, principal, Uuid::new_v4(), body, true).await?;
    Ok((StatusCode::CREATED, s))
}

/// Change a schedule. Its jobs are then created in the name of the user who
/// saved it, who cannot approve them.
#[utoipa::path(put, path = "/api/v1/patch-schedules/{id}", tag = "patching", request_body = PatchScheduleBody,
    responses((status = 200, body = Schedule), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<PatchScheduleBody>,
) -> ApiResult<Json<Schedule>> {
    save(state, principal, id, body, false).await
}

/// Delete a schedule. Jobs it created stay.
#[utoipa::path(delete, path = "/api/v1/patch-schedules/{id}", tag = "patching",
    responses((status = 204), (status = 404)))]
pub async fn remove(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_write(&principal)?;
    let mut tx = state.pool.begin().await?;
    let s = repo::get(&mut *tx, id).await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("patch_schedule.delete")
            .target("patch_schedule", id.to_string())
            .details(serde_json::json!({ "name": s.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Create and plan the job now, besides the regular times. The worker does
/// it within a minute.
#[utoipa::path(post, path = "/api/v1/patch-schedules/{id}/run", tag = "patching",
    responses((status = 202, body = Schedule), (status = 404), (status = 409)))]
pub async fn run_now(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Schedule>)> {
    require_write(&principal)?;
    let mut tx = state.pool.begin().await?;
    let s = repo::get(&mut *tx, id).await?;
    if !repo::run_now(&mut tx, id).await? {
        return Err(ApiError::Conflict("the schedule is disabled".into()));
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("patch_schedule.run")
            .target("patch_schedule", id.to_string())
            .details(serde_json::json!({ "name": s.name })),
    )
    .await?;
    let s = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(s)))
}
