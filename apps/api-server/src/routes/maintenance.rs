//! Maintenance periods. Reading needs `metrics.read`, changing them
//! `maintenance.write`: whoever may do that can keep others from hearing of
//! an outage, so every change is audited. Users limited to host groups see
//! none of it.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::groups;
use invoker_database::repo::maintenance::{self as repo, Input, MaintenancePeriod, When};
use invoker_rbac::Permission;
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::frameworks::text;
use super::patches::weekly_start;
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Longest period that takes place once.
const MAX_DAYS: i64 = 90;
/// Hosts, checks and devices that a period can name.
const MAX_NAMED: usize = 500;

/// Every week.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Weekly {
    /// ISO weekdays, 1 = Monday … 7 = Sunday, on which it starts.
    pub days_of_week: Vec<i16>,
    /// Local start time `HH:MM`.
    pub start_time: String,
    /// 15 to 1440.
    pub duration_minutes: i32,
    /// Offset of local time from UTC in minutes (420 for UTC+7).
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PeriodBody {
    pub name: String,
    #[serde(default)]
    pub reason: String,
    /// Once: from `starts_at` (now when left out) to `ends_at`.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub starts_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub ends_at: Option<OffsetDateTime>,
    /// Instead of `starts_at` and `ends_at`.
    #[serde(default)]
    pub weekly: Option<Weekly>,
    /// All hosts, checks and network devices. Otherwise whatever any of the
    /// lists names.
    #[serde(default)]
    pub everything: bool,
    #[serde(default)]
    pub agent_ids: Vec<Uuid>,
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
    #[serde(default)]
    pub environments: Vec<String>,
    /// Websites, ports, certificates and domains.
    #[serde(default)]
    pub check_ids: Vec<Uuid>,
    /// Network devices.
    #[serde(default)]
    pub device_ids: Vec<Uuid>,
}

pub fn unique<T: Clone + Ord>(v: &[T]) -> Vec<T> {
    let mut v = v.to_vec();
    v.sort_unstable();
    v.dedup();
    v
}

fn once(
    b: &PeriodBody,
    before: Option<&MaintenancePeriod>,
    now: OffsetDateTime,
) -> ApiResult<When> {
    let bad = |m: &str| Err(ApiError::validation(m));
    let Some(ends_at) = b.ends_at else {
        return bad("say when the period ends");
    };
    // An open period keeps its start: what is counted does not change later.
    let kept = before.and_then(|p| p.starts_at).filter(|s| *s <= now);
    let starts_at = match kept {
        Some(s) => s,
        None => b.starts_at.map_or(now, |s| s.max(now)),
    };
    if ends_at <= now {
        return bad("the period must end in the future");
    }
    if ends_at <= starts_at {
        return bad("the period must end after it starts");
    }
    if ends_at - starts_at > Duration::days(MAX_DAYS) {
        return bad("a period lasts at most 90 days");
    }
    if starts_at > now + Duration::days(366) {
        return bad("a period starts at most a year from now");
    }
    Ok(When::Once { starts_at, ends_at })
}

async fn checked(
    conn: &mut sqlx::PgConnection,
    b: &PeriodBody,
    before: Option<&MaintenancePeriod>,
) -> ApiResult<Input> {
    let bad = |m: String| Err(ApiError::validation(m));
    let when = match &b.weekly {
        Some(_) if b.starts_at.is_some() || b.ends_at.is_some() => {
            return bad("a period takes place once or every week, not both".into());
        }
        Some(w) => When::Weekly {
            start_time: weekly_start(
                &w.days_of_week,
                &w.start_time,
                w.duration_minutes,
                w.utc_offset_minutes,
            )?,
            days_of_week: unique(&w.days_of_week),
            duration_minutes: w.duration_minutes,
            utc_offset_minutes: w.utc_offset_minutes,
        },
        // By the clock of the database, which says when a period is open.
        None => once(b, before, repo::now(conn).await?)?,
    };
    if b.group_ids.len() > 50 || b.environments.len() > 20 {
        return bad("at most 50 groups and 20 environments per period".into());
    }
    if [&b.agent_ids, &b.check_ids, &b.device_ids]
        .iter()
        .any(|l| l.len() > MAX_NAMED)
    {
        return bad(format!(
            "at most {MAX_NAMED} hosts, checks or devices per period"
        ));
    }
    if let Some(e) = b
        .environments
        .iter()
        .find(|e| !groups::valid_environment(e))
    {
        return bad(format!("invalid environment `{e}`"));
    }
    let mut i = Input {
        name: text(&b.name, "the name", 1, 100)?,
        reason: text(&b.reason, "the reason", 0, 1000)?,
        when,
        everything: b.everything,
        agent_ids: unique(&b.agent_ids),
        group_ids: unique(&b.group_ids),
        environments: unique(&b.environments),
        check_ids: unique(&b.check_ids),
        device_ids: unique(&b.device_ids),
    };
    let named = i.agent_ids.len()
        + i.group_ids.len()
        + i.environments.len()
        + i.check_ids.len()
        + i.device_ids.len();
    if i.everything {
        for l in [
            &mut i.agent_ids,
            &mut i.group_ids,
            &mut i.check_ids,
            &mut i.device_ids,
        ] {
            l.clear();
        }
        i.environments.clear();
    } else if named == 0 {
        return bad("choose what the period is for".into());
    }
    if let Some(what) = repo::unknown(conn, &i).await? {
        return bad(format!("a {what} of the period does not exist"));
    }
    Ok(i)
}

fn audit(action: &'static str, id: Uuid, i: &Input) -> AuditEvent {
    let when = match &i.when {
        When::Once { starts_at, ends_at } => serde_json::json!({
            "starts_at": starts_at.to_string(), "ends_at": ends_at.to_string() }),
        When::Weekly {
            days_of_week,
            start_time,
            duration_minutes,
            utc_offset_minutes,
        } => serde_json::json!({
            "days_of_week": days_of_week, "start_time": start_time.to_string(),
            "duration_minutes": duration_minutes, "utc_offset_minutes": utc_offset_minutes }),
    };
    AuditEvent::new(action)
        .target("maintenance_period", id.to_string())
        .details(serde_json::json!({
            "name": i.name, "when": when, "everything": i.everything, "agent_ids": i.agent_ids,
            "group_ids": i.group_ids, "environments": i.environments, "check_ids": i.check_ids,
            "device_ids": i.device_ids,
        }))
}

/// Open periods, those that come next, and the last ones that are over.
#[utoipa::path(get, path = "/api/v1/maintenance-periods", tag = "aiops",
    responses((status = 200, body = Vec<MaintenancePeriod>), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<MaintenancePeriod>>> {
    principal.require(Permission::MetricsRead)?;
    Ok(Json(
        repo::list(&state.pool, OffsetDateTime::now_utc()).await?,
    ))
}

/// While it is open, alerts that something it covers does not work are
/// recorded but not sent, and downtime counts as planned.
#[utoipa::path(post, path = "/api/v1/maintenance-periods", tag = "aiops", request_body = PeriodBody,
    responses((status = 201, body = MaintenancePeriod), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<PeriodBody>,
) -> ApiResult<(StatusCode, Json<MaintenancePeriod>)> {
    principal.require(Permission::MaintenanceWrite)?;
    let mut tx = state.pool.begin().await?;
    let input = checked(&mut tx, &body, None).await?;
    if repo::count(&mut *tx).await? >= repo::MAX {
        return Err(ApiError::Conflict(format!(
            "there are {} maintenance periods already; delete some first",
            repo::MAX
        )));
    }
    let id = repo::save(&mut tx, None, &input, &principal.user.username).await?;
    let event = audit("maintenance_period.create", id, &input);
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    let p = repo::lock(&mut tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(p)))
}

/// Change a period that is not over. One that is open keeps its start.
#[utoipa::path(put, path = "/api/v1/maintenance-periods/{id}", tag = "aiops", request_body = PeriodBody,
    responses((status = 200, body = MaintenancePeriod), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<PeriodBody>,
) -> ApiResult<Json<MaintenancePeriod>> {
    principal.require(Permission::MaintenanceWrite)?;
    let mut tx = state.pool.begin().await?;
    let before = repo::lock(&mut tx, id).await?;
    if before.over {
        return Err(ApiError::Conflict("this period is over".into()));
    }
    let input = checked(&mut tx, &body, Some(&before)).await?;
    repo::save(&mut tx, Some(id), &input, &principal.user.username).await?;
    let event = audit("maintenance_period.update", id, &input);
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    let p = repo::lock(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(p))
}

/// End an open period that takes place once. Problems that are still there
/// are told now.
#[utoipa::path(post, path = "/api/v1/maintenance-periods/{id}/end", tag = "aiops",
    responses((status = 200, body = MaintenancePeriod), (status = 403), (status = 404), (status = 409)))]
pub async fn end(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<MaintenancePeriod>> {
    principal.require(Permission::MaintenanceWrite)?;
    let mut tx = state.pool.begin().await?;
    let before = repo::lock(&mut tx, id).await?;
    if !repo::end_now(&mut tx, id).await? {
        return Err(ApiError::Conflict(
            "only an open period that takes place once can be ended".into(),
        ));
    }
    let event = AuditEvent::new("maintenance_period.end")
        .target("maintenance_period", id.to_string())
        .details(serde_json::json!({ "name": before.name }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    let p = repo::lock(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(p))
}

/// Delete a period. If it is open, problems that are still there are told
/// now.
#[utoipa::path(delete, path = "/api/v1/maintenance-periods/{id}", tag = "aiops",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::MaintenanceWrite)?;
    let mut tx = state.pool.begin().await?;
    let before = repo::lock(&mut tx, id).await?;
    repo::delete(&mut tx, id).await?;
    let event = AuditEvent::new("maintenance_period.delete")
        .target("maintenance_period", id.to_string())
        .details(serde_json::json!({ "name": before.name }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
