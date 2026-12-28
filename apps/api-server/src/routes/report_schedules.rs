//! Reports sent by email on a schedule. Reading needs `reports.read`;
//! because a schedule sends data out of the platform, changing one also
//! needs `notifications.write`. The worker builds and sends the reports.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::compliance::Scope;
use invoker_database::repo::report_schedules::{self as repo, Definition, Schedule};
use invoker_database::repo::{channels, groups};
use invoker_notification::ChannelSettings;
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::compliance::validate_scope;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleBody {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// vulnerabilities, compliance, patches, inventory, benchmark,
    /// availability, pci_dss, iso_27001 or risks.
    pub kind: String,
    /// csv or pdf.
    pub format: String,
    pub group_id: Option<Uuid>,
    pub environment: Option<String>,
    /// CVE severity, for vulnerabilities and compliance.
    pub severity: Option<String>,
    /// Only the last days, for vulnerabilities, patches and availability
    /// (30 when omitted).
    pub period_days: Option<i32>,
    /// Percent, for availability (99.9 when omitted).
    pub target: Option<f64>,
    /// daily, weekly or monthly.
    pub frequency: String,
    /// 1 (Monday) to 7, for weekly.
    pub weekday: Option<i32>,
    /// 1 to 31, for monthly. Shorter months use their last day.
    pub month_day: Option<i32>,
    pub hour: i32,
    pub minute: i32,
    /// IANA name, e.g. `Asia/Jakarta`.
    pub timezone: String,
    /// An email channel.
    pub channel_id: Uuid,
    /// Leave empty for the recipients of the channel.
    #[serde(default)]
    pub recipients: Vec<String>,
}

fn yes() -> bool {
    true
}

/// Check when a schedule runs. Returns the weekday and day of the month
/// that its frequency uses.
pub(crate) async fn timing(
    state: &AppState,
    frequency: &str,
    weekday: Option<i32>,
    month_day: Option<i32>,
    (hour, minute): (i32, i32),
    timezone: &str,
) -> ApiResult<(Option<i32>, Option<i32>)> {
    let bad = |m: &str| Err(ApiError::validation(m));
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
        return bad("the time must be between 00:00 and 23:59");
    }
    let days = match frequency {
        "daily" => (None, None),
        "weekly" => match weekday {
            Some(d) if (1..=7).contains(&d) => (Some(d), None),
            _ => return bad("weekday must be 1 (Monday) to 7"),
        },
        "monthly" => match month_day {
            Some(d) if (1..=31).contains(&d) => (None, Some(d)),
            _ => return bad("month_day must be 1 to 31"),
        },
        _ => return bad("frequency must be daily, weekly or monthly"),
    };
    if !repo::valid_timezone(&state.pool, timezone).await? {
        return bad("unknown time zone; use a name such as Asia/Jakarta or UTC");
    }
    Ok(days)
}

async fn validate(state: &AppState, b: ScheduleBody) -> ApiResult<Definition> {
    let bad = |m: &str| Err(ApiError::validation(m));
    let name = b.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return bad("name must be 1-100 characters");
    }
    if !invoker_reporting::build::KINDS.contains(&b.kind.as_str()) {
        return bad("unknown kind of report");
    }
    if !matches!(b.format.as_str(), "csv" | "pdf") {
        return bad("format must be csv or pdf");
    }
    let scope = Scope {
        group_id: b.group_id,
        environment: b.environment.filter(|e| !e.is_empty()),
        ..Scope::default()
    };
    validate_scope(&scope)?;
    if let Some(g) = scope.group_id {
        match groups::get(&mut *state.pool.acquire().await?, g).await {
            Err(invoker_database::DbError::NotFound) => return bad("the group does not exist"),
            r => r?,
        };
    }
    if invoker_reporting::build::whole(&b.kind)
        && (scope.group_id.is_some() || scope.environment.is_some())
    {
        return bad("this report covers all hosts");
    }
    let severity = b.severity.filter(|s| !s.is_empty());
    if let Some(s) = severity.as_deref() {
        if !matches!(b.kind.as_str(), "vulnerabilities" | "compliance") {
            return bad("severity applies to vulnerabilities and compliance only");
        }
        if !matches!(s, "critical" | "high" | "medium" | "low") {
            return bad("severity must be critical, high, medium or low");
        }
    }
    if let Some(d) = b.period_days {
        if !matches!(
            b.kind.as_str(),
            "vulnerabilities" | "patches" | "availability"
        ) {
            return bad("a period applies to vulnerabilities, patches and availability only");
        }
        if !(1..=366).contains(&d) {
            return bad("the period must be 1 to 366 days");
        }
    }
    if let Some(t) = b.target {
        if b.kind != "availability" {
            return bad("a target applies to availability only");
        }
        crate::routes::availability::valid_target(t)?;
    }
    let (weekday, month_day) = timing(
        state,
        &b.frequency,
        b.weekday,
        b.month_day,
        (b.hour, b.minute),
        &b.timezone,
    )
    .await?;
    let channel = match channels::get(&state.pool, b.channel_id).await {
        Err(invoker_database::DbError::NotFound) => return bad("the channel does not exist"),
        r => r?,
    };
    let settings = ChannelSettings::from_stored(&channel.kind, &channel.settings.0)
        .map_err(ApiError::Validation)?;
    let ChannelSettings::Email(mut mail) = settings else {
        return bad("reports are sent through an email channel");
    };
    let recipients: Vec<String> = b
        .recipients
        .iter()
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty())
        .collect();
    if !recipients.is_empty() {
        mail.to = recipients.clone();
        mail.validate(channel.has_secret)
            .map_err(ApiError::Validation)?;
    }
    Ok(Definition {
        name,
        enabled: b.enabled,
        kind: b.kind,
        format: b.format,
        group_id: scope.group_id,
        environment: scope.environment,
        severity,
        period_days: b.period_days,
        target: b.target,
        frequency: b.frequency,
        weekday,
        month_day,
        hour: b.hour,
        minute: b.minute,
        timezone: b.timezone,
        channel_id: b.channel_id,
        recipients,
    })
}

fn require_write(p: &Principal) -> ApiResult<()> {
    p.require(Permission::ReportsRead)?;
    p.require(Permission::NotificationsWrite)?;
    Ok(())
}

fn event(action: &'static str, id: Uuid, d: &Definition) -> AuditEvent {
    AuditEvent::new(action)
        .target("report_schedule", id.to_string())
        .details(serde_json::json!({
            "name": d.name, "enabled": d.enabled, "kind": d.kind, "format": d.format,
            "group_id": d.group_id, "environment": d.environment, "frequency": d.frequency,
            "channel_id": d.channel_id, "recipients": d.recipients,
        }))
}

#[utoipa::path(get, path = "/api/v1/report-schedules", tag = "reports",
    responses((status = 200, body = Vec<Schedule>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Schedule>>> {
    principal.require(Permission::ReportsRead)?;
    Ok(Json(repo::list(&state.pool).await?))
}

#[utoipa::path(get, path = "/api/v1/report-schedules/{id}", tag = "reports",
    responses((status = 200, body = Schedule), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Schedule>> {
    principal.require(Permission::ReportsRead)?;
    Ok(Json(repo::get(&state.pool, id).await?))
}

#[utoipa::path(post, path = "/api/v1/report-schedules", tag = "reports", request_body = ScheduleBody,
    responses((status = 201, body = Schedule), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ScheduleBody>,
) -> ApiResult<(StatusCode, Json<Schedule>)> {
    require_write(&principal)?;
    let d = validate(&state, body).await?;
    let id = Uuid::new_v4();
    let mut tx = state.pool.begin().await?;
    repo::save(&mut tx, id, &d, Some(principal.user.id)).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("report_schedule.create", id, &d),
    )
    .await?;
    let s = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(s)))
}

#[utoipa::path(put, path = "/api/v1/report-schedules/{id}", tag = "reports", request_body = ScheduleBody,
    responses((status = 200, body = Schedule), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ScheduleBody>,
) -> ApiResult<Json<Schedule>> {
    require_write(&principal)?;
    let d = validate(&state, body).await?;
    let mut tx = state.pool.begin().await?;
    if !repo::save(&mut tx, id, &d, None).await? {
        return Err(ApiError::NotFound);
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("report_schedule.update", id, &d),
    )
    .await?;
    let s = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(s))
}

#[utoipa::path(delete, path = "/api/v1/report-schedules/{id}", tag = "reports",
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
        &AuditEvent::new("report_schedule.delete")
            .target("report_schedule", id.to_string())
            .details(serde_json::json!({ "name": s.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Send the report now, besides its regular times. The worker sends it
/// within a minute; the result shows in the schedule.
#[utoipa::path(post, path = "/api/v1/report-schedules/{id}/run", tag = "reports",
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
        &AuditEvent::new("report_schedule.run")
            .target("report_schedule", id.to_string())
            .details(serde_json::json!({ "name": s.name })),
    )
    .await?;
    let s = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(s)))
}
