//! Time zone and format for people, and the time servers that the clock of
//! the server is compared with.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::report_schedules::valid_timezone;
use invoker_database::repo::time_settings::{self, ClockCheck, TimeDisplay, TimeSettings};
use invoker_database::scope;
use invoker_external_checks::ntp;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TimeView {
    #[serde(flatten)]
    pub display: TimeDisplay,
    /// `system`, `custom` or `off`.
    pub ntp_source: String,
    pub ntp_servers: Vec<String>,
    pub poll_minutes: i32,
    /// The clock of this server.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub now: OffsetDateTime,
    /// The last comparison on each machine with a worker.
    pub checks: Vec<ClockCheck>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TimeBody {
    /// IANA name, such as `Asia/Jakarta`.
    pub timezone: String,
    /// `iso` (2026-12-28), `dmy` (28/12/2026) or `text` (28 Dec 2026).
    pub date_format: String,
    pub hour12: bool,
    /// `system`: the servers that the operating system of the worker uses;
    /// `custom`: `ntp_servers`; `off`: no comparison.
    pub ntp_source: String,
    /// Names or addresses, `host` or `host:port`, at most 4.
    #[serde(default)]
    pub ntp_servers: Vec<String>,
    /// 1 to 1440.
    pub poll_minutes: i32,
}

async fn view(state: &AppState) -> ApiResult<Json<TimeView>> {
    let s = time_settings::get(&state.pool).await?;
    Ok(Json(TimeView {
        display: s.display,
        ntp_source: s.ntp_source,
        ntp_servers: s.ntp_servers,
        poll_minutes: s.poll_minutes,
        now: OffsetDateTime::now_utc(),
        checks: time_settings::checks(&state.pool).await?,
    }))
}

#[utoipa::path(get, path = "/api/v1/time-settings", tag = "settings",
    responses((status = 200, body = TimeView), (status = 403)))]
pub async fn get(State(state): State<AppState>, principal: Principal) -> ApiResult<Json<TimeView>> {
    principal.require_platform(Permission::SettingsWrite)?;
    view(&state).await
}

/// Replace the settings. The dashboard uses them at once, alerts and emailed
/// reports within 15 seconds.
#[utoipa::path(put, path = "/api/v1/time-settings", tag = "settings", request_body = TimeBody,
    responses((status = 200, body = TimeView), (status = 403), (status = 422)))]
pub async fn set(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<TimeBody>,
) -> ApiResult<Json<TimeView>> {
    principal.require_platform(Permission::SettingsWrite)?;
    let bad = |m: &str| Err(ApiError::validation(m));
    // The schedules of PostgreSQL and the texts must both know it.
    if !invoker_localtime::knows(&body.timezone)
        || !valid_timezone(&state.pool, &body.timezone).await?
    {
        return bad("unknown time zone; use a name such as Asia/Jakarta or UTC");
    }
    if !invoker_localtime::DATE_FORMATS.contains(&body.date_format.as_str()) {
        return bad("date_format must be iso, dmy or text");
    }
    if !(1..=1440).contains(&body.poll_minutes) {
        return bad("poll_minutes must be from 1 to 1440");
    }
    let mut servers: Vec<String> = vec![];
    for s in body.ntp_servers {
        let s = s.trim().to_ascii_lowercase();
        if !s.is_empty() && !servers.contains(&s) {
            servers.push(s);
        }
    }
    // Kept for later when they are not used now, but never in the way.
    if body.ntp_source != "custom" {
        servers.retain(|s| ntp::valid(s));
        servers.truncate(ntp::MAX_SERVERS);
    }
    if let Some(wrong) = servers.iter().find(|s| !ntp::valid(s)) {
        return Err(ApiError::validation(format!(
            "{wrong:?} is not the name or address of a time server"
        )));
    }
    if servers.len() > ntp::MAX_SERVERS {
        return bad("at most 4 time servers");
    }
    match body.ntp_source.as_str() {
        "custom" if servers.is_empty() => return bad("enter at least one time server"),
        "system" | "custom" | "off" => {}
        _ => return bad("ntp_source must be system, custom or off"),
    }
    let new = TimeSettings {
        display: TimeDisplay {
            timezone: body.timezone,
            date_format: body.date_format,
            hour12: body.hour12,
        },
        ntp_source: body.ntp_source,
        ntp_servers: servers,
        poll_minutes: body.poll_minutes,
        check_asked_at: OffsetDateTime::now_utc(),
    };
    // Requests cannot write this table, so that no customer ever can.
    scope::platform(async {
        let mut tx = state.pool.begin().await?;
        time_settings::set(&mut *tx, &new).await?;
        invoker_audit::record(
            &mut *tx,
            &principal.actor(),
            &AuditEvent::new("time_settings.update")
                .target("time_settings", "time_settings")
                .details(serde_json::json!({
                    "timezone": new.display.timezone, "date_format": new.display.date_format,
                    "hour12": new.display.hour12, "ntp_source": new.ntp_source,
                    "ntp_servers": new.ntp_servers, "poll_minutes": new.poll_minutes,
                })),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, ApiError>(())
    })
    .await?;
    view(&state).await
}

/// Compare the clock now. The worker does it within seconds; read the result
/// with `GET`.
#[utoipa::path(post, path = "/api/v1/time-settings/check", tag = "settings",
    responses((status = 202), (status = 403)))]
pub async fn check(State(state): State<AppState>, principal: Principal) -> ApiResult<StatusCode> {
    principal.require_platform(Permission::SettingsWrite)?;
    scope::platform(time_settings::ask_check(&state.pool)).await?;
    Ok(StatusCode::ACCEPTED)
}
