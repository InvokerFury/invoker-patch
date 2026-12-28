//! Availability of hosts, websites and ports against a target (SLA).

use axum::Json;
use axum::extract::{Query, State};
use invoker_database::repo::availability::{self as repo, Availability, TARGET, Totals};
use invoker_database::repo::compliance::Scope;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::compliance::validate_scope;
use crate::state::AppState;

/// A leap year.
const MAX_DAYS: i64 = 366;
const PAGE: usize = 50;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AvailabilityQuery {
    /// First day, `YYYY-MM-DD` (UTC). 29 days before `to` when omitted.
    pub from: Option<String>,
    /// Last day, `YYYY-MM-DD` (UTC). Today when omitted.
    pub to: Option<String>,
    /// Percent from 50 to 100, 99.9 when omitted.
    pub target: Option<f64>,
    /// 1 to 200, 50 when omitted.
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AvailabilityItem {
    #[serde(flatten)]
    pub figures: Availability,
    /// Percent of the measured time without planned downtime.
    pub uptime: Option<f64>,
    /// `met`, `missed` or `not_measured`.
    pub status: &'static str,
    /// Downtime that the target allows for the measured time.
    pub allowed_secs: f64,
    /// Uptime of each day from `from` to `to`; null when not measured.
    pub days: Vec<Option<f64>>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AvailabilityReport {
    #[schema(value_type = String)]
    pub from: String,
    #[schema(value_type = String)]
    pub to: String,
    pub target: f64,
    /// First day with figures of a host.
    pub since: Option<String>,
    pub total: usize,
    pub totals: Totals,
    /// Worst first.
    pub items: Vec<AvailabilityItem>,
}

pub fn valid_target(t: f64) -> ApiResult<f64> {
    if (50.0..=100.0).contains(&t) {
        Ok(t)
    } else {
        Err(ApiError::validation(
            "the target must be between 50 and 100 percent",
        ))
    }
}

/// First and last day.
fn period(from: Option<&str>, to: Option<&str>) -> ApiResult<(Date, Date)> {
    let day = |s: Option<&str>| {
        s.filter(|s| !s.is_empty())
            .map(|s| Date::parse(s, format_description!("[year]-[month]-[day]")))
            .transpose()
            .map_err(|_| ApiError::validation("dates must be YYYY-MM-DD"))
    };
    let to = day(to)?.unwrap_or_else(|| OffsetDateTime::now_utc().date());
    let from = day(from)?.unwrap_or_else(|| to.saturating_sub(Duration::days(29)));
    check_period(from, to)?;
    Ok((from, to))
}

pub fn check_period(from: Date, to: Date) -> ApiResult<()> {
    if from > to {
        return Err(ApiError::validation("from must not be after to"));
    }
    if (to - from).whole_days() >= MAX_DAYS {
        return Err(ApiError::validation("the period is at most 366 days"));
    }
    Ok(())
}

/// Uptime of hosts, websites and ports in a period, worst first. Users
/// limited to host groups get their hosts only, and so does a request for a
/// group or environment.
#[utoipa::path(get, path = "/api/v1/availability", tag = "aiops", params(Scope, AvailabilityQuery),
    responses((status = 200, body = AvailabilityReport), (status = 422)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Query(mut s): Query<Scope>,
    Query(q): Query<AvailabilityQuery>,
) -> ApiResult<Json<AvailabilityReport>> {
    s.allowed = principal
        .require_hosts(Permission::MetricsRead)?
        .map(<[_]>::to_vec);
    validate_scope(&s)?;
    let (from, to) = period(q.from.as_deref(), q.to.as_deref())?;
    let target = valid_target(q.target.unwrap_or(TARGET))?;
    let all = repo::list(&state.pool, &s, from, to).await?;
    let totals = repo::totals(&all, target);
    let total = all.len();
    let page: Vec<Availability> = all
        .into_iter()
        .skip(q.offset.unwrap_or(0))
        .take(q.limit.unwrap_or(PAGE).clamp(1, 200))
        .collect();
    let ids: Vec<_> = page.iter().map(|a| a.id).collect();
    let mut days = repo::days(&state.pool, &ids, from, to).await?;
    let since = repo::since(&state.pool, &s).await?;
    Ok(Json(AvailabilityReport {
        from: from.to_string(),
        to: to.to_string(),
        target,
        since: since.map(|d| d.to_string()),
        total,
        totals,
        items: page
            .into_iter()
            .map(|a| AvailabilityItem {
                uptime: a.uptime(),
                status: a.status(target),
                allowed_secs: a.allowed_secs(target),
                days: days.remove(&a.id).unwrap_or_default(),
                figures: a,
            })
            .collect(),
    }))
}
