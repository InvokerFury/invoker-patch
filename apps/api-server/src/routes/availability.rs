//! Availability of hosts, websites and ports against a target (SLA).

use axum::Json;
use axum::extract::{Query, State};
use invoker_database::repo::applications;
use invoker_database::repo::availability::{self as repo, Availability, Select, TARGET, Totals};
use invoker_database::repo::compliance::Scope;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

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

pub fn valid_select(s: &Select) -> ApiResult<()> {
    match s.show.as_deref() {
        None | Some("hosts" | "checks" | "applications") => Ok(()),
        Some(_) => Err(ApiError::validation(
            "show must be hosts, checks or applications",
        )),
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
#[utoipa::path(get, path = "/api/v1/availability", tag = "aiops", params(Scope, Select, AvailabilityQuery),
    responses((status = 200, body = AvailabilityReport), (status = 404), (status = 422)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Query(mut s): Query<Scope>,
    Query(mut which): Query<Select>,
    Query(q): Query<AvailabilityQuery>,
) -> ApiResult<Json<AvailabilityReport>> {
    s.allowed = principal
        .require_hosts(Permission::MetricsRead)?
        .map(<[_]>::to_vec);
    validate_scope(&s)?;
    which.show = which.show.filter(|s| !s.is_empty());
    valid_select(&which)?;
    // Applications name hosts that such a user must not know of.
    if s.allowed.is_some() && which.by_application() {
        return Err(ApiError::NotFound);
    }
    let (from, to) = period(q.from.as_deref(), q.to.as_deref())?;
    let target = valid_target(q.target.unwrap_or(TARGET))?;
    let all = repo::list(&state.pool, &s, &which, from, to).await?;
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

/// How everything that belongs to one application did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApplicationAvailability {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    /// `missed` when any part missed the target, `met` when every measured
    /// part met it, or `not_measured`.
    pub status: &'static str,
    /// Uptime of the part that did worst.
    pub worst: Option<f64>,
    /// Of all parts together.
    pub totals: Totals,
    /// Its hosts. Ask for `/availability?application_id=` for each of them.
    pub hosts: usize,
    /// Its websites and ports.
    pub checks: usize,
}

/// Uptime of each application in a period. Certificates and domains have
/// none. Not for users limited to host groups.
#[utoipa::path(get, path = "/api/v1/availability/applications", tag = "aiops", params(AvailabilityQuery),
    responses((status = 200, body = Vec<ApplicationAvailability>), (status = 403), (status = 422)))]
pub async fn applications(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<AvailabilityQuery>,
) -> ApiResult<Json<Vec<ApplicationAvailability>>> {
    principal.require(Permission::MetricsRead)?;
    let (from, to) = period(q.from.as_deref(), q.to.as_deref())?;
    let target = valid_target(q.target.unwrap_or(TARGET))?;
    let all = repo::list(&state.pool, &Scope::default(), &Select::default(), from, to).await?;
    let known = applications::list(&state.pool, state.cfg.agent.offline_after_secs).await?;
    Ok(Json(
        known
            .into_iter()
            .map(|a| {
                let parts: Vec<_> = all
                    .iter()
                    .filter(|i| i.applications.contains(&a.name))
                    .cloned()
                    .collect();
                let totals = repo::totals(&parts, target);
                let hosts = parts.iter().filter(|p| p.kind == "host").count();
                ApplicationAvailability {
                    id: a.id,
                    name: a.name,
                    description: a.description,
                    status: match (totals.missed, totals.met) {
                        (0, 0) => "not_measured",
                        (0, _) => "met",
                        _ => "missed",
                    },
                    // Worst first, those without figures last.
                    worst: parts.first().and_then(Availability::uptime),
                    totals,
                    hosts,
                    checks: parts.len() - hosts,
                }
            })
            .collect(),
    ))
}
