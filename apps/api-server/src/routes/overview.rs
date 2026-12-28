//! The first page: how every part of the platform is, in one answer.

use axum::Json;
use axum::extract::State;
use invoker_database::PageRequest;
use invoker_database::repo::compliance::Scope;
use invoker_database::repo::overview::{self as repo, OpenIncidents, OpenRisks, Watched};
use invoker_database::repo::{agents, decisions, forecast, maintenance, metrics, patches, vulns};
use invoker_rbac::Permission;
use serde::Serialize;
use time::OffsetDateTime;

use super::{frameworks, policies};
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Maintenance windows in the answer.
const WINDOWS: usize = 4;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Monitoring {
    pub hosts: metrics::MetricsOverview,
    /// Filesystems that are expected to be full within 90 days.
    pub filling: i64,
    /// Hosts with an open maintenance period.
    pub in_maintenance: i64,
    pub service_checks: Watched,
    /// Not for users limited to host groups, like the next one.
    pub external_checks: Option<Watched>,
    pub network_devices: Option<Watched>,
}

/// Every part is null when the caller may not read it. A part with nothing
/// in it is there, with zeros: the two are not the same.
#[derive(Debug, Default, Serialize, utoipa::ToSchema)]
pub struct PlatformOverview {
    pub agents: Option<agents::FleetSummary>,
    pub monitoring: Option<Monitoring>,
    pub incidents: Option<OpenIncidents>,
    pub vulnerabilities: Option<vulns::VulnSummary>,
    pub frameworks: Option<Vec<frameworks::Overview>>,
    pub risks: Option<OpenRisks>,
    /// Requests that wait for a person.
    pub approvals: Option<i64>,
    pub windows: Option<Vec<patches::NextWindow>>,
}

async fn monitoring(state: &AppState, principal: &Principal) -> ApiResult<Monitoring> {
    let (pool, allowed) = (&state.pool, principal.allowed_hosts.as_deref());
    let stale = state.cfg.agent.metrics_stale_secs();
    let scope = Scope {
        allowed: allowed.map(<[_]>::to_vec),
        ..Scope::default()
    };
    let one = PageRequest {
        limit: 1,
        offset: 0,
    };
    let everything = allowed.is_none();
    Ok(Monitoring {
        hosts: metrics::overview(pool, &scope, stale).await?,
        filling: forecast::filling(pool, &scope, one, stale).await?.total,
        in_maintenance: maintenance::hosts_now(pool, allowed).await?,
        service_checks: repo::service_checks(pool, allowed, stale).await?,
        external_checks: match everything {
            true => Some(repo::external_checks(pool).await?),
            false => None,
        },
        network_devices: match everything {
            true => Some(repo::network_devices(pool).await?),
            false => None,
        },
    })
}

/// How every part of the platform is, as far as the caller may read it.
#[utoipa::path(get, path = "/api/v1/overview", tag = "overview",
    responses((status = 200, body = PlatformOverview), (status = 403)))]
pub async fn overview(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<PlatformOverview>> {
    let pool = &state.pool;
    let mut o = PlatformOverview::default();
    let mut any = false;
    if let Ok(allowed) = principal.require_hosts(Permission::HostsRead) {
        any = true;
        o.agents = Some(agents::summary(pool, state.cfg.agent.offline_after_secs, allowed).await?);
    }
    if principal.require_hosts(Permission::MetricsRead).is_ok() {
        any = true;
        o.monitoring = Some(monitoring(&state, &principal).await?);
    }
    if let Ok(allowed) = principal.require_hosts(Permission::SecurityEventsRead) {
        any = true;
        o.incidents = Some(repo::incidents(pool, allowed).await?);
    }
    if let Ok(allowed) = principal.require_hosts(Permission::VulnerabilitiesRead) {
        any = true;
        o.vulnerabilities = Some(vulns::summary(pool, allowed).await?);
    }
    // Not about the hosts of a user, so not for users limited to some.
    if principal.require(Permission::ReportsRead).is_ok() {
        any = true;
        o.frameworks = Some(frameworks::counts(&state).await?);
        o.risks = Some(repo::risks(pool).await?);
    }
    if let Some(filter) = policies::waiting_filter(&principal) {
        any = true;
        let one = PageRequest {
            limit: 1,
            offset: 0,
        };
        o.approvals = Some(decisions::waiting(pool, filter, one).await?.total);
    }
    if let Ok(allowed) = principal.require_hosts(Permission::PatchesRead) {
        any = true;
        let now = OffsetDateTime::now_utc();
        o.windows = Some(patches::next_windows(pool, allowed, now, WINDOWS).await?);
    }
    if !any {
        return Err(ApiError::Forbidden(Permission::HostsRead.to_string()));
    }
    Ok(Json(o))
}
