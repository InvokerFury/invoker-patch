//! Limits of the alerts on hosts. Reading needs `notifications.read`,
//! changing them `notifications.write`: a high limit can keep others from
//! hearing of a problem, so every change is audited.

use axum::Json;
use axum::extract::State;
use invoker_audit::AuditEvent;
use invoker_config::AlertLimit;
use invoker_database::repo::alert_limits::{self as repo, Limits};
use invoker_database::repo::groups;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// One limit that can be set.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LimitSetting {
    /// The name of the setting in `[notifications]` of the configuration.
    pub name: &'static str,
    /// Lowest and highest value. 0 is allowed too, and turns the alert off.
    pub min: f64,
    pub max: f64,
    /// Without decimals.
    pub whole: bool,
    /// The value in the configuration of the server. It applies where
    /// nothing else is set.
    pub default: f64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LimitSet {
    /// Null: for all hosts.
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    #[schema(value_type = std::collections::HashMap<String, f64>)]
    pub limits: Limits,
    pub updater_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AlertLimits {
    pub settings: Vec<LimitSetting>,
    /// False when agents do not send metrics. Then only the alert of silent
    /// hosts works.
    pub measured: bool,
    /// Set for all hosts.
    pub general: Option<LimitSet>,
    /// Set for groups. They win over the general ones. For a host in several
    /// groups, the limit that alerts first applies.
    pub groups: Vec<LimitSet>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LimitsBody {
    /// Leave out for all hosts.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Names of settings and their values; 0 turns an alert off. They
    /// replace what was set before. Without any, nothing is set here.
    #[schema(value_type = std::collections::HashMap<String, f64>)]
    pub limits: Limits,
}

async fn overview(
    state: &AppState,
    conn: &mut PgConnection,
    tenant: Uuid,
) -> ApiResult<AlertLimits> {
    let n = &state.cfg.notifications;
    // The worker uses no lower one than the lowest.
    let used = |l: &AlertLimit| match n.limit(l) {
        0.0 => 0.0,
        v => v.max(l.min),
    };
    let (groups, mut general): (Vec<_>, Vec<_>) = repo::list(conn, tenant)
        .await?
        .into_iter()
        .map(|s| LimitSet {
            group_id: s.group_id,
            group_name: s.group_name,
            limits: s.limits.0,
            updater_name: s.updater_name,
            updated_at: s.updated_at,
        })
        .partition(|s| s.group_id.is_some());
    Ok(AlertLimits {
        settings: state
            .cfg
            .alert_limits()
            .iter()
            .map(|l| LimitSetting {
                name: l.name,
                min: l.min,
                max: l.max,
                whole: l.whole,
                default: used(l),
            })
            .collect(),
        measured: state.cfg.agent.metrics_interval_secs > 0,
        general: general.pop(),
        groups,
    })
}

/// Limits of the alerts on hosts: those of the configuration, and what was
/// set for all hosts and for groups.
#[utoipa::path(get, path = "/api/v1/alert-limits", tag = "notifications",
    responses((status = 200, body = AlertLimits), (status = 403)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<AlertLimits>> {
    principal.require(Permission::NotificationsRead)?;
    let mut c = state.pool.acquire().await?;
    Ok(Json(
        overview(&state, &mut c, principal.user.tenant_id).await?,
    ))
}

/// Set the limits for all hosts or for a group. They apply within a minute.
#[utoipa::path(put, path = "/api/v1/alert-limits", tag = "notifications", request_body = LimitsBody,
    responses((status = 200, body = AlertLimits), (status = 403), (status = 422)))]
pub async fn save(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<LimitsBody>,
) -> ApiResult<Json<AlertLimits>> {
    principal.require(Permission::NotificationsWrite)?;
    let known = state.cfg.alert_limits();
    for (name, v) in &b.limits {
        let Some(l) = known.iter().find(|l| l.name == name) else {
            return Err(ApiError::validation("there is no limit of this name"));
        };
        if !l.allows(*v) {
            return Err(ApiError::validation(l.rule()));
        }
    }
    let tenant = principal.user.tenant_id;
    let mut tx = state.pool.begin().await?;
    let before = repo::lock(&mut tx, tenant, b.group_id).await?;
    let group = match b.group_id {
        None => None,
        Some(id) => {
            if !groups::unknown_groups(&mut tx, &[id]).await?.is_empty() {
                return Err(ApiError::validation("this host group does not exist"));
            }
            Some(groups::get(&mut tx, id).await?.name)
        }
    };
    if before != b.limits {
        repo::save(
            &mut tx,
            tenant,
            b.group_id,
            &b.limits,
            &principal.user.username,
        )
        .await?;
        let event = AuditEvent::new("alert_limits.update")
            .target("alert_limits", b.group_id.unwrap_or(tenant).to_string())
            .details(serde_json::json!({ "group": group, "before": before, "after": b.limits }));
        invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    }
    let all = overview(&state, &mut tx, tenant).await?;
    tx.commit().await?;
    Ok(Json(all))
}
