//! Network devices that the server reads over SNMP. Reading needs
//! `metrics.read`, changing `hosts.write`. They belong to no host, so users
//! limited to host groups do not see them. The community and passwords are
//! write-only and sealed with the master key.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::network_devices::{
    self as repo, DeviceInput, MAX_DEVICES, NetworkDevice, NetworkPort, PortTraffic,
};
use invoker_rbac::Permission;
use invoker_snmp::{Access, MAX_PORTS, Secret, secret_context};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Shortest time between two readings that people ask for.
const PAUSE_SECS: i64 = 15;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkDeviceBody {
    pub name: String,
    #[schema(value_type = invoker_snmp::Access)]
    pub access: Access,
    /// Needed for a new device and after a change of `access`. Omitted, the
    /// stored one stays. It is never shown again.
    #[schema(value_type = Option<invoker_snmp::Secret>)]
    pub secret: Option<Secret>,
    /// Of its alerts: `low`, `medium`, `high` or `critical`.
    #[serde(default = "high")]
    pub severity: String,
    /// 60 to 3600.
    #[serde(default = "five_minutes")]
    pub interval_secs: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn high() -> String {
    "high".into()
}

fn five_minutes() -> i32 {
    300
}

fn yes() -> bool {
    true
}

fn seal(state: &AppState, id: Uuid, access: &Access, secret: &Secret) -> ApiResult<String> {
    secret
        .check(&access.login)
        .map_err(|e| ApiError::validation(format!("secret: {e}")))?;
    if !state.secrets.is_enabled() {
        return Err(ApiError::validation(
            "logins cannot be stored: the server has no secrets master key",
        ));
    }
    let plain = serde_json::to_string(secret).map_err(|e| ApiError::Internal(e.into()))?;
    state
        .secrets
        .seal(&secret_context(id), &plain)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("sealing a login: {e}")))
}

fn event(action: &'static str, d: &NetworkDevice) -> AuditEvent {
    event_with(action, d, serde_json::json!({}))
}

fn event_with(action: &'static str, d: &NetworkDevice, more: serde_json::Value) -> AuditEvent {
    let mut details = serde_json::json!({
        "name": d.name, "access": d.access, "severity": d.severity,
        "interval_secs": d.interval_secs, "enabled": d.enabled,
    });
    if let (Some(d), serde_json::Value::Object(more)) = (details.as_object_mut(), more) {
        d.extend(more);
    }
    AuditEvent::new(action)
        .target("network_device", d.id.to_string())
        .details(details)
}

/// Devices with what they said last, problems first.
#[utoipa::path(get, path = "/api/v1/aiops/network-devices", tag = "aiops",
    responses((status = 200, body = [NetworkDevice]), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<NetworkDevice>>> {
    principal.require(Permission::MetricsRead)?;
    Ok(Json(repo::list(&state.pool).await?))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NetworkDeviceDetail {
    pub device: NetworkDevice,
    pub ports: Vec<NetworkPort>,
}

/// One device with its ports.
#[utoipa::path(get, path = "/api/v1/aiops/network-devices/{id}", tag = "aiops",
    responses((status = 200, body = NetworkDeviceDetail), (status = 403), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<NetworkDeviceDetail>> {
    principal.require(Permission::MetricsRead)?;
    Ok(Json(NetworkDeviceDetail {
        device: repo::get(&state.pool, id).await?,
        ports: repo::ports(&state.pool, id).await?,
    }))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Option<Uuid>,
    b: NetworkDeviceBody,
) -> ApiResult<NetworkDevice> {
    principal.require(Permission::HostsWrite)?;
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "the name must have 1 to 100 printable characters",
        ));
    }
    let access = b
        .access
        .parse()
        .map_err(|e| ApiError::validation(format!("access: {e}")))?;
    if !["low", "medium", "high", "critical"].contains(&b.severity.as_str()) {
        return Err(ApiError::validation(
            "severity must be low, medium, high or critical",
        ));
    }
    if !(60..=3600).contains(&b.interval_secs) {
        return Err(ApiError::validation(
            "interval_secs must be between 60 and 3600",
        ));
    }
    let new_id = id.unwrap_or_else(Uuid::new_v4);
    let mut new = DeviceInput {
        name,
        access: serde_json::to_value(&access).map_err(|e| ApiError::Internal(e.into()))?,
        secret: None,
        severity: &b.severity,
        interval_secs: b.interval_secs,
        enabled: b.enabled,
    };
    let mut tx = state.pool.begin().await?;
    let before = match id {
        Some(id) => Some(repo::lock(&mut tx, id).await?),
        None if repo::count(&mut tx).await? >= MAX_DEVICES => {
            return Err(ApiError::Conflict(format!(
                "there are already {MAX_DEVICES} network devices, which is the limit"
            )));
        }
        None => None,
    };
    new.secret = match (&b.secret, &before) {
        (Some(s), _) => Some(seal(&state, new_id, &access, s)?),
        (None, None) => {
            return Err(ApiError::validation(
                "a new device needs its community or passwords",
            ));
        }
        // Otherwise someone who may not know the login could have it sent to
        // an address of their own.
        (None, Some(old)) if old.access.0 != new.access => {
            return Err(ApiError::validation(
                "enter the community or passwords again: the address or login changed",
            ));
        }
        (None, Some(_)) => None,
    };
    let user = &principal.user.username;
    let action = if before.is_some() {
        repo::update(&mut tx, new_id, &new, user).await?;
        "network_device.update"
    } else {
        repo::insert(&mut tx, new_id, &new, user).await?;
        "network_device.create"
    };
    let d = repo::lock(&mut tx, new_id).await?;
    let secret = if new.secret.is_some() {
        "set"
    } else {
        "unchanged"
    };
    let e = event_with(action, &d, serde_json::json!({ "secret": secret }));
    invoker_audit::record(&mut *tx, &principal.actor(), &e).await?;
    tx.commit().await?;
    Ok(d)
}

/// Add a device. The worker reads it within seconds.
#[utoipa::path(post, path = "/api/v1/aiops/network-devices", tag = "aiops", request_body = NetworkDeviceBody,
    responses((status = 201, body = NetworkDevice), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<NetworkDeviceBody>,
) -> ApiResult<(StatusCode, Json<NetworkDevice>)> {
    let d = save(state, principal, None, body).await?;
    Ok((StatusCode::CREATED, Json(d)))
}

/// Replace the settings of a device. Its ports and their history stay.
#[utoipa::path(put, path = "/api/v1/aiops/network-devices/{id}", tag = "aiops", request_body = NetworkDeviceBody,
    responses((status = 200, body = NetworkDevice), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<NetworkDeviceBody>,
) -> ApiResult<Json<NetworkDevice>> {
    Ok(Json(save(state, principal, Some(id), body).await?))
}

/// Delete a device with its history. Its open alerts end.
#[utoipa::path(delete, path = "/api/v1/aiops/network-devices/{id}", tag = "aiops",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let d = repo::lock(&mut tx, id).await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &event("network_device.delete", &d),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Read a device now instead of at its next time.
#[utoipa::path(post, path = "/api/v1/aiops/network-devices/{id}/run", tag = "aiops",
    responses((status = 202), (status = 403), (status = 404), (status = 409)))]
pub async fn run(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let d = repo::lock(&mut tx, id).await?;
    if !repo::request_run(&mut tx, id, PAUSE_SECS).await? {
        return Err(ApiError::Conflict(if d.enabled {
            "the device was read a moment ago".into()
        } else {
            "the device is off".into()
        }));
    }
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchBody {
    /// Ids of ports of this device. Others stay as they are.
    pub ports: Vec<i64>,
    pub watched: bool,
}

/// Raise alerts for problems of ports, or stop that.
#[utoipa::path(put, path = "/api/v1/aiops/network-devices/{id}/ports", tag = "aiops", request_body = WatchBody,
    responses((status = 204), (status = 403), (status = 404), (status = 422)))]
pub async fn watch(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<WatchBody>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    // Ports that are gone can still be watched, so there may be a few more.
    if body.ports.is_empty() || body.ports.len() > 2 * MAX_PORTS {
        return Err(ApiError::validation(format!(
            "ports must have 1 to {} entries",
            2 * MAX_PORTS
        )));
    }
    let mut tx = state.pool.begin().await?;
    let d = repo::lock(&mut tx, id).await?;
    let changed = repo::watch(&mut tx, id, &body.ports, body.watched).await?;
    if !changed.is_empty() {
        let more = serde_json::json!({ "watched": body.watched, "ports": changed });
        let e = event_with("network_device.watch", &d, more);
        invoker_audit::record(&mut *tx, &principal.actor(), &e).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct TrafficQuery {
    /// Id of a port of this device. Needed.
    pub port: Option<i64>,
    /// 1 to 90 days, 1 when omitted.
    pub days: Option<i32>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PortHistory {
    /// 10 for one day, then 60, and 360 for more than a week. At least 60
    /// for a device that is read less often than every 5 minutes.
    pub step_minutes: i32,
    pub points: Vec<PortTraffic>,
}

/// What went through a port over time.
#[utoipa::path(get, path = "/api/v1/aiops/network-devices/{id}/traffic", tag = "aiops", params(TrafficQuery),
    responses((status = 200, body = PortHistory), (status = 403), (status = 404), (status = 422)))]
pub async fn traffic(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<PortHistory>> {
    principal.require(Permission::MetricsRead)?;
    let port = q
        .port
        .ok_or_else(|| ApiError::validation("port must be the id of a port"))?;
    let days = q.days.unwrap_or(1);
    let often = repo::get(&state.pool, id).await?.interval_secs <= 300;
    let (minutes, step) = match days {
        1 if often => (10, 10),
        1 => (60, 60),
        2..=7 => (60, 60),
        8..=90 => (60, 360),
        _ => return Err(ApiError::validation("days must be between 1 and 90")),
    };
    Ok(Json(PortHistory {
        step_minutes: step,
        points: repo::traffic(&state.pool, id, port, days, minutes, step).await?,
    }))
}
