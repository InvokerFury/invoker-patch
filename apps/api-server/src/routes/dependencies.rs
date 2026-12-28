//! Alert dependencies: what is reached through a host, website, port or
//! network device. While that is down, messages that the things behind it
//! are down wait.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::DbError;
use invoker_database::repo::dependencies::{self as repo, Dependency, Input};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::maintenance::unique;
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Hosts, groups, checks and devices each that a dependency can have.
const MAX_NAMED: usize = 500;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrontKind {
    Host,
    /// A website or port.
    Check,
    /// A network device.
    Device,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FrontBody {
    pub kind: FrontKind,
    pub id: Uuid,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DependencyBody {
    /// What the others are reached through. It has one dependency at most.
    pub front: FrontBody,
    #[serde(default)]
    pub agent_ids: Vec<Uuid>,
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
    /// Websites and ports.
    #[serde(default)]
    pub check_ids: Vec<Uuid>,
    /// Network devices.
    #[serde(default)]
    pub device_ids: Vec<Uuid>,
}

/// Save it, unless something would be behind itself, and write the audit
/// record.
async fn store(
    principal: &Principal,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    id: Option<Uuid>,
    b: &DependencyBody,
) -> ApiResult<Json<Dependency>> {
    let bad = |m: String| Err(ApiError::validation(m));
    let lists = [&b.agent_ids, &b.group_ids, &b.check_ids, &b.device_ids];
    if lists.iter().any(|l| l.len() > MAX_NAMED) {
        return bad(format!("at most {MAX_NAMED} of each kind"));
    }
    if lists.iter().all(|l| l.is_empty()) {
        return bad("choose at least one thing that is behind it".into());
    }
    let mut i = Input {
        agent_ids: unique(&b.agent_ids),
        group_ids: unique(&b.group_ids),
        check_ids: unique(&b.check_ids),
        device_ids: unique(&b.device_ids),
        ..Input::default()
    };
    match b.front.kind {
        FrontKind::Host => i.front_agent_id = Some(b.front.id),
        FrontKind::Check => i.front_check_id = Some(b.front.id),
        FrontKind::Device => i.front_device_id = Some(b.front.id),
    }
    let Some(name) = repo::front_name(&mut tx, &i).await? else {
        return bad("the host, website, port or network device in front does not exist".into());
    };
    if let Some(what) = repo::unknown(&mut tx, &i).await? {
        return bad(format!("a {what} of the dependency does not exist"));
    }
    if i.agent_ids.contains(&b.front.id)
        || i.check_ids.contains(&b.front.id)
        || i.device_ids.contains(&b.front.id)
    {
        return bad(format!("{name} cannot be behind itself"));
    }
    let new = id.is_none();
    let id = repo::save(&mut tx, id, &i).await.map_err(|e| match e {
        DbError::Conflict(_) => ApiError::Conflict(format!(
            "there is a dependency on {name} already; change that one"
        )),
        e => e.into(),
    })?;
    if repo::in_circle(&mut tx, id).await? {
        return bad(format!(
            "{name} would be behind itself, by way of another dependency"
        ));
    }
    let event = AuditEvent::new(if new {
        "alert_dependency.create"
    } else {
        "alert_dependency.update"
    })
    .target("alert_dependency", id.to_string())
    .details(serde_json::json!({
        "front": { "kind": b.front.kind, "id": b.front.id, "name": name }, "agent_ids": i.agent_ids,
        "group_ids": i.group_ids, "check_ids": i.check_ids, "device_ids": i.device_ids }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    let d = repo::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(d))
}

/// All dependencies, by the name of what is in front.
#[utoipa::path(get, path = "/api/v1/alert-dependencies", tag = "notifications",
    responses((status = 200, body = Vec<Dependency>), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Dependency>>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(repo::list(&state.pool).await?))
}

/// Say what is reached through a host, website, port or network device.
#[utoipa::path(post, path = "/api/v1/alert-dependencies", tag = "notifications", request_body = DependencyBody,
    responses((status = 201, body = Dependency), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<DependencyBody>,
) -> ApiResult<(StatusCode, Json<Dependency>)> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    if repo::count(&mut tx).await? >= repo::MAX {
        return Err(ApiError::Conflict(format!(
            "there are {} dependencies already; delete some first",
            repo::MAX
        )));
    }
    let d = store(&principal, tx, None, &body).await?;
    Ok((StatusCode::CREATED, d))
}

#[utoipa::path(put, path = "/api/v1/alert-dependencies/{id}", tag = "notifications", request_body = DependencyBody,
    responses((status = 200, body = Dependency), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<DependencyBody>,
) -> ApiResult<Json<Dependency>> {
    principal.require(Permission::NotificationsWrite)?;
    let tx = state.pool.begin().await?;
    store(&principal, tx, Some(id), &body).await
}

/// Messages that wait because of it are sent within a minute, if the problem
/// is still there.
#[utoipa::path(delete, path = "/api/v1/alert-dependencies/{id}", tag = "notifications",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    let front = repo::get(&mut tx, id).await?.front.0;
    repo::delete(&mut tx, id).await?;
    let event = AuditEvent::new("alert_dependency.delete")
        .target("alert_dependency", id.to_string())
        .details(serde_json::json!({ "front": front.name }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
