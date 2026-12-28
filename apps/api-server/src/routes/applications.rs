//! Applications: hosts, websites and domains that belong together. Reading
//! needs `metrics.read`, changing them `hosts.write`, like host groups. They
//! only sort what is shown, and give nobody access to a host. Users limited
//! to host groups see none of them, because they name hosts.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::applications::{self as repo, Application, Input};
use invoker_rbac::Permission;
use serde::Deserialize;
use uuid::Uuid;

use super::frameworks::text;
use super::maintenance::unique;
use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Hosts, and checks, that an application can have.
const MAX_NAMED: usize = 500;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplicationBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub agent_ids: Vec<Uuid>,
    /// Websites, ports, certificates and domains.
    #[serde(default)]
    pub check_ids: Vec<Uuid>,
}

async fn checked(conn: &mut sqlx::PgConnection, b: &ApplicationBody) -> ApiResult<Input> {
    let bad = |m: String| Err(ApiError::validation(m));
    if b.agent_ids.len() > MAX_NAMED || b.check_ids.len() > MAX_NAMED {
        return bad(format!(
            "at most {MAX_NAMED} hosts and {MAX_NAMED} checks per application"
        ));
    }
    let i = Input {
        name: text(&b.name, "the name", 1, 100)?,
        description: text(&b.description, "the description", 0, 1000)?,
        agent_ids: unique(&b.agent_ids),
        check_ids: unique(&b.check_ids),
    };
    if i.agent_ids.is_empty() && i.check_ids.is_empty() {
        return bad("choose at least one host, website or domain".into());
    }
    if let Some(what) = repo::unknown(conn, &i).await? {
        return bad(format!("a {what} of the application does not exist"));
    }
    Ok(i)
}

async fn done(
    state: &AppState,
    principal: &Principal,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    action: &'static str,
    id: Uuid,
    i: &Input,
) -> ApiResult<Json<Application>> {
    let event = AuditEvent::new(action)
        .target("application", id.to_string())
        .details(serde_json::json!({
            "name": i.name, "agent_ids": i.agent_ids, "check_ids": i.check_ids }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    let a = repo::get(&mut tx, id, state.cfg.agent.offline_after_secs).await?;
    tx.commit().await?;
    Ok(Json(a))
}

/// All applications by name, with how their parts are now.
#[utoipa::path(get, path = "/api/v1/applications", tag = "aiops",
    responses((status = 200, body = Vec<Application>), (status = 403)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Application>>> {
    principal.require(Permission::MetricsRead)?;
    Ok(Json(
        repo::list(&state.pool, state.cfg.agent.offline_after_secs).await?,
    ))
}

/// A host or check can belong to several applications.
#[utoipa::path(post, path = "/api/v1/applications", tag = "aiops", request_body = ApplicationBody,
    responses((status = 201, body = Application), (status = 403), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ApplicationBody>,
) -> ApiResult<(StatusCode, Json<Application>)> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let input = checked(&mut tx, &body).await?;
    if repo::count(&mut tx).await? >= repo::MAX {
        return Err(ApiError::Conflict(format!(
            "there are {} applications already; delete some first",
            repo::MAX
        )));
    }
    let id = repo::save(&mut tx, None, &input).await?;
    let a = done(&state, &principal, tx, "application.create", id, &input).await?;
    Ok((StatusCode::CREATED, a))
}

#[utoipa::path(put, path = "/api/v1/applications/{id}", tag = "aiops", request_body = ApplicationBody,
    responses((status = 200, body = Application), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ApplicationBody>,
) -> ApiResult<Json<Application>> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let mut input = checked(&mut tx, &body).await?;
    input.agent_ids.extend(repo::revoked(&mut tx, id).await?);
    repo::save(&mut tx, Some(id), &input).await?;
    done(&state, &principal, tx, "application.update", id, &input).await
}

/// Its hosts and checks stay.
#[utoipa::path(delete, path = "/api/v1/applications/{id}", tag = "aiops",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::HostsWrite)?;
    let mut tx = state.pool.begin().await?;
    let name = repo::delete(&mut tx, id).await?;
    let event = AuditEvent::new("application.delete")
        .target("application", id.to_string())
        .details(serde_json::json!({ "name": name }));
    invoker_audit::record(&mut *tx, &principal.actor(), &event).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
