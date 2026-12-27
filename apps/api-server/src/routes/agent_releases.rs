//! Signed agent releases: upload, list, withdraw, roll out.
//!
//! Releases are signed offline with an operator-held Ed25519 key
//! (`invoker-api agent-release sign`). The server accepts a release only if
//! the signature verifies with one of `agent.release_keys`; agents verify it
//! again with the keys in their own configuration, so a server compromise
//! cannot install an unsigned binary. All changes need `agents.update` and
//! are audited.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine;
use invoker_agent_protocol::release::{self, SignedRelease};
use invoker_audit::AuditEvent;
use invoker_database::repo::agent_releases::{self, Release, Rollout};
use invoker_database::scope;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::Duration;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadBody {
    /// Output of `invoker-api agent-release sign`.
    #[schema(value_type = Object)]
    pub release: SignedRelease,
    /// The agent binary, base64.
    pub binary_base64: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RolloutBody {
    /// Hosts to update. Omit for every active host on an older version.
    #[serde(default)]
    pub agent_ids: Option<Vec<Uuid>>,
    /// How long the job may wait for an offline agent (1-168 h, default 24).
    #[serde(default)]
    pub valid_hours: Option<i64>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Withdrawn {
    pub cancelled_jobs: u64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ReleaseKeys {
    /// Key ids accepted for uploads (`agent.release_keys`).
    pub key_ids: Vec<String>,
}

fn trusted_keys(state: &AppState) -> ApiResult<Vec<release::VerifyingKey>> {
    state
        .cfg
        .agent
        .release_keys
        .iter()
        .map(|k| {
            release::parse_key(k)
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("agent.release_keys: {e}")))
        })
        .collect()
}

#[utoipa::path(get, path = "/api/v1/agent-releases", tag = "agents",
    responses((status = 200, body = Vec<Release>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<Release>>> {
    principal.require(Permission::HostsRead)?;
    Ok(Json(agent_releases::list(&state.pool).await?))
}

/// Which release keys the server accepts (ids only).
#[utoipa::path(get, path = "/api/v1/agent-releases/keys", tag = "agents",
    responses((status = 200, body = ReleaseKeys)))]
pub async fn keys(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<ReleaseKeys>> {
    principal.require(Permission::HostsRead)?;
    Ok(Json(ReleaseKeys {
        key_ids: trusted_keys(&state)?.iter().map(release::key_id).collect(),
    }))
}

/// Upload a signed release. Refused unless its signature verifies with a
/// configured release key and the binary matches the signed hash and size.
#[utoipa::path(post, path = "/api/v1/agent-releases", tag = "agents", request_body = UploadBody,
    responses((status = 201, body = Release), (status = 409), (status = 413), (status = 422)))]
pub async fn upload(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<UploadBody>,
) -> ApiResult<(StatusCode, Json<Release>)> {
    principal.require_platform(Permission::AgentsUpdate)?;
    let keys = trusted_keys(&state)?;
    if keys.is_empty() {
        return Err(ApiError::validation(
            "no release keys configured (agent.release_keys); uploads are disabled",
        ));
    }
    let manifest = body
        .release
        .verify(&keys)
        .map_err(|e| ApiError::validation(e.to_string()))?
        .clone();
    if body.binary_base64.len() as u64 > release::MAX_BINARY_BYTES / 3 * 4 + 8 {
        return Err(ApiError::validation("binary too large"));
    }
    let binary = base64::engine::general_purpose::STANDARD
        .decode(body.binary_base64.trim())
        .map_err(|_| ApiError::validation("binary_base64 is not base64"))?;
    manifest
        .check_binary(&binary)
        .map_err(|e| ApiError::validation(e.to_string()))?;
    let mut tx = state.pool.begin().await?;
    let id =
        agent_releases::insert(&mut tx, &body.release, &binary, Some(principal.user.id)).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agent_release.upload")
            .target("agent_release", id.to_string())
            .details(serde_json::json!({
                "version": manifest.version,
                "target": manifest.target,
                "sha256": manifest.sha256,
                "size": manifest.size,
                "key_id": body.release.key_id,
            })),
    )
    .await?;
    let rel = agent_releases::get(&mut *tx, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(rel)))
}

/// Stop offering a release. Queued update jobs for it are cancelled; an
/// agent that already downloaded it still verifies and may install it.
#[utoipa::path(post, path = "/api/v1/agent-releases/{id}/withdraw", tag = "agents",
    responses((status = 200, body = Withdrawn), (status = 404)))]
pub async fn withdraw(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Withdrawn>> {
    principal.require_platform(Permission::AgentsUpdate)?;
    // Queued updates of all customers are cancelled.
    let mut tx = scope::platform(state.pool.begin()).await?;
    let cancelled = agent_releases::withdraw(&mut tx, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agent_release.withdraw")
            .target("agent_release", id.to_string())
            .details(serde_json::json!({ "cancelled_jobs": cancelled })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Withdrawn {
        cancelled_jobs: cancelled,
    }))
}

/// Queue update jobs. Hosts on another architecture, on the same or a newer
/// version, or with an update already in progress are skipped and counted.
#[utoipa::path(post, path = "/api/v1/agent-releases/{id}/rollout", tag = "agents",
    request_body = RolloutBody,
    responses((status = 200, body = Rollout), (status = 404), (status = 422)))]
pub async fn rollout(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<RolloutBody>,
) -> ApiResult<Json<Rollout>> {
    principal.require(Permission::AgentsUpdate)?;
    let hours = body.valid_hours.unwrap_or(24);
    if !(1..=168).contains(&hours) {
        return Err(ApiError::validation("valid_hours must be 1-168"));
    }
    if let Some(ids) = &body.agent_ids
        && (ids.is_empty() || ids.len() > 10_000)
    {
        return Err(ApiError::validation("agent_ids must list 1-10000 hosts"));
    }
    let mut tx = state.pool.begin().await?;
    let signed = agent_releases::signed(&mut *tx, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Keys may have been rotated out since the upload.
    signed
        .verify(&trusted_keys(&state)?)
        .map_err(|e| ApiError::validation(format!("release no longer verifies: {e}")))?;
    let out = agent_releases::rollout(
        &mut tx,
        id,
        &signed,
        body.agent_ids.as_deref(),
        Duration::hours(hours),
        (principal.user.id, &principal.user.username),
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("agent_release.rollout")
            .target("agent_release", id.to_string())
            .details(serde_json::json!({
                "version": signed.manifest.version,
                "queued": out.queued.len(),
                "up_to_date": out.up_to_date,
                "other_target": out.other_target,
                "busy": out.busy,
                "unknown_version": out.unknown_version,
                "not_active": out.not_active,
                "valid_hours": hours,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}
