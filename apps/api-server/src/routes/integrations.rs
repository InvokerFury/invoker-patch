//! Optional integrations (Zabbix, Wazuh). They only read
//! from the external system and add context to hosts.
//!
//! Credentials are write-only, sealed with the master key and returned only
//! as a masked hint. Reading needs `settings.read`; configuring, testing,
//! syncing and linking need `integrations.write`. A host's external context
//! needs `hosts.read`. Every change is audited without the credential.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::PageRequest;
use invoker_database::repo::channels::SecretChange;
use invoker_database::repo::{agents, integrations as repo};
use invoker_database::scope;
use invoker_integrations::IntegrationSettings;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Same context as the worker (`integration:<id>`).
fn context(id: Uuid) -> String {
    format!("integration:{id}")
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct IntegrationBody {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `{"kind": "zabbix", "url": "https://zabbix.example.com", "min_severity": 2,
    /// "host_group_ids": [], "poll_interval_secs": 300, "ca_pem": null}`.
    #[schema(value_type = Object)]
    pub settings: serde_json::Value,
    /// Zabbix: the API token. Wazuh: `{"api_password": "...", "indexer_password": "..."}`.
    /// Write-only. On update, leave out to keep it.
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub clear_secret: bool,
}

fn yes() -> bool {
    true
}

fn parse(body: &IntegrationBody) -> ApiResult<(String, IntegrationSettings)> {
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::Validation("name must be 1-100 characters".into()));
    }
    let settings: IntegrationSettings = serde_json::from_value(body.settings.clone())
        .map_err(|e| ApiError::Validation(format!("invalid integration settings: {e}")))?;
    Ok((name, settings))
}

fn check_secret(secret: &str) -> ApiResult<()> {
    if secret.len() > 4096 || secret.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::Validation("the credential is not valid".into()));
    }
    Ok(())
}

fn seal(state: &AppState, id: Uuid, secret: &str) -> ApiResult<(String, String)> {
    if !state.secrets.is_enabled() {
        return Err(ApiError::Validation(
            "credentials cannot be stored: the server has no secrets master key".into(),
        ));
    }
    let sealed = state
        .secrets
        .seal(&context(id), secret)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("sealing a credential: {e}")))?;
    Ok((sealed, invoker_secrets::mask(secret)))
}

#[utoipa::path(get, path = "/api/v1/integrations", tag = "integrations",
    responses((status = 200, body = Vec<repo::Integration>)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<repo::Integration>>> {
    principal.require(Permission::SettingsRead)?;
    Ok(Json(repo::list(&state.pool).await?))
}

#[utoipa::path(get, path = "/api/v1/integrations/{id}", tag = "integrations",
    responses((status = 200, body = repo::Integration), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<repo::Integration>> {
    principal.require(Permission::SettingsRead)?;
    Ok(Json(repo::get(&state.pool, id).await?))
}

#[utoipa::path(post, path = "/api/v1/integrations", tag = "integrations",
    request_body = IntegrationBody,
    responses((status = 201, body = repo::Integration), (status = 409), (status = 422)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<IntegrationBody>,
) -> ApiResult<(StatusCode, Json<repo::Integration>)> {
    principal.require(Permission::IntegrationsWrite)?;
    let (name, settings) = parse(&body)?;
    let secret = body.secret.as_deref().filter(|s| !s.is_empty());
    if let Some(s) = secret {
        check_secret(s)?;
    }
    settings
        .validate(secret, secret.is_some())
        .map_err(ApiError::Validation)?;
    let id = Uuid::new_v4();
    let (sealed, hint) = match secret {
        Some(s) => {
            let (a, b) = seal(&state, id, s)?;
            (Some(a), Some(b))
        }
        None => (None, None),
    };
    let mut tx = state.pool.begin().await?;
    repo::create(
        &mut tx,
        &repo::NewIntegration {
            id,
            kind: settings.kind(),
            name: &name,
            enabled: body.enabled,
            settings: settings.to_stored(),
            sealed_secret: sealed,
            secret_hint: hint,
            created_by: Some(principal.user.id),
        },
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("integration.create")
            .target("integration", id.to_string())
            .details(serde_json::json!({
                "name": name, "kind": settings.kind(), "credential_set": secret.is_some()
            })),
    )
    .await?;
    let i = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(i)))
}

#[utoipa::path(put, path = "/api/v1/integrations/{id}", tag = "integrations",
    request_body = IntegrationBody,
    responses((status = 200, body = repo::Integration), (status = 404), (status = 422)))]
pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<IntegrationBody>,
) -> ApiResult<Json<repo::Integration>> {
    principal.require(Permission::IntegrationsWrite)?;
    let (name, settings) = parse(&body)?;
    let mut tx = state.pool.begin().await?;
    let current = repo::get(&mut *tx, id).await?;
    if current.kind != settings.kind() {
        return Err(ApiError::Validation(
            "an integration's kind cannot be changed; create a new one".into(),
        ));
    }
    let secret = body.secret.as_deref().filter(|s| !s.is_empty());
    if secret.is_some() && body.clear_secret {
        return Err(ApiError::Validation(
            "give a new credential or clear it, not both".into(),
        ));
    }
    let change = match secret {
        Some(s) => {
            check_secret(s)?;
            let (sealed, hint) = seal(&state, id, s)?;
            SecretChange::Set { sealed, hint }
        }
        None if body.clear_secret => SecretChange::Clear,
        None => SecretChange::Keep,
    };
    let has_secret = match change {
        SecretChange::Keep => current.has_secret,
        SecretChange::Clear => false,
        SecretChange::Set { .. } => true,
    };
    settings
        .validate(secret, has_secret)
        .map_err(ApiError::Validation)?;
    repo::update(
        &mut tx,
        id,
        &name,
        body.enabled,
        &settings.to_stored(),
        &change,
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("integration.update")
            .target("integration", id.to_string())
            .details(serde_json::json!({
                "name": name,
                "enabled": body.enabled,
                "credential": match change {
                    SecretChange::Keep => "kept",
                    SecretChange::Clear => "cleared",
                    SecretChange::Set { .. } => "replaced",
                },
            })),
    )
    .await?;
    let i = repo::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(i))
}

#[utoipa::path(delete, path = "/api/v1/integrations/{id}", tag = "integrations",
    responses((status = 204), (status = 404)))]
pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::IntegrationsWrite)?;
    let mut tx = state.pool.begin().await?;
    let i = repo::get(&mut *tx, id).await?;
    repo::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("integration.delete")
            .target("integration", id.to_string())
            .details(serde_json::json!({ "name": i.name, "kind": i.kind })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TestResult {
    pub ok: bool,
    /// Server version, when the system reports one.
    pub version: Option<String>,
    pub hosts: usize,
    pub events: usize,
    /// Why the test failed (never contains the credential).
    pub error: Option<String>,
}

/// Poll the stored configuration once without saving anything.
#[utoipa::path(post, path = "/api/v1/integrations/{id}/test", tag = "integrations",
    responses((status = 200, body = TestResult), (status = 404)))]
pub async fn test(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TestResult>> {
    principal.require(Permission::IntegrationsWrite)?;
    let stored = repo::secret(&state.pool, id).await?;
    let settings: IntegrationSettings = serde_json::from_value(stored.settings)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("stored integration settings: {e}")))?;
    let secret = match &stored.secret {
        Some(sealed) => Some(state.secrets.open(&context(id), sealed).map_err(|e| {
            ApiError::Validation(format!("the stored credential cannot be decrypted: {e}"))
        })?),
        None => None,
    };
    let fail = |e: String| TestResult {
        ok: false,
        version: None,
        hosts: 0,
        events: 0,
        error: Some(e),
    };
    let reach = scope::reach(
        principal.user.tenant_id,
        state.cfg.customers.private_destinations,
    );
    let client = match invoker_integrations::http::Client::new(
        settings.ca_pem(),
        Duration::from_secs(30),
        reach,
    ) {
        Ok(c) => c,
        Err(e) => return Ok(Json(fail(e))),
    };
    let version = match (&settings, secret.as_deref()) {
        (IntegrationSettings::Zabbix(z), _) => {
            invoker_integrations::zabbix::version(&client, z).await.ok()
        }
        (IntegrationSettings::Wazuh(w), Some(sec)) => {
            invoker_integrations::wazuh::version(&client, w, sec)
                .await
                .ok()
        }
        (IntegrationSettings::Wazuh(_), None) => None,
    };
    let result =
        match invoker_integrations::poll(&client, &settings, secret.as_deref(), &stored.cursor)
            .await
        {
            Ok(snap) => TestResult {
                ok: true,
                version,
                hosts: snap.hosts.len(),
                events: snap.events.len(),
                error: None,
            },
            Err(e) => TestResult {
                version,
                ..fail(e.to_string())
            },
        };
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("integration.test")
            .target("integration", id.to_string())
            .details(serde_json::json!({ "ok": result.ok })),
    )
    .await?;
    Ok(Json(result))
}

/// Poll as soon as the worker is free.
#[utoipa::path(post, path = "/api/v1/integrations/{id}/sync", tag = "integrations",
    responses((status = 204), (status = 404), (status = 409)))]
pub async fn sync(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::IntegrationsWrite)?;
    let i = repo::get(&state.pool, id).await?;
    if !i.enabled {
        return Err(ApiError::Conflict("the integration is disabled".into()));
    }
    repo::request_run(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct HostQuery {
    /// `all` (default), `linked` or `unlinked`.
    #[serde(default)]
    pub link: Option<String>,
    pub q: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/integrations/{id}/hosts", tag = "integrations",
    params(HostQuery, PageRequest),
    responses((status = 200, body = invoker_database::Page<repo::IntegrationHost>), (status = 404)))]
pub async fn hosts(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Query(q): Query<HostQuery>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<invoker_database::Page<repo::IntegrationHost>>> {
    principal.require(Permission::SettingsRead)?;
    repo::get(&state.pool, id).await?;
    let filter = match q.link.as_deref() {
        None | Some("all") => repo::LinkFilter::All,
        Some("linked") => repo::LinkFilter::Linked,
        Some("unlinked") => repo::LinkFilter::Unlinked,
        Some(_) => {
            return Err(ApiError::Validation(
                "link must be all, linked or unlinked".into(),
            ));
        }
    };
    if q.q.as_ref().is_some_and(|s| s.chars().count() > 100) {
        return Err(ApiError::Validation("q is too long".into()));
    }
    Ok(Json(
        repo::hosts(&state.pool, id, filter, q.q.as_deref(), page).await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum LinkBody {
    /// Link to this agent.
    Agent { agent_id: Uuid },
    /// Not one of our hosts: never link it automatically.
    Exclude,
    /// Let automatic correlation decide again.
    Automatic,
}

#[utoipa::path(put, path = "/api/v1/integrations/{id}/hosts/{external_id}/link", tag = "integrations",
    request_body = LinkBody,
    responses((status = 204), (status = 404), (status = 422)))]
pub async fn set_link(
    State(state): State<AppState>,
    principal: Principal,
    Path((id, external_id)): Path<(Uuid, String)>,
    Json(body): Json<LinkBody>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::IntegrationsWrite)?;
    if external_id.is_empty() || external_id.len() > 64 {
        return Err(ApiError::NotFound);
    }
    let decision = match body {
        LinkBody::Agent { agent_id } => {
            let host = agents::get(&state.pool, agent_id, state.cfg.agent.offline_after_secs)
                .await
                .map_err(|e| match e {
                    invoker_database::DbError::NotFound => {
                        ApiError::Validation("unknown host".into())
                    }
                    e => e.into(),
                })?;
            if host.host.status != "active" {
                return Err(ApiError::Validation("the host's agent is revoked".into()));
            }
            repo::LinkDecision::Agent(agent_id)
        }
        LinkBody::Exclude => repo::LinkDecision::Exclude,
        LinkBody::Automatic => repo::LinkDecision::Automatic,
    };
    let mut tx = state.pool.begin().await?;
    repo::get(&mut *tx, id).await?;
    repo::set_link(&mut tx, id, &external_id, decision).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("integration.link")
            .target("integration", id.to_string())
            .details(serde_json::json!({
                "external_id": external_id,
                "decision": match decision {
                    repo::LinkDecision::Agent(a) => a.to_string(),
                    repo::LinkDecision::Exclude => "excluded".into(),
                    repo::LinkDecision::Automatic => "automatic".into(),
                },
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ExternalContext {
    pub links: Vec<repo::HostLink>,
    /// Open events first, then the most recent resolved ones (up to 100).
    pub events: Vec<repo::Event>,
}

#[utoipa::path(get, path = "/api/v1/hosts/{id}/external-context", tag = "integrations",
    responses((status = 200, body = ExternalContext), (status = 404)))]
pub async fn host_context(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ExternalContext>> {
    principal.require_host(Permission::HostsRead, id)?;
    agents::get(&state.pool, id, state.cfg.agent.offline_after_secs).await?;
    let (links, events) = repo::host_context(&state.pool, id, 100).await?;
    Ok(Json(ExternalContext { links, events }))
}
