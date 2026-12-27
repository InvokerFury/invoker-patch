//! Questions to the AI, its providers and its limits.
//!
//! Asking needs `ai.use`; the worker answers with what the person, or their
//! API token, may see. Settings are read with `settings.read` and changed
//! with `ai.write`. Keys are write-only and sealed with the master key.

use std::time::Instant;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use invoker_ai::provider::{self, Error, Kind, Provider, Settings, Stop, Turn};
use invoker_ai::{redact, tools};
use invoker_audit::AuditEvent;
use invoker_database::repo::ai::{
    self as repo, AiProvider, AiQuestion, AiSettings, AiUse, Pause, ProviderInput, Purpose,
    Reservation, SettingsInput, StoredProvider, Subject,
};
use invoker_database::repo::channels::SecretChange;
use invoker_database::repo::{agents, alerts};
use invoker_database::scope;
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

const MAX_PROVIDERS: i64 = 10;
const MAX_QUESTION: usize = 2000;
/// The question of a diagnosis when the person says nothing.
const NOTHING_SAID: &str = "What is wrong with this host?";
/// Questions that a person sees again.
const HISTORY: i64 = 30;
/// A test answers within the time limit of a request to the API.
const TEST_SECS: u16 = 20;
const TEST_TOKENS: u32 = 1024;

fn yes() -> bool {
    true
}

const fn first() -> i32 {
    1
}

// ---------------------------------------------------------------- settings

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingsBody {
    pub enabled: bool,
    /// Tokens for each calendar month (UTC).
    pub monthly_tokens: i64,
    /// Millionths of a US dollar for each calendar month; null for no limit.
    /// With a limit, providers without a price are not asked.
    pub monthly_cost: Option<i64>,
    pub requests_per_minute: i32,
    /// Whether a model may read what runbooks printed, such as lines of a
    /// log. Omit to leave it as it is.
    pub share_output: Option<bool>,
}

#[utoipa::path(get, path = "/api/v1/ai/settings", tag = "ai",
    responses((status = 200, body = AiSettings), (status = 403)))]
pub async fn settings(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<AiSettings>> {
    principal.require(Permission::SettingsRead)?;
    let mut c = state.pool.acquire().await?;
    Ok(Json(
        repo::settings(&mut c, principal.user.tenant_id).await?,
    ))
}

#[utoipa::path(put, path = "/api/v1/ai/settings", tag = "ai", request_body = SettingsBody,
    responses((status = 200, body = AiSettings), (status = 403), (status = 422)))]
pub async fn save_settings(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<SettingsBody>,
) -> ApiResult<Json<AiSettings>> {
    principal.require(Permission::AiWrite)?;
    const MOST: i64 = 1_000_000_000_000;
    if !(0..=MOST).contains(&b.monthly_tokens) {
        return Err(ApiError::validation(
            "monthly_tokens must be 0 to 1000000000000",
        ));
    }
    if b.monthly_cost.is_some_and(|c| !(0..=MOST).contains(&c)) {
        return Err(ApiError::validation(
            "monthly_cost must be 0 to 1000000000000",
        ));
    }
    if !(1..=1000).contains(&b.requests_per_minute) {
        return Err(ApiError::validation(
            "requests_per_minute must be 1 to 1000",
        ));
    }
    let tenant = principal.user.tenant_id;
    let mut tx = state.pool.begin().await?;
    let before = repo::lock_settings(&mut tx, tenant).await?;
    let new = SettingsInput {
        enabled: b.enabled,
        monthly_tokens: b.monthly_tokens,
        monthly_cost: b.monthly_cost,
        requests_per_minute: b.requests_per_minute,
        share_output: b.share_output.unwrap_or(before.share_output),
    };
    repo::save_settings(&mut tx, tenant, &new, &principal.user.username).await?;
    let after = repo::settings(&mut tx, tenant).await?;
    let shown = |s: &AiSettings| {
        serde_json::json!({
            "enabled": s.enabled, "monthly_tokens": s.monthly_tokens,
            "monthly_cost": s.monthly_cost, "requests_per_minute": s.requests_per_minute,
            "share_output": s.share_output,
        })
    };
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("ai.settings")
            .target("ai_settings", tenant.to_string())
            .details(serde_json::json!({ "before": shown(&before), "after": shown(&after) })),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(after))
}

/// Use in the present month (UTC), by provider and model.
#[utoipa::path(get, path = "/api/v1/ai/usage", tag = "ai",
    responses((status = 200, body = [AiUse]), (status = 403)))]
pub async fn usage(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<AiUse>>> {
    principal.require(Permission::SettingsRead)?;
    Ok(Json(repo::usage(&state.pool).await?))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AiTool {
    pub name: String,
    pub description: String,
    /// Permission that the person who asks needs.
    pub permission: String,
    /// `read`: it changes nothing.
    pub risk: String,
    pub timeout_secs: u64,
    pub needs_approval: bool,
    pub audited: bool,
    #[schema(value_type = Object)]
    pub input_schema: serde_json::Value,
    /// One record of the result.
    #[schema(value_type = Object)]
    pub output_schema: serde_json::Value,
}

/// Everything the AI can do. The list is part of the program.
#[utoipa::path(get, path = "/api/v1/ai/tools", tag = "ai",
    responses((status = 200, body = [AiTool]), (status = 403)))]
pub async fn list_tools(principal: Principal) -> ApiResult<Json<Vec<AiTool>>> {
    principal.require(Permission::SettingsRead)?;
    let all = tools::TOOLS.iter().map(|t| AiTool {
        name: t.name.into(),
        description: t.description.into(),
        permission: t.permission.code().into(),
        risk: match t.risk {
            tools::Risk::Read => "read".into(),
        },
        timeout_secs: t.timeout.as_secs(),
        needs_approval: t.needs_approval,
        audited: t.audited,
        input_schema: t.input_schema(),
        output_schema: t.output_schema(),
    });
    Ok(Json(all.collect()))
}

// --------------------------------------------------------------- providers

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderBody {
    pub name: String,
    pub settings: Settings,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// 1 to 100. The lowest is asked first, the next one when it fails.
    #[serde(default = "first")]
    pub position: i32,
    /// Millionths of a US dollar for a million tokens. Both or neither.
    pub input_price: Option<i64>,
    pub output_price: Option<i64>,
    /// API key. Write-only. On update, leave out to keep it; a new address
    /// needs it again.
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub clear_secret: bool,
}

fn seal(state: &AppState, id: Uuid, secret: &str) -> ApiResult<SecretChange> {
    if secret.len() > 4096 || !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ApiError::validation("the key is not valid"));
    }
    if !state.secrets.is_enabled() {
        return Err(ApiError::validation(
            "keys cannot be stored: the server has no secrets master key",
        ));
    }
    let sealed = state
        .secrets
        .seal(&provider::key_context(id), secret)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("sealing a key: {e}")))?;
    Ok(SecretChange::Set {
        sealed,
        hint: invoker_secrets::mask(secret),
    })
}

fn parse(p: &StoredProvider) -> ApiResult<Settings> {
    serde_json::from_value(p.settings.0.clone())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("stored AI provider: {e}")))
}

async fn save(
    state: AppState,
    principal: Principal,
    id: Option<Uuid>,
    b: ProviderBody,
) -> ApiResult<AiProvider> {
    principal.require(Permission::AiWrite)?;
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "the name must have 1 to 100 printable characters",
        ));
    }
    b.settings.validate().map_err(ApiError::Validation)?;
    if !(1..=100).contains(&b.position) {
        return Err(ApiError::validation("position must be 1 to 100"));
    }
    if b.input_price.is_some() != b.output_price.is_some() {
        return Err(ApiError::validation("give both prices or neither"));
    }
    let price = |p: Option<i64>| p.is_none_or(|p| (0..=100_000_000_000).contains(&p));
    if !price(b.input_price) || !price(b.output_price) {
        return Err(ApiError::validation("prices must be 0 to 100000000000"));
    }
    let secret = b.secret.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if secret.is_some() && b.clear_secret {
        return Err(ApiError::validation("give a new key or clear it, not both"));
    }
    let new = id.is_none();
    let id = id.unwrap_or_else(Uuid::new_v4);
    let mut tx = state.pool.begin().await?;
    // The lock also makes simultaneous additions count each other.
    repo::lock_settings(&mut tx, principal.user.tenant_id).await?;
    let before = if new {
        if repo::count_providers(&mut tx).await? >= MAX_PROVIDERS {
            return Err(ApiError::Conflict(format!(
                "there are already {MAX_PROVIDERS} providers, which is the limit"
            )));
        }
        None
    } else {
        Some(repo::stored(&mut tx, id).await?)
    };
    let change = match secret {
        Some(s) => seal(&state, id, s)?,
        None if b.clear_secret => SecretChange::Clear,
        None => SecretChange::Keep,
    };
    let has_key = match &change {
        SecretChange::Set { .. } => true,
        SecretChange::Clear => false,
        SecretChange::Keep => before.as_ref().is_some_and(|p| p.secret.is_some()),
    };
    if b.settings.kind.needs_key() && !has_key {
        return Err(ApiError::validation("this provider needs an API key"));
    }
    if let (Some(p), true) = (&before, has_key && matches!(change, SecretChange::Keep)) {
        // Otherwise somebody could have the stored key sent to themselves.
        // The certificate decides who may answer at this address.
        let old = parse(p)?;
        if old.kind != b.settings.kind
            || old.destination().ok() != b.settings.destination().ok()
            || old.ca_pem != b.settings.ca_pem
        {
            return Err(ApiError::validation(
                "enter the API key again when the kind, address or certificate changes",
            ));
        }
    }
    let input = ProviderInput {
        name,
        settings: serde_json::to_value(&b.settings).map_err(|e| ApiError::Internal(e.into()))?,
        enabled: b.enabled,
        position: b.position,
        input_price: b.input_price,
        output_price: b.output_price,
        secret: change,
    };
    repo::save_provider(&mut tx, id, &input).await?;
    let key = match &input.secret {
        SecretChange::Keep => "unchanged",
        SecretChange::Clear => "cleared",
        SecretChange::Set { .. } => "set",
    };
    let action = if new {
        "ai_provider.create"
    } else {
        "ai_provider.update"
    };
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new(action)
            .target("ai_provider", id.to_string())
            .details(serde_json::json!({
                "name": name, "kind": b.settings.kind.as_str(), "model": b.settings.model,
                "address": b.settings.destination().ok(), "enabled": b.enabled, "position": b.position,
                "input_price": b.input_price, "output_price": b.output_price, "key": key,
            })),
    )
    .await?;
    let saved = repo::provider(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(saved)
}

/// In the order in which they are asked.
#[utoipa::path(get, path = "/api/v1/ai/providers", tag = "ai",
    responses((status = 200, body = [AiProvider]), (status = 403)))]
pub async fn providers(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<AiProvider>>> {
    principal.require(Permission::SettingsRead)?;
    Ok(Json(repo::providers(&state.pool).await?))
}

#[utoipa::path(post, path = "/api/v1/ai/providers", tag = "ai", request_body = ProviderBody,
    responses((status = 201, body = AiProvider), (status = 403), (status = 409), (status = 422)))]
pub async fn create_provider(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<ProviderBody>,
) -> ApiResult<(StatusCode, Json<AiProvider>)> {
    let p = save(state, principal, None, b).await?;
    Ok((StatusCode::CREATED, Json(p)))
}

#[utoipa::path(put, path = "/api/v1/ai/providers/{id}", tag = "ai", request_body = ProviderBody,
    responses((status = 200, body = AiProvider), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update_provider(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<ProviderBody>,
) -> ApiResult<Json<AiProvider>> {
    Ok(Json(save(state, principal, Some(id), b).await?))
}

#[utoipa::path(delete, path = "/api/v1/ai/providers/{id}", tag = "ai",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete_provider(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::AiWrite)?;
    let mut tx = state.pool.begin().await?;
    repo::lock_settings(&mut tx, principal.user.tenant_id).await?;
    let p = repo::stored(&mut tx, id).await?;
    repo::delete_provider(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("ai_provider.delete")
            .target("ai_provider", id.to_string())
            .details(serde_json::json!({ "name": p.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AiTest {
    pub ok: bool,
    pub duration_ms: i64,
    /// Why it failed. Never holds the key.
    pub error: Option<String>,
    /// Models that the provider offers, when it does not know the chosen one.
    pub models: Vec<String>,
}

/// Send one short request with the stored settings. It holds nothing of the
/// customer, works while AI is off, and counts against the limits.
#[utoipa::path(post, path = "/api/v1/ai/providers/{id}/test", tag = "ai",
    responses((status = 200, body = AiTest), (status = 403), (status = 404), (status = 409)))]
pub async fn test_provider(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AiTest>> {
    principal.require(Permission::AiWrite)?;
    let tenant = principal.user.tenant_id;
    let mut c = state.pool.acquire().await?;
    let p = repo::stored(&mut c, id).await?;
    drop(c);
    let mut settings = parse(&p)?;
    settings.timeout_secs = settings.timeout_secs.min(TEST_SECS);
    settings.max_output_tokens = settings.max_output_tokens.min(TEST_TOKENS);
    let key = p
        .secret
        .as_deref()
        .map(|s| state.secrets.open(&provider::key_context(id), s))
        .transpose()
        .map_err(|e| ApiError::Validation(format!("the stored key cannot be decrypted: {e}")))?;
    let reach = scope::reach(tenant, state.cfg.customers.private_destinations);
    let connection =
        Provider::new(id, settings.clone(), key, reach).map_err(ApiError::Validation)?;
    let turns = [Turn::User("Reply with the word OK.".into())];
    let request = provider::Request {
        system: "This is a test of the connection.",
        tools: &[],
        turns: &turns,
    };
    let call = repo::reserve(
        &state.pool,
        &Reservation {
            tenant,
            run: None,
            provider: &p,
            model: &settings.model,
            purpose: Purpose::Test,
            input_tokens: request.most_input_tokens(),
            output_tokens: settings.max_output_tokens.into(),
        },
    )
    .await?
    .map_err(|r| ApiError::Conflict(r.to_string()))?;
    let started = Instant::now();
    let result = connection.complete(&request).await;
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let (outcome, used) = match &result {
        Ok(r) => ("ok", r.usage.map(|u| (u.input, u.output))),
        Err(e) if e.may_cost() => (e.kind(), None),
        Err(e) => (e.kind(), Some((0, 0))),
    };
    repo::settle(&state.pool, call, &p, outcome, used, duration_ms).await?;
    // An answer that was cut off also shows that the connection works.
    let error = match &result {
        Ok(r) if r.stop == Stop::Refused => Some("the model declined to answer".to_owned()),
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    match (&error, &result) {
        (None, _) => repo::provider_worked(&state.pool, id).await?,
        // A test waits for a shorter time than a question does.
        (Some(_), Err(Error::Timeout)) => {}
        (Some(e), _) => repo::provider_failed(&state.pool, id, e, Pause::No).await?,
    }
    let models = match &result {
        Err(Error::NotFound(_)) => connection.models().await.unwrap_or_default(),
        _ => vec![],
    };
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("ai_provider.test")
            .target("ai_provider", id.to_string())
            .details(serde_json::json!({ "name": p.name, "ok": error.is_none() })),
    )
    .await?;
    Ok(Json(AiTest {
        ok: error.is_none(),
        duration_ms,
        error,
        models,
    }))
}

// --------------------------------------------------------------- questions

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AiStatus {
    /// An administrator turned AI on.
    pub enabled: bool,
    /// A provider can be asked now.
    pub ready: bool,
    /// Where questions and what is looked up for them go: kind and address
    /// of each provider in use.
    pub destinations: Vec<String>,
}

#[utoipa::path(get, path = "/api/v1/ai/status", tag = "ai",
    responses((status = 200, body = AiStatus), (status = 403)))]
pub async fn status(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<AiStatus>> {
    principal.require_hosts(Permission::AiUse)?;
    let tenant = principal.user.tenant_id;
    let mut c = state.pool.acquire().await?;
    let enabled = repo::settings(&mut c, tenant).await?.enabled;
    drop(c);
    let usable = repo::usable(&state.pool, tenant).await?;
    let mut destinations: Vec<String> = vec![];
    for s in usable.iter().filter_map(|p| parse(p).ok()) {
        let host = match s.kind {
            Kind::Anthropic => "Anthropic".to_owned(),
            Kind::Openai => "OpenAI".to_owned(),
            Kind::Gemini => "Google Gemini".to_owned(),
            Kind::Ollama | Kind::OpenaiCompatible => s
                .destination()
                .ok()
                .and_then(|d| reqwest::Url::parse(&d).ok())
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default(),
        };
        if !destinations.contains(&host) {
            destinations.push(host);
        }
    }
    Ok(Json(AiStatus {
        enabled,
        ready: enabled && !usable.is_empty(),
        destinations,
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuestionBody {
    /// At most 2000 characters. Passwords, tokens and the like are removed
    /// before it is stored.
    pub question: String,
}

/// Ask a question. The answer comes later: read the question again until its
/// status is `answered` or `failed`.
#[utoipa::path(post, path = "/api/v1/ai/questions", tag = "ai", request_body = QuestionBody,
    responses((status = 201, body = AiQuestion), (status = 403), (status = 409), (status = 422)))]
pub async fn ask(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<QuestionBody>,
) -> ApiResult<(StatusCode, Json<AiQuestion>)> {
    principal.require_hosts(Permission::AiUse)?;
    queue(&state, &principal, &b.question, None).await
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagnosisBody {
    pub host_id: Uuid,
    /// An alert of this host to explain first. Needs `notifications.read`.
    pub alert_id: Option<i64>,
    /// What the person noticed, at most 2000 characters. The result comes in
    /// the language of this text.
    pub question: Option<String>,
}

/// Find out what is wrong with a host. The result comes later, like the
/// answer to a question, in the field `diagnosis`.
#[utoipa::path(post, path = "/api/v1/ai/diagnoses", tag = "ai", request_body = DiagnosisBody,
    responses((status = 201, body = AiQuestion), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn diagnose(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<DiagnosisBody>,
) -> ApiResult<(StatusCode, Json<AiQuestion>)> {
    principal.require_hosts(Permission::AiUse)?;
    principal.require_host(Permission::HostsRead, b.host_id)?;
    let secs = state.cfg.agent.offline_after_secs;
    agents::get(&state.pool, b.host_id, secs).await?;
    if let Some(id) = b.alert_id {
        principal.require(Permission::NotificationsRead)?;
        if !alerts::is_about(&state.pool, id, b.host_id).await? {
            return Err(ApiError::NotFound);
        }
    }
    let said = b.question.as_deref().map(str::trim);
    let question = said.filter(|q| !q.is_empty()).unwrap_or(NOTHING_SAID);
    let subject = Subject::Host {
        host: b.host_id,
        alert: b.alert_id,
    };
    queue(&state, &principal, question, Some(subject)).await
}

pub(super) async fn queue(
    state: &AppState,
    principal: &Principal,
    question: &str,
    subject: Option<Subject>,
) -> ApiResult<(StatusCode, Json<AiQuestion>)> {
    let question = question.trim();
    if question.is_empty() || question.chars().count() > MAX_QUESTION {
        return Err(ApiError::Validation(format!(
            "the question must have 1 to {MAX_QUESTION} characters"
        )));
    }
    if question.contains('\0') {
        return Err(ApiError::validation("the question is not valid text"));
    }
    let (question, _) = redact::text(question);
    let tenant = principal.user.tenant_id;
    let usable = repo::usable(&state.pool, tenant).await?;
    let mut tx = state.pool.begin().await?;
    if !repo::lock_settings(&mut tx, tenant).await?.enabled {
        return Err(ApiError::Conflict("AI is turned off".into()));
    }
    if usable.is_empty() {
        return Err(ApiError::Conflict(
            "no AI provider can be asked at the moment".into(),
        ));
    }
    let permissions: Vec<&str> = principal.permissions.iter().map(|p| p.code()).collect();
    let user = &principal.user;
    let (host, alert, incident) = match subject {
        Some(Subject::Host { host, alert }) => (Some(host), alert, None),
        Some(Subject::Incident(i)) => (None, None, Some(i)),
        None => (None, None, None),
    };
    let id = repo::ask(
        &mut tx,
        user.id,
        &user.username,
        &permissions,
        &question,
        subject,
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("ai.ask")
            .target("ai_question", id.to_string())
            .details(serde_json::json!({
                "characters": question.chars().count(),
                "host": host, "alert": alert, "incident": incident,
            })),
    )
    .await?;
    let q = repo::question(&mut *tx, id, user.id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(q)))
}

/// Without the answer when the person, or their API token, may no longer see
/// what it is based on.
pub(super) fn visible(principal: &Principal, mut q: AiQuestion) -> AiQuestion {
    let tools_allowed = q.steps.iter().filter(|s| s.outcome == "ok").all(|s| {
        tools::find(&s.tool).is_some_and(|t| principal.permissions.contains(t.permission))
    });
    let hosts_allowed = principal.allowed_hosts.as_ref().is_none_or(|allowed| {
        q.host_ids
            .iter()
            .chain(&q.agent_id)
            .all(|h| allowed.contains(h))
    });
    // The name of its host is shown before anything was looked up.
    let host_allowed =
        q.kind != "diagnosis" || principal.permissions.contains(Permission::HostsRead);
    if !tools_allowed || !hosts_allowed || !host_allowed {
        q.hidden = true;
        q.answer = None;
        q.diagnosis = None;
        q.triage = None;
        q.agent_id = None;
        q.hostname = None;
        q.evidence.0.clear();
        q.steps.0.clear();
    }
    q
}

/// The newest questions of the person who asks for them.
#[utoipa::path(get, path = "/api/v1/ai/questions", tag = "ai",
    responses((status = 200, body = [AiQuestion]), (status = 403)))]
pub async fn questions(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<AiQuestion>>> {
    principal.require_hosts(Permission::AiUse)?;
    let all = repo::questions(&state.pool, principal.user.id, HISTORY).await?;
    Ok(Json(
        all.into_iter().map(|q| visible(&principal, q)).collect(),
    ))
}

/// A question of the person who asks for it, and its answer.
#[utoipa::path(get, path = "/api/v1/ai/questions/{id}", tag = "ai",
    responses((status = 200, body = AiQuestion), (status = 403), (status = 404)))]
pub async fn question(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AiQuestion>> {
    principal.require_hosts(Permission::AiUse)?;
    let q = repo::question(&state.pool, id, principal.user.id).await?;
    Ok(Json(visible(&principal, q)))
}
