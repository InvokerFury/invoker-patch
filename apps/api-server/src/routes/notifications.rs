//! Notification channels and delivery history.
//!
//! Credentials (bot token, SMTP password, webhook URL) are write-only: they are sealed
//! with the server's master key before they are stored, and responses only
//! ever carry a masked hint (`••••abcd`). Reading needs
//! `notifications.read`; changing channels, test sends and requeueing dead
//! letters need `notifications.write`. Every change is audited without the
//! credential.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::alert_trace;
use invoker_database::repo::{alerts, channels, rules};
use invoker_database::scope;
use invoker_database::{Page, PageRequest};
use invoker_notification::{ChannelSettings, Message, Purpose, Sender};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Encryption context binding a credential to its channel (same as the worker).
fn context(id: Uuid) -> String {
    format!("channel:{id}")
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ChannelBody {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `{"kind": "telegram", "chat_id": "-100123", "message_thread_id": null}` or
    /// `{"kind": "email", "host": "smtp.example.com", "port": 587, "tls": "starttls",
    /// "username": "alerts", "from": "patch@example.com", "to": ["secops@example.com"]}` or
    /// `{"kind": "slack"}`, `{"kind": "teams"}`, `{"kind": "discord"}` or
    /// `{"kind": "ntfy", "server": "https://ntfy.sh", "topic": "patch-alerts"}` or
    /// `{"kind": "webhook", "url": "https://example.com/hook", "auth": "none|signature|bearer"}` or
    /// `{"kind": "jira", "url": "https://example.atlassian.net", "project": "OPS",
    /// "issue_type": "Task", "username": "me@example.com"}` or
    /// `{"kind": "servicenow", "url": "https://example.service-now.com",
    /// "table": "incident|change_request", "username": "invoker", "assignment_group": null}`.
    #[schema(value_type = Object)]
    pub settings: serde_json::Value,
    /// Bot token, SMTP password, ntfy token, Jira API token, ServiceNow password or API key, signing key or bearer token; for
    /// Slack, Teams and Discord the webhook URL. Write-only. On update, leave out to keep
    /// the stored one; it is needed again when the server or the kind of
    /// authentication changes.
    #[serde(default)]
    pub secret: Option<String>,
    /// On update: remove the stored credential.
    #[serde(default)]
    pub clear_secret: bool,
    /// `true` sends every alert to this channel, also those that are open now,
    /// without a rule made by hand; `false` ends that. Left out, nothing
    /// changes: then only alert rules send to it.
    #[serde(default)]
    pub all_alerts: Option<bool>,
}

fn yes() -> bool {
    true
}

struct Parsed {
    name: String,
    settings: ChannelSettings,
}

fn parse(body: &ChannelBody) -> ApiResult<Parsed> {
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::Validation("name must be 1-100 characters".into()));
    }
    let settings: ChannelSettings = serde_json::from_value(body.settings.clone())
        .map_err(|e| ApiError::Validation(format!("invalid channel settings: {e}")))?;
    Ok(Parsed { name, settings })
}

fn check_secret(settings: &ChannelSettings, secret: &str) -> ApiResult<()> {
    settings.check_secret(secret).map_err(ApiError::Validation)
}

fn seal(state: &AppState, id: Uuid, secret: &str) -> ApiResult<(String, String)> {
    if !state.secrets.is_enabled() {
        return Err(ApiError::Validation(
            "credentials cannot be stored: the server has no secrets master key \
             (set INVOKER_SECRETS__MASTER_KEY, see `invoker-api generate-key`)"
                .into(),
        ));
    }
    let sealed = state
        .secrets
        .seal(&context(id), secret)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("sealing a credential: {e}")))?;
    Ok((sealed, invoker_secrets::mask(secret)))
}

/// Make or delete the rule that sends a channel every alert.
async fn set_all_alerts(
    tx: &mut sqlx::PgConnection,
    principal: &Principal,
    channel: Uuid,
    wanted: Option<bool>,
) -> ApiResult<()> {
    let (action, rule) = match wanted {
        None => return Ok(()),
        Some(true) => (
            "alert_rule.create",
            rules::send_all(tx, channel, principal.user.id).await?,
        ),
        Some(false) => (
            "alert_rule.delete",
            rules::send_all_no_more(tx, channel).await?,
        ),
    };
    let Some(rule) = rule else { return Ok(()) };
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new(action)
            .target("alert_rule", rule.to_string())
            .details(serde_json::json!({ "all_alerts_of_channel": channel })),
    )
    .await?;
    if wanted == Some(true) {
        alerts::route_untold(tx, alerts::Way::Rule(rule)).await?;
    }
    Ok(())
}

#[utoipa::path(get, path = "/api/v1/notification-channels", tag = "notifications",
    responses((status = 200, body = Vec<channels::Channel>)))]
pub async fn list_channels(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<channels::Channel>>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(channels::list(&state.pool).await?))
}

#[utoipa::path(get, path = "/api/v1/notification-channels/{id}", tag = "notifications",
    responses((status = 200, body = channels::Channel), (status = 404)))]
pub async fn get_channel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<channels::Channel>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(channels::get(&state.pool, id).await?))
}

#[utoipa::path(post, path = "/api/v1/notification-channels", tag = "notifications",
    request_body = ChannelBody,
    responses((status = 201, body = channels::Channel), (status = 409), (status = 422)))]
pub async fn create_channel(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ChannelBody>,
) -> ApiResult<(StatusCode, Json<channels::Channel>)> {
    principal.require(Permission::NotificationsWrite)?;
    let p = parse(&body)?;
    let secret = body.secret.as_deref().filter(|s| !s.is_empty());
    if let Some(s) = secret {
        check_secret(&p.settings, s)?;
    }
    p.settings
        .validate(secret.is_some())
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
    channels::create(
        &mut tx,
        &channels::NewChannel {
            id,
            name: &p.name,
            kind: p.settings.kind(),
            enabled: body.enabled,
            settings: p.settings.to_stored(),
            sealed_secret: sealed,
            secret_hint: hint,
            created_by: principal.user.id,
        },
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("notification_channel.create")
            .target("notification_channel", id.to_string())
            .details(serde_json::json!({
                "name": p.name, "kind": p.settings.kind(), "credential_set": secret.is_some()
            })),
    )
    .await?;
    set_all_alerts(&mut tx, &principal, id, body.all_alerts).await?;
    let c = channels::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(c)))
}

#[utoipa::path(put, path = "/api/v1/notification-channels/{id}", tag = "notifications",
    request_body = ChannelBody,
    responses((status = 200, body = channels::Channel), (status = 404), (status = 422)))]
pub async fn update_channel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<ChannelBody>,
) -> ApiResult<Json<channels::Channel>> {
    principal.require(Permission::NotificationsWrite)?;
    let p = parse(&body)?;
    let mut tx = state.pool.begin().await?;
    let current = channels::get(&mut *tx, id).await?;
    if current.kind != p.settings.kind() {
        return Err(ApiError::Validation(
            "a channel's kind cannot be changed; create a new channel".into(),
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
            check_secret(&p.settings, s)?;
            let (sealed, hint) = seal(&state, id, s)?;
            channels::SecretChange::Set { sealed, hint }
        }
        None if body.clear_secret => channels::SecretChange::Clear,
        None => channels::SecretChange::Keep,
    };
    let has_secret = match change {
        channels::SecretChange::Keep => current.has_secret,
        channels::SecretChange::Clear => false,
        channels::SecretChange::Set { .. } => true,
    };
    p.settings
        .validate(has_secret)
        .map_err(ApiError::Validation)?;
    if has_secret && matches!(change, channels::SecretChange::Keep) {
        let (kind, stored, _) = channels::secret(&mut *tx, id).await?;
        let same = ChannelSettings::from_stored(&kind, &stored.0)
            .is_ok_and(|s| s.same_destination(&p.settings));
        if !same {
            return Err(ApiError::Validation(
                "enter the credential again: the stored one is not sent to another server or \
                 used in another way"
                    .into(),
            ));
        }
    }
    channels::update(
        &mut tx,
        id,
        &p.name,
        body.enabled,
        &p.settings.to_stored(),
        &change,
    )
    .await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("notification_channel.update")
            .target("notification_channel", id.to_string())
            .details(serde_json::json!({
                "name": p.name,
                "enabled": body.enabled,
                "credential": match change {
                    channels::SecretChange::Keep => "kept",
                    channels::SecretChange::Clear => "cleared",
                    channels::SecretChange::Set { .. } => "replaced",
                },
            })),
    )
    .await?;
    set_all_alerts(&mut tx, &principal, id, body.all_alerts).await?;
    alerts::route_untold(&mut tx, alerts::Way::Channel(id)).await?;
    let c = channels::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(c))
}

#[utoipa::path(delete, path = "/api/v1/notification-channels/{id}", tag = "notifications",
    responses((status = 204), (status = 404), (status = 409)))]
pub async fn delete_channel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    let c = channels::get(&mut *tx, id).await?;
    // Its own rule goes with it. Others have to be changed first.
    set_all_alerts(&mut tx, &principal, id, Some(false)).await?;
    channels::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("notification_channel.delete")
            .target("notification_channel", id.to_string())
            .details(serde_json::json!({ "name": c.name, "kind": c.kind })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TestResult {
    pub sent: bool,
    /// Why the test failed (never contains the credential).
    pub error: Option<String>,
    /// What the service said when it accepted the message.
    pub response: Option<String>,
    /// Enabled alert rules that send to this channel. With 0, tests arrive
    /// but alerts do not.
    pub rules: i64,
}

/// Send a test message through a channel now, bypassing the queue.
#[utoipa::path(post, path = "/api/v1/notification-channels/{id}/test", tag = "notifications",
    responses((status = 200, body = TestResult), (status = 404)))]
pub async fn test_channel(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TestResult>> {
    principal.require(Permission::NotificationsWrite)?;
    let (kind, settings, sealed) = channels::secret(&state.pool, id).await?;
    let result = async {
        let settings = ChannelSettings::from_stored(&kind, &settings.0)
            .map_err(|e| format!("channel settings are invalid: {e}"))?;
        let secret = match &sealed {
            Some(s) => Some(
                state
                    .secrets
                    .open(&context(id), s)
                    .map_err(|e| format!("the credential cannot be decrypted: {e}"))?,
            ),
            None => None,
        };
        let n = &state.cfg.notifications;
        let sender = Sender::new(
            &n.telegram_api_url,
            Duration::from_secs(n.send_timeout_secs),
        )?
        .reaching(scope::reach(
            principal.user.tenant_id,
            state.cfg.customers.private_destinations,
        ));
        let msg = Message {
            event_id: None,
            purpose: Purpose::Notify,
            severity: "info".into(),
            title: "Test notification".into(),
            summary: format!(
                "This channel is set up correctly. Sent by {} from Invoker Unified Platform.",
                principal.user.username
            ),
            hostname: None,
            cve_id: None,
            kev: false,
            occurrences: 1,
            link: None,
        };
        sender
            .send(&settings, secret.as_deref(), &msg)
            .await
            .map_err(|e| e.message)
    }
    .await;
    let (response, error) = match result {
        Ok(r) => (Some(r), None),
        Err(e) => (None, Some(e)),
    };
    channels::record_test(&state.pool, id, error.as_deref()).await?;
    invoker_audit::record(
        &state.pool,
        &principal.actor(),
        &AuditEvent::new("notification_channel.test")
            .target("notification_channel", id.to_string())
            .details(serde_json::json!({ "sent": error.is_none(), "error": error })),
    )
    .await?;
    Ok(Json(TestResult {
        sent: error.is_none(),
        error,
        response,
        rules: channels::get(&state.pool, id).await?.rules,
    }))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct DeliveryFilter {
    /// pending, sending, sent, failed, dead, suppressed or held.
    pub status: Option<String>,
    pub channel_id: Option<Uuid>,
    /// Only messages about this alert.
    pub event_id: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/notification-deliveries", tag = "notifications",
    params(DeliveryFilter, PageRequest),
    responses((status = 200, body = Page<channels::Delivery>)))]
pub async fn list_deliveries(
    State(state): State<AppState>,
    principal: Principal,
    Query(filter): Query<DeliveryFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<channels::Delivery>>> {
    principal.require(Permission::NotificationsRead)?;
    const STATUSES: &[&str] = &[
        "pending",
        "sending",
        "sent",
        "failed",
        "dead",
        "suppressed",
        "held",
    ];
    if let Some(s) = filter.status.as_deref()
        && !STATUSES.contains(&s)
    {
        return Err(ApiError::Validation(format!("unknown status `{s}`")));
    }
    Ok(Json(
        channels::deliveries(
            &state.pool,
            filter.status.as_deref(),
            filter.channel_id,
            filter.event_id,
            page,
        )
        .await?,
    ))
}

/// Whether alerts can reach people, and what is in the way if not.
#[utoipa::path(get, path = "/api/v1/notifications/health", tag = "notifications",
    responses((status = 200, body = alert_trace::Health)))]
pub async fn health(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<alert_trace::Health>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(
        alert_trace::health(&state.pool, state.cfg.notifications.enabled).await?,
    ))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeliveryCount {
    pub status: String,
    pub count: i64,
}

#[utoipa::path(get, path = "/api/v1/notification-deliveries/summary", tag = "notifications",
    responses((status = 200, body = Vec<DeliveryCount>)))]
pub async fn delivery_summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<DeliveryCount>>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(
        alerts::delivery_counts(&state.pool)
            .await?
            .into_iter()
            .map(|(status, count)| DeliveryCount { status, count })
            .collect(),
    ))
}

/// Requeue a dead-lettered delivery (after fixing its channel).
#[utoipa::path(post, path = "/api/v1/notification-deliveries/{id}/retry", tag = "notifications",
    responses((status = 204), (status = 409)))]
pub async fn retry_delivery(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    if !alerts::retry_dead(&mut *tx, id).await? {
        return Err(ApiError::Conflict(
            "only a dead-lettered delivery can be requeued".into(),
        ));
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("notification_delivery.retry")
            .target("notification_delivery", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
