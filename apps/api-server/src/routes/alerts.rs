//! Alert rules (routing, suppression, escalation) and the alert feed.
//!
//! Reading needs `notifications.read`; changing rules needs
//! `notifications.write`. Acknowledging an alert (which stops its
//! escalation) also needs `vulnerabilities.triage` or `patches.execute`,
//! so read-only auditors cannot silence alerts.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::alert_trace;
use invoker_database::repo::alerts::{self, KINDS, SEVERITIES, Way};
use invoker_database::repo::groups;
use invoker_database::repo::rules::{self, AlertRule, RuleInput};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

const CRITICALITIES: &[&str] = &["low", "medium", "high", "critical"];

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RuleBody {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Event kinds to send (see `GET /alert-kinds`); empty: every kind.
    #[serde(default)]
    pub event_kinds: Vec<String>,
    /// Lowest severity sent: info, low, medium, high or critical.
    pub min_severity: String,
    /// Host criticalities; empty: any.
    #[serde(default)]
    pub criticalities: Vec<String>,
    /// Specific hosts; empty: any.
    #[serde(default)]
    pub agent_ids: Vec<Uuid>,
    /// Hosts in any of these groups; empty: any.
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
    /// Hosts in any of these environments; empty: any.
    #[serde(default)]
    pub environments: Vec<String>,
    /// Only events about CISA KEV vulnerabilities.
    #[serde(default)]
    pub kev_only: bool,
    pub channel_ids: Vec<Uuid>,
    #[serde(default = "yes")]
    pub notify_recovery: bool,
    /// Still open (not acknowledged or resolved) after this many minutes:
    /// also notify the escalation channels, once.
    pub escalate_after_minutes: Option<i32>,
    #[serde(default)]
    pub escalation_channel_ids: Vec<Uuid>,
    /// Suppress sending until then (events are still recorded).
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub muted_until: Option<OffsetDateTime>,
}

fn yes() -> bool {
    true
}

fn dedup<T: Ord + Clone>(v: &[T]) -> Vec<T> {
    let mut v = v.to_vec();
    v.sort();
    v.dedup();
    v
}

async fn validate(conn: &mut sqlx::PgConnection, b: &RuleBody) -> ApiResult<RuleInput> {
    let bad = |m: String| Err(ApiError::Validation(m));
    let name = b.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return bad("name must be 1-100 characters".into());
    }
    if let Some(k) = b
        .event_kinds
        .iter()
        .find(|k| !KINDS.iter().any(|(x, _)| x == k))
    {
        return bad(format!("unknown event kind `{k}`"));
    }
    if !SEVERITIES.contains(&b.min_severity.as_str()) {
        return bad(format!(
            "min_severity must be one of {}",
            SEVERITIES.join(", ")
        ));
    }
    if let Some(c) = b
        .criticalities
        .iter()
        .find(|c| !CRITICALITIES.contains(&c.as_str()))
    {
        return bad(format!("unknown criticality `{c}`"));
    }
    if b.agent_ids.len() > 500 {
        return bad("at most 500 hosts per rule".into());
    }
    if b.group_ids.len() > 50 || b.environments.len() > 20 {
        return bad("at most 50 groups and 20 environments per rule".into());
    }
    if let Some(e) = b
        .environments
        .iter()
        .find(|e| !groups::valid_environment(e))
    {
        return bad(format!("invalid environment `{e}`"));
    }
    let unknown_groups = groups::unknown_groups(conn, &b.group_ids).await?;
    if let Some(g) = unknown_groups.first() {
        return bad(format!("unknown host group {g}"));
    }
    let channels = dedup(&b.channel_ids);
    if channels.is_empty() || channels.len() > 20 {
        return bad("a rule sends to 1-20 channels".into());
    }
    let escalation = dedup(&b.escalation_channel_ids);
    match (b.escalate_after_minutes, escalation.is_empty()) {
        (Some(m), _) if !(5..=10080).contains(&m) => {
            return bad("escalate_after_minutes must be between 5 and 10080".into());
        }
        (Some(_), true) => return bad("escalation needs at least one escalation channel".into()),
        (None, false) => {
            return bad("escalation channels need escalate_after_minutes".into());
        }
        _ => {}
    }
    if escalation.len() > 20 {
        return bad("at most 20 escalation channels".into());
    }
    let all: Vec<Uuid> = channels.iter().chain(&escalation).copied().collect();
    let unknown = rules::unknown_channels(conn, &all).await?;
    if !unknown.is_empty() {
        return bad(format!("unknown channel {}", unknown[0]));
    }
    Ok(RuleInput {
        name,
        enabled: b.enabled,
        event_kinds: dedup(&b.event_kinds),
        min_severity: b.min_severity.clone(),
        criticalities: dedup(&b.criticalities),
        agent_ids: dedup(&b.agent_ids),
        group_ids: dedup(&b.group_ids),
        environments: dedup(&b.environments),
        kev_only: b.kev_only,
        channel_ids: channels,
        notify_recovery: b.notify_recovery,
        escalate_after_minutes: b.escalate_after_minutes,
        escalation_channel_ids: escalation,
        muted_until: b.muted_until,
    })
}

fn summary(r: &RuleInput) -> serde_json::Value {
    serde_json::json!({
        "name": r.name, "enabled": r.enabled, "event_kinds": r.event_kinds,
        "min_severity": r.min_severity, "channels": r.channel_ids,
        "group_ids": r.group_ids, "environments": r.environments,
        "escalate_after_minutes": r.escalate_after_minutes, "muted_until": r.muted_until.map(|t| t.to_string()),
    })
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AlertKind {
    pub kind: &'static str,
    pub description: &'static str,
}

#[utoipa::path(get, path = "/api/v1/alert-kinds", tag = "notifications",
    responses((status = 200, body = Vec<AlertKind>)))]
pub async fn kinds(principal: Principal) -> ApiResult<Json<Vec<AlertKind>>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(
        KINDS
            .iter()
            .map(|(kind, description)| AlertKind { kind, description })
            .collect(),
    ))
}

#[utoipa::path(get, path = "/api/v1/alert-rules", tag = "notifications",
    responses((status = 200, body = Vec<AlertRule>)))]
pub async fn list_rules(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<AlertRule>>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(rules::list(&state.pool).await?))
}

#[utoipa::path(post, path = "/api/v1/alert-rules", tag = "notifications", request_body = RuleBody,
    responses((status = 201, body = AlertRule), (status = 409), (status = 422)))]
pub async fn create_rule(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<RuleBody>,
) -> ApiResult<(StatusCode, Json<AlertRule>)> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    let input = validate(&mut tx, &body).await?;
    let id = rules::create(&mut tx, &input, principal.user.id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("alert_rule.create")
            .target("alert_rule", id.to_string())
            .details(summary(&input)),
    )
    .await?;
    alerts::route_untold(&mut tx, Way::Rule(id)).await?;
    let r = rules::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(r)))
}

#[utoipa::path(put, path = "/api/v1/alert-rules/{id}", tag = "notifications", request_body = RuleBody,
    responses((status = 200, body = AlertRule), (status = 404), (status = 422)))]
pub async fn update_rule(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(body): Json<RuleBody>,
) -> ApiResult<Json<AlertRule>> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    let input = validate(&mut tx, &body).await?;
    rules::update(&mut tx, id, &input).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("alert_rule.update")
            .target("alert_rule", id.to_string())
            .details(summary(&input)),
    )
    .await?;
    alerts::route_untold(&mut tx, Way::Rule(id)).await?;
    let r = rules::get(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(r))
}

#[utoipa::path(delete, path = "/api/v1/alert-rules/{id}", tag = "notifications",
    responses((status = 204), (status = 404)))]
pub async fn delete_rule(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsWrite)?;
    let mut tx = state.pool.begin().await?;
    let r = rules::get(&mut *tx, id).await?;
    rules::delete(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("alert_rule.delete")
            .target("alert_rule", id.to_string())
            .details(serde_json::json!({ "name": r.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AlertFilter {
    /// Only this alert.
    pub id: Option<i64>,
    /// open, acknowledged, resolved, or unresolved for the first two.
    pub state: Option<String>,
    pub min_severity: Option<String>,
    pub kind: Option<String>,
    pub agent_id: Option<Uuid>,
    /// vulnerability, host, patch, or monitoring for all that is watched.
    pub category: Option<String>,
    /// Match on title, summary or CVE id.
    pub search: Option<String>,
    /// Only alerts you have not read (or, with false, have read).
    pub unread: Option<bool>,
    /// The most severe first, instead of the newest.
    #[serde(default)]
    pub worst_first: bool,
    /// Whether its notifications are held back now, by a maintenance period
    /// or by an outage of what is in front of it.
    pub held: Option<bool>,
}

#[utoipa::path(get, path = "/api/v1/alerts", tag = "notifications",
    params(AlertFilter, PageRequest), responses((status = 200, body = Page<alerts::AlertEvent>)))]
pub async fn list_alerts(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<AlertFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<alerts::AlertEvent>>> {
    principal.require(Permission::NotificationsRead)?;
    if let Some(s) = f.state.as_deref()
        && !["open", "acknowledged", "resolved", "unresolved"].contains(&s)
    {
        return Err(ApiError::Validation(format!("unknown state `{s}`")));
    }
    if let Some(s) = f.min_severity.as_deref()
        && !SEVERITIES.contains(&s)
    {
        return Err(ApiError::Validation(format!("unknown severity `{s}`")));
    }
    if let Some(c) = f.category.as_deref()
        && !["vulnerability", "host", "patch", "monitoring"].contains(&c)
    {
        return Err(ApiError::Validation(format!("unknown category `{c}`")));
    }
    if f.search.as_deref().is_some_and(|s| s.len() > 128) {
        return Err(ApiError::validation("search term too long"));
    }
    Ok(Json(
        alerts::list_events(
            &state.pool,
            principal.user.id,
            &alerts::EventFilter {
                id: f.id,
                state: f.state.as_deref(),
                min_severity: f.min_severity.as_deref(),
                kind: f.kind.as_deref(),
                agent_id: f.agent_id,
                category: f.category.as_deref(),
                search: f.search.as_deref(),
                unread: f.unread,
                worst_first: f.worst_first,
                held: f.held,
            },
            page,
        )
        .await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct HistoryQuery {
    /// 1 to 90, default 30. Alerts older than the retention are gone.
    pub days: Option<i32>,
    /// Only problems of this host.
    pub agent_id: Option<Uuid>,
}

/// Problems the monitoring found, by day, and the newest 20 with their end.
#[utoipa::path(get, path = "/api/v1/alerts/history", tag = "notifications",
    params(HistoryQuery), responses((status = 200, body = alerts::ProblemHistory), (status = 422)))]
pub async fn history(
    State(state): State<AppState>,
    principal: Principal,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<alerts::ProblemHistory>> {
    principal.require(Permission::NotificationsRead)?;
    let days = q.days.unwrap_or(30);
    if !(1..=90).contains(&days) {
        return Err(ApiError::validation("days must be between 1 and 90"));
    }
    Ok(Json(
        alerts::problem_history(&state.pool, days, q.agent_id, 20).await?,
    ))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OpenCount {
    pub severity: String,
    pub count: i64,
}

/// Open (unacknowledged) alerts by severity.
#[utoipa::path(get, path = "/api/v1/alerts/summary", tag = "notifications",
    responses((status = 200, body = Vec<OpenCount>)))]
pub async fn alert_summary(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Vec<OpenCount>>> {
    principal.require(Permission::NotificationsRead)?;
    let mut counts: Vec<OpenCount> = alerts::open_counts(&state.pool)
        .await?
        .into_iter()
        .map(|(severity, count)| OpenCount { severity, count })
        .collect();
    counts.sort_by_key(|c| std::cmp::Reverse(alerts::severity_rank(&c.severity)));
    Ok(Json(counts))
}

/// Unread and open alert counts for the notification center.
#[utoipa::path(get, path = "/api/v1/alerts/overview", tag = "notifications",
    responses((status = 200, body = alerts::AlertOverview)))]
pub async fn overview(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<alerts::AlertOverview>> {
    principal.require(Permission::NotificationsRead)?;
    Ok(Json(
        alerts::overview(&state.pool, principal.user.id).await?,
    ))
}

/// How far an alert got: the rules that were compared with it, and each
/// message with what the service answered.
#[utoipa::path(get, path = "/api/v1/alerts/{id}/trace", tag = "notifications",
    params(("id" = i64, Path)),
    responses((status = 200, body = alert_trace::Trace), (status = 404)))]
pub async fn trace(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<String>,
) -> ApiResult<Json<alert_trace::Trace>> {
    principal.require(Permission::NotificationsRead)?;
    let id = id.parse().map_err(|_| ApiError::NotFound)?;
    Ok(Json(alert_trace::trace(&state.pool, id).await?))
}

/// Mark an alert read for yourself. It does not acknowledge the alert.
#[utoipa::path(post, path = "/api/v1/alerts/{id}/read", tag = "notifications",
    responses((status = 204), (status = 404)))]
pub async fn mark_read(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsRead)?;
    if !alerts::mark_read(&state.pool, id, principal.user.id).await? {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadAllBody {
    /// Newest alert id you have seen; later alerts stay unread.
    pub through_id: i64,
}

/// Mark all alerts up to an id read for yourself.
#[utoipa::path(post, path = "/api/v1/alerts/read-all", tag = "notifications",
    request_body = ReadAllBody, responses((status = 204)))]
pub async fn mark_all_read(
    State(state): State<AppState>,
    principal: Principal,
    Json(body): Json<ReadAllBody>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsRead)?;
    alerts::mark_all_read(&state.pool, principal.user.id, body.through_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Acknowledge an open alert: it stays open until resolved but is no
/// longer escalated.
#[utoipa::path(post, path = "/api/v1/alerts/{id}/acknowledge", tag = "notifications",
    responses((status = 204), (status = 403), (status = 409)))]
pub async fn acknowledge(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::NotificationsRead)?;
    if !principal
        .permissions
        .contains(Permission::VulnerabilitiesTriage)
        && !principal.permissions.contains(Permission::PatchesExecute)
    {
        return Err(ApiError::Denied(
            "acknowledging alerts needs `vulnerabilities.triage` or `patches.execute`".into(),
        ));
    }
    let mut tx = state.pool.begin().await?;
    if !alerts::acknowledge(&mut *tx, id, principal.user.id).await? {
        return Err(ApiError::Conflict(
            "only an open alert can be acknowledged".into(),
        ));
    }
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &AuditEvent::new("alert.acknowledge").target("alert", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
