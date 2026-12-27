//! Security incidents: the list, one with its evidence, and what people
//! decide. Reading needs `security_events.read`, working on them
//! `incidents.write`. Users limited to host groups see those of their hosts.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use invoker_audit::AuditEvent;
use invoker_database::repo::ai::{AiQuestion, Subject, triages as triages_of};
use invoker_database::repo::incidents::{
    self as repo, Assignee, Incident, IncidentDetail, IncidentFilter, Mute,
};
use invoker_database::{Page, PageRequest};
use invoker_rbac::Permission;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::routes::ai;
use crate::state::AppState;

const STATUSES: [&str; 4] = ["new", "investigating", "contained", "closed"];
const VERDICTS: [&str; 3] = ["true_positive", "false_positive", "benign"];

/// Text of a person: line breaks are fine, other control characters not.
fn text(s: &str, what: &str, max: usize) -> ApiResult<String> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > max {
        return Err(ApiError::validation(format!(
            "{what} must have 1 to {max} characters"
        )));
    }
    if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(ApiError::validation(format!(
            "{what} must not contain control characters"
        )));
    }
    Ok(s.to_owned())
}

fn audit(action: &'static str, i: &Incident, details: serde_json::Value) -> AuditEvent {
    AuditEvent::new(action)
        .target("incident", i.id.to_string())
        .details(serde_json::json!({ "number": i.number, "title": i.title, "change": details }))
}

/// Incidents, open ones first by priority.
#[utoipa::path(get, path = "/api/v1/soc/incidents", tag = "incidents",
    params(IncidentFilter, PageRequest), responses((status = 200, body = Page<Incident>), (status = 403), (status = 422)))]
pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    Query(mut f): Query<IncidentFilter>,
    Query(page): Query<PageRequest>,
) -> ApiResult<Json<Page<Incident>>> {
    let allowed = principal.require_hosts(Permission::SecurityEventsRead)?;
    for v in [
        &mut f.status,
        &mut f.severity,
        &mut f.verdict,
        &mut f.search,
    ] {
        *v = v
            .take()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
    }
    let known =
        |v: &Option<String>, names: &[&str]| v.as_deref().is_none_or(|v| names.contains(&v));
    if !(f.status.as_deref() == Some("open") || known(&f.status, &STATUSES))
        || !known(&f.verdict, &VERDICTS)
        || !known(&f.severity, &["low", "medium", "high", "critical"])
    {
        return Err(ApiError::validation("unknown status, severity or verdict"));
    }
    if f.search
        .as_ref()
        .is_some_and(|s| s.chars().count() > 200 || s.contains('\0'))
    {
        return Err(ApiError::validation("the search is too long"));
    }
    Ok(Json(repo::list(&state.pool, &f, allowed, page).await?))
}

/// One incident with its events, its record and earlier ones like it.
#[utoipa::path(get, path = "/api/v1/soc/incidents/{id}", tag = "incidents",
    responses((status = 200, body = IncidentDetail), (status = 403), (status = 404)))]
pub async fn get(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<IncidentDetail>> {
    let allowed = principal.require_hosts(Permission::SecurityEventsRead)?;
    Ok(Json(repo::get(&state.pool, id, allowed).await?))
}

/// Whoever works on incidents has to see them.
fn may_work(principal: &Principal) -> ApiResult<Option<&[Uuid]>> {
    principal.require_hosts(Permission::SecurityEventsRead)?;
    principal.require_hosts(Permission::IncidentsWrite)
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenIncident {
    pub event_id: Uuid,
}

/// Open an incident with an event. When the event belongs to an open one,
/// the answer is that one, with status 200.
#[utoipa::path(post, path = "/api/v1/soc/incidents", tag = "incidents", request_body = OpenIncident,
    responses((status = 201, body = Incident), (status = 200, body = Incident), (status = 403), (status = 404)))]
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<OpenIncident>,
) -> ApiResult<(StatusCode, Json<Incident>)> {
    let allowed = may_work(&principal)?;
    let mut tx = state.pool.begin().await?;
    let user = &principal.user.username;
    let (id, new) = repo::open_from_event(&mut tx, b.event_id, allowed, user).await?;
    let i = repo::lock(&mut tx, id, allowed).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &audit(
            "incident.open",
            &i,
            serde_json::json!({ "event_id": b.event_id, "new": new }),
        ),
    )
    .await?;
    tx.commit().await?;
    let status = if new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(i)))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StatusBody {
    /// `new`, `investigating`, `contained` or `closed`. A closed incident can
    /// only go back to `investigating`.
    pub status: String,
    /// To close: `true_positive`, `false_positive` or `benign`.
    pub verdict: Option<String>,
    /// Why. Needed to close and to open again.
    pub note: Option<String>,
}

/// Move an incident on, close it with a verdict, or open it again.
#[utoipa::path(post, path = "/api/v1/soc/incidents/{id}/status", tag = "incidents", request_body = StatusBody,
    responses((status = 200, body = Incident), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn set_status(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<StatusBody>,
) -> ApiResult<Json<Incident>> {
    let allowed = may_work(&principal)?;
    if !STATUSES.contains(&b.status.as_str()) {
        return Err(ApiError::validation("unknown status"));
    }
    let closing = b.status == "closed";
    match &b.verdict {
        Some(v) if closing && VERDICTS.contains(&v.as_str()) => {}
        None if !closing => {}
        _ => {
            return Err(ApiError::validation(
                "a verdict (true_positive, false_positive or benign) is needed to close, and only then",
            ));
        }
    }
    let note = b
        .note
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .map(|n| text(n, "the note", 2000))
        .transpose()?;
    let mut tx = state.pool.begin().await?;
    let old = repo::lock(&mut tx, id, allowed).await?;
    if old.status == b.status {
        return Err(ApiError::Conflict(format!(
            "the incident is already {}",
            old.status
        )));
    }
    let reopening = old.status == "closed";
    if reopening && b.status != "investigating" {
        return Err(ApiError::Conflict(
            "a closed incident can only go back to investigating".into(),
        ));
    }
    if (closing || reopening) && note.is_none() {
        return Err(ApiError::validation("say why in the note"));
    }
    repo::set_status(&mut tx, id, &b.status, b.verdict.as_deref()).await?;
    let (kind, what) = if closing {
        // As the dashboard calls them.
        let v = match b.verdict.as_deref() {
            Some("true_positive") => "real attack",
            Some("false_positive") => "false alarm",
            _ => "harmless activity",
        };
        ("closed", format!("Closed as {v}"))
    } else if reopening {
        ("reopened", "Opened again".to_owned())
    } else {
        (
            "status",
            format!("Status changed from {} to {}", old.status, b.status),
        )
    };
    let line = note
        .as_ref()
        .map_or(what.clone(), |n| format!("{what}: {n}"));
    let user = principal.user.username.as_str();
    repo::step(&mut tx, id, Some(user), kind, &line).await?;
    let i = repo::lock(&mut tx, id, allowed).await?;
    let change = serde_json::json!({ "from": old.status, "to": i.status, "verdict": i.verdict, "note": note });
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &audit("incident.status", &i, change),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(i))
}

/// People who can be given this incident.
#[utoipa::path(get, path = "/api/v1/soc/incidents/{id}/assignees", tag = "incidents",
    responses((status = 200, body = [Assignee]), (status = 403), (status = 404)))]
pub async fn assignees(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<Assignee>>> {
    let allowed = may_work(&principal)?;
    let mut tx = state.pool.begin().await?;
    let i = repo::lock(&mut tx, id, allowed).await?;
    Ok(Json(
        repo::assignees(&mut tx, principal.user.tenant_id, i.agent_id).await?,
    ))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignBody {
    /// `null`: nobody.
    pub user_id: Option<Uuid>,
}

/// Give an incident to somebody who may work on incidents, or to nobody.
#[utoipa::path(post, path = "/api/v1/soc/incidents/{id}/assignee", tag = "incidents", request_body = AssignBody,
    responses((status = 200, body = Incident), (status = 403), (status = 404), (status = 422)))]
pub async fn assign(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<AssignBody>,
) -> ApiResult<Json<Incident>> {
    let allowed = may_work(&principal)?;
    let mut tx = state.pool.begin().await?;
    let old = repo::lock(&mut tx, id, allowed).await?;
    if old.assignee_id == b.user_id {
        return Ok(Json(old));
    }
    let name = match b.user_id {
        Some(u) => Some(
            repo::assignees(&mut tx, principal.user.tenant_id, old.agent_id)
                .await?
                .into_iter()
                .find(|a| a.id == u)
                .ok_or_else(|| ApiError::validation("this person cannot work on this incident"))?
                .name,
        ),
        None => None,
    };
    repo::assign(&mut tx, id, b.user_id).await?;
    let line = name.as_ref().map_or("Assigned to nobody".to_owned(), |n| {
        format!("Assigned to {n}")
    });
    let user = principal.user.username.as_str();
    repo::step(&mut tx, id, Some(user), "assigned", &line).await?;
    let i = repo::lock(&mut tx, id, allowed).await?;
    let change = serde_json::json!({ "from": old.assignee_id, "to": b.user_id });
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &audit("incident.assign", &i, change),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(i))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CommentBody {
    pub text: String,
}

/// Add a comment. It cannot be changed later.
#[utoipa::path(post, path = "/api/v1/soc/incidents/{id}/comments", tag = "incidents", request_body = CommentBody,
    responses((status = 204), (status = 403), (status = 404), (status = 422)))]
pub async fn comment(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<CommentBody>,
) -> ApiResult<StatusCode> {
    let allowed = may_work(&principal)?;
    let line = text(&b.text, "the comment", 4000)?;
    let mut tx = state.pool.begin().await?;
    let i = repo::lock(&mut tx, id, allowed).await?;
    let user = principal.user.username.as_str();
    repo::step(&mut tx, id, Some(user), "comment", &line).await?;
    // The text is in the record of the incident.
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &audit("incident.comment", &i, serde_json::Value::Null),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ triage

/// Triages that the page of an incident shows.
const TRIAGES: i64 = 5;
/// The question of a triage when the person says nothing.
const NOTHING_SAID: &str = "Is this a real attack, and did it succeed?";

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TriageBody {
    /// What the person knows about it, at most 2000 characters. The result
    /// comes in the language of this text, and whoever sees the incident
    /// sees it.
    pub question: Option<String>,
}

/// Ask the AI what an open incident probably is. The result comes later: read
/// the triages until the status of this one is `answered` or `failed`. It is
/// a suggestion and changes nothing. Needs `incidents.write` and `ai.use`.
#[utoipa::path(post, path = "/api/v1/soc/incidents/{id}/triages", tag = "incidents", request_body = TriageBody,
    responses((status = 201, body = AiQuestion), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn triage(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<TriageBody>,
) -> ApiResult<(StatusCode, Json<AiQuestion>)> {
    let allowed = may_work(&principal)?;
    principal.require_hosts(Permission::AiUse)?;
    if repo::get(&state.pool, id, allowed).await?.incident.status == "closed" {
        return Err(ApiError::Conflict("the incident is closed".into()));
    }
    let said = b.question.as_deref().map(str::trim);
    let question = said.filter(|q| !q.is_empty()).unwrap_or(NOTHING_SAID);
    ai::queue(&state, &principal, question, Some(Subject::Incident(id))).await
}

/// The newest triages of an incident. One that is based on more than the
/// person may see comes without its content.
#[utoipa::path(get, path = "/api/v1/soc/incidents/{id}/triages", tag = "incidents",
    responses((status = 200, body = [AiQuestion]), (status = 403), (status = 404)))]
pub async fn triages(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<AiQuestion>>> {
    let allowed = principal.require_hosts(Permission::SecurityEventsRead)?;
    repo::get(&state.pool, id, allowed).await?;
    let all = triages_of(&state.pool, id, TRIAGES).await?;
    Ok(Json(
        all.into_iter()
            .map(|q| ai::visible(&principal, q))
            .collect(),
    ))
}

// ------------------------------------------------------------------- mutes

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MuteBody {
    /// The rule of this event is muted.
    pub event_id: Uuid,
    /// Not only on the host of the event.
    #[serde(default)]
    pub every_host: bool,
    /// 1 to 365.
    pub days: i32,
    pub reason: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Mutes {
    pub items: Vec<Mute>,
}

fn mute_event(action: &'static str, m: &Mute) -> AuditEvent {
    AuditEvent::new(action)
        .target("incident_mute", m.id.to_string())
        .details(serde_json::json!({
            "source": m.source_name, "rule": m.rule, "title": m.title, "host": m.host, "reason": m.reason,
            "until": m.until.unix_timestamp(), "hits": m.hits,
        }))
}

/// Rules that open no incidents for a while.
#[utoipa::path(get, path = "/api/v1/soc/mutes", tag = "incidents",
    responses((status = 200, body = Mutes), (status = 403)))]
pub async fn mutes(State(state): State<AppState>, principal: Principal) -> ApiResult<Json<Mutes>> {
    principal.require(Permission::SecurityEventsRead)?;
    let items = repo::mutes(&state.pool).await?;
    Ok(Json(Mutes { items }))
}

/// Mute the rule of an event. Its events are stored as before.
#[utoipa::path(post, path = "/api/v1/soc/mutes", tag = "incidents", request_body = MuteBody,
    responses((status = 201, body = Mute), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn create_mute(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<MuteBody>,
) -> ApiResult<(StatusCode, Json<Mute>)> {
    principal.require(Permission::SecurityEventsRead)?;
    principal.require(Permission::IncidentsWrite)?;
    if !(1..=365).contains(&b.days) {
        return Err(ApiError::validation("days must be between 1 and 365"));
    }
    let reason = text(&b.reason, "the reason", 500)?;
    let mut tx = state.pool.begin().await?;
    let user = &principal.user.username;
    let id = repo::create_mute(&mut tx, b.event_id, b.every_host, b.days, &reason, user).await?;
    let m = repo::mute(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &mute_event("incident_mute.create", &m),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(m)))
}

/// End a mute now.
#[utoipa::path(delete, path = "/api/v1/soc/mutes/{id}", tag = "incidents",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete_mute(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::IncidentsWrite)?;
    let mut tx = state.pool.begin().await?;
    let m = repo::mute(&mut tx, id).await?;
    repo::delete_mute(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &mute_event("incident_mute.delete", &m),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
