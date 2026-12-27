//! Security events: receiving them from webhooks, the sources that send
//! them, and searching.

use std::net::IpAddr;

use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use invoker_audit::AuditEvent;
use invoker_auth::token::{self, TokenKind};
use invoker_database::repo::security_events::{
    self as repo, EventDetail, EventFilter, EventRow, EventSummary, SecuritySource, SourceInput,
    Stored,
};
use invoker_database::scope;
use invoker_rbac::Permission;
use invoker_security_events::{Category, Outcome, SecurityEvent, Severity, json, suricata, wazuh};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::principal::Principal;
use crate::state::AppState;

/// Events in one request of a webhook.
const MAX_BATCH: usize = 1000;
/// Sources of one customer.
const MAX_SOURCES: usize = 100;

// --------------------------------------------------------------- receiving

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct IngestResult {
    #[serde(flatten)]
    pub counts: Stored,
    /// Records that are no security events, such as flows of Suricata.
    pub ignored: u64,
    /// Why the first refused event was refused.
    pub error: Option<String>,
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// One JSON value, a list of them, or one on each line.
fn records(body: &[u8]) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for v in serde_json::Deserializer::from_slice(body).into_iter::<Value>() {
        match v.map_err(|e| format!("the body is not JSON: {e}"))? {
            Value::Array(a) => out.extend(a),
            v => out.push(v),
        }
        if out.len() > MAX_BATCH {
            return Err(format!("send at most {MAX_BATCH} events in one request"));
        }
    }
    Ok(out)
}

/// Wait a moment for a turn, so that these requests leave database
/// connections for everything else.
async fn slot(slots: &tokio::sync::Semaphore) -> ApiResult<tokio::sync::SemaphorePermit<'_>> {
    match tokio::time::timeout(std::time::Duration::from_secs(5), slots.acquire()).await {
        Ok(Ok(s)) => Ok(s),
        _ => Err(ApiError::RateLimited(10)),
    }
}

/// Send events of a source. The token of the source says which one: send it
/// as `Authorization: Bearer …`. The body is an event, a list of events, or
/// one event on each line, at most 1000. An event that was sent before is
/// skipped, so a request can be repeated if its events have an `id` or a time.
#[utoipa::path(post, path = "/api/v1/soc/ingest", tag = "security events", request_body = Object,
    responses((status = 200, body = IngestResult), (status = 401), (status = 422), (status = 429)))]
pub async fn ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
) -> ApiResult<Json<IngestResult>> {
    let secret = bearer(&headers)
        .filter(|t| token::looks_valid(TokenKind::EventSource, t))
        .ok_or(ApiError::Unauthenticated)?;
    let source = scope::platform(repo::webhook(&state.pool, &token::hash_token(secret)))
        .await?
        .ok_or(ApiError::Unauthenticated)?;
    scope::enter(source.tenant_id);
    let body = axum::body::to_bytes(req.into_body(), state.cfg.server.max_body_bytes)
        .await
        .map_err(|_| ApiError::validation("the body could not be read or is too large"))?;
    let refuse = async |n: usize, why: &str| -> ApiResult<()> {
        let counts = Stored {
            refused: n as u64,
            ..Stored::default()
        };
        crate::syslog::record(counts);
        let mut conn = state.pool.acquire().await?;
        Ok(repo::count(&mut conn, source.id, counts, Some(why)).await?)
    };
    let records = match records(&body) {
        Ok(r) => r,
        Err(why) => {
            refuse(1, &why).await?;
            return Err(ApiError::Validation(why));
        }
    };
    if let Err(wait) = state.event_limiter.take(source.id, records.len()) {
        let most = state.cfg.security_events.max_events_per_minute;
        // It will be sent again, so it is not lost.
        refuse(0, &format!("more than {most} events a minute")).await?;
        return Err(ApiError::RateLimited(wait));
    }
    let (mut ignored, mut refused, mut error) = (0, 0, None);
    let mut events: Vec<SecurityEvent> = Vec::with_capacity(records.len());
    for v in &records {
        let read = match source.format.as_str() {
            "suricata" if v.is_object() => match suricata::parse(v) {
                Some(e) => Ok(e),
                None => {
                    ignored += 1;
                    continue;
                }
            },
            "suricata" => Err("an event must be a JSON object"),
            "wazuh" => wazuh::parse(v, None).ok_or("an alert of Wazuh needs a `rule`"),
            _ => json::parse(v),
        };
        match read {
            Ok(e) => events.push(e),
            Err(why) => {
                refused += 1;
                error.get_or_insert(why);
            }
        }
    }
    let stored = async {
        let _slot = slot(&state.event_slots).await?;
        let mut tx = state.pool.begin().await?;
        let counts = repo::store(&mut tx, source.id, &events, refused, error).await?;
        tx.commit().await?;
        Ok::<_, ApiError>(counts)
    }
    .await;
    let counts = stored.inspect_err(|_| state.event_limiter.give_back(source.id, records.len()))?;
    crate::syslog::record(counts);
    Ok(Json(IngestResult {
        counts,
        ignored,
        error: error.map(str::to_owned),
    }))
}

// ----------------------------------------------------------------- sources

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceBody {
    pub name: String,
    /// `webhook` or `syslog`. It cannot be changed later.
    pub kind: String,
    /// `json`, `wazuh` or `suricata`, for a webhook.
    pub format: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Events of this severity or a higher one open an incident: `low`,
    /// `medium`, `high`, `critical` or `off`. When omitted it stays, and is
    /// `high` for a new source.
    pub incident_severity: Option<String>,
    /// Addresses or networks that send syslog, such as `10.0.0.5` or `10.1.0.0/16`.
    #[serde(default)]
    pub senders: Vec<String>,
    /// For syslog times without an offset, such as 420 for UTC+7.
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

const fn yes() -> bool {
    true
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Sources {
    pub sources: Vec<SecuritySource>,
    /// The ports where this server takes syslog; `null` when that is off.
    pub syslog_udp_port: Option<u16>,
    pub syslog_tcp_port: Option<u16>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SourceWithToken {
    pub source: SecuritySource,
    /// The token of a webhook. It is shown only now.
    pub token: Option<String>,
}

/// What sends events, and how it is going. Counts are those since the source
/// was added.
#[utoipa::path(get, path = "/api/v1/soc/sources", tag = "security events",
    responses((status = 200, body = Sources), (status = 403)))]
pub async fn sources(
    State(state): State<AppState>,
    principal: Principal,
) -> ApiResult<Json<Sources>> {
    principal.require(Permission::SecurityEventsRead)?;
    let cfg = &state.cfg.security_events;
    let operator = principal.user.tenant_id == scope::DEFAULT_TENANT;
    let port = |a: Option<std::net::SocketAddr>| a.filter(|_| operator).map(|a| a.port());
    Ok(Json(Sources {
        sources: repo::sources(&state.pool).await?,
        syslog_udp_port: port(cfg.syslog_udp_bind),
        syslog_tcp_port: port(cfg.syslog_tcp_bind),
    }))
}

fn network(s: &str) -> Result<String, ApiError> {
    let bad = || {
        ApiError::validation(format!(
            "`{s:.60}` is not an address or a network such as 10.1.0.0/16"
        ))
    };
    let (ip, prefix) = s
        .trim()
        .split_once('/')
        .map_or((s.trim(), None), |(a, p)| (a, Some(p)));
    let ip = ip.parse::<IpAddr>().map_err(|_| bad())?.to_canonical();
    let (most, least) = if ip.is_ipv4() { (32, 8) } else { (128, 16) };
    let prefix = match prefix {
        Some(p) => p
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= most)
            .ok_or_else(bad)?,
        None => most,
    };
    if prefix < least {
        return Err(ApiError::validation(format!(
            "`{s:.60}` is too large a network: name the senders more exactly"
        )));
    }
    // Without the part that belongs to the host.
    Ok(match ip {
        IpAddr::V4(i) => {
            let bits = u32::from(i) & (u32::MAX << (32 - u32::from(prefix)));
            format!("{}/{prefix}", std::net::Ipv4Addr::from(bits))
        }
        IpAddr::V6(i) => {
            let bits = u128::from(i) & (u128::MAX << (128 - u32::from(prefix)));
            format!("{}/{prefix}", std::net::Ipv6Addr::from(bits))
        }
    })
}

impl SourceBody {
    /// Checked and in the form it is stored.
    fn check(mut self, principal: &Principal) -> ApiResult<Self> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty()
            || self.name.chars().count() > 100
            || self.name.chars().any(char::is_control)
        {
            return Err(ApiError::validation(
                "the name must have 1 to 100 printable characters",
            ));
        }
        if self
            .incident_severity
            .as_deref()
            .is_some_and(|s| !INCIDENT_SEVERITIES.contains(&s))
        {
            return Err(bad_incident_severity());
        }
        match self.kind.as_str() {
            "webhook" => {
                if !matches!(self.format.as_deref(), Some("json" | "wazuh" | "suricata")) {
                    return Err(ApiError::validation(
                        "the format must be json, wazuh or suricata",
                    ));
                }
                if !self.senders.is_empty() || self.utc_offset_minutes != 0 {
                    return Err(ApiError::validation(
                        "senders and a time offset are for syslog",
                    ));
                }
            }
            "syslog" => {
                // The address of a sender is all that tells customers apart.
                principal.require_platform(Permission::SecuritySourcesWrite)?;
                if self.format.is_some() {
                    return Err(ApiError::validation("a format is for webhooks"));
                }
                if !(1..=50).contains(&self.senders.len()) {
                    return Err(ApiError::validation(
                        "name 1 to 50 addresses or networks that send",
                    ));
                }
                if !(-840..=840).contains(&self.utc_offset_minutes) {
                    return Err(ApiError::validation(
                        "the time offset must be between -840 and 840 minutes",
                    ));
                }
                self.senders = self
                    .senders
                    .iter()
                    .map(|s| network(s))
                    .collect::<Result<_, _>>()?;
                self.senders.sort();
                self.senders.dedup();
            }
            _ => return Err(ApiError::validation("the kind must be webhook or syslog")),
        }
        Ok(self)
    }

    fn input(&self) -> SourceInput<'_> {
        SourceInput {
            name: &self.name,
            kind: &self.kind,
            format: self.format.as_deref(),
            enabled: self.enabled,
            incident_severity: self.incident_severity.as_deref(),
            senders: &self.senders,
            utc_offset_minutes: self.utc_offset_minutes,
        }
    }
}

const INCIDENT_SEVERITIES: [&str; 5] = ["low", "medium", "high", "critical", "off"];

fn bad_incident_severity() -> ApiError {
    ApiError::validation("incident_severity must be low, medium, high, critical or off")
}

fn source_event(action: &'static str, s: &SecuritySource) -> AuditEvent {
    AuditEvent::new(action)
        .target("event_source", s.id.to_string())
        .details(serde_json::json!({
            "name": s.name, "kind": s.kind, "format": s.format, "enabled": s.enabled, "senders": s.senders,
            "utc_offset_minutes": s.utc_offset_minutes, "incident_severity": s.incident_severity,
        }))
}

fn new_token() -> ApiResult<token::GeneratedToken> {
    token::generate(TokenKind::EventSource).map_err(|e| ApiError::Internal(e.into()))
}

/// Add a source. The answer holds the token of a webhook, which is not shown
/// again.
#[utoipa::path(post, path = "/api/v1/soc/sources", tag = "security events", request_body = SourceBody,
    responses((status = 201, body = SourceWithToken), (status = 403), (status = 409), (status = 422)))]
pub async fn create_source(
    State(state): State<AppState>,
    principal: Principal,
    Json(b): Json<SourceBody>,
) -> ApiResult<(StatusCode, Json<SourceWithToken>)> {
    principal.require(Permission::SecuritySourcesWrite)?;
    let b = b.check(&principal)?;
    if repo::sources(&state.pool).await?.len() >= MAX_SOURCES {
        return Err(ApiError::Conflict(format!(
            "there are already {MAX_SOURCES} sources"
        )));
    }
    let token = if b.kind == "webhook" {
        Some(new_token()?)
    } else {
        None
    };
    let mut tx = state.pool.begin().await?;
    let hash = token.as_ref().map(|t| t.hash.as_str());
    let id = repo::create_source(&mut tx, &b.input(), hash, principal.user.id).await?;
    let source = repo::source(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &source_event("event_source.create", &source),
    )
    .await?;
    tx.commit().await?;
    let token = token.map(|t| t.plaintext);
    Ok((StatusCode::CREATED, Json(SourceWithToken { source, token })))
}

/// Change a source. Its token stays.
#[utoipa::path(put, path = "/api/v1/soc/sources/{id}", tag = "security events", request_body = SourceBody,
    responses((status = 200, body = SecuritySource), (status = 403), (status = 404), (status = 409), (status = 422)))]
pub async fn update_source(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<SourceBody>,
) -> ApiResult<Json<SecuritySource>> {
    principal.require(Permission::SecuritySourcesWrite)?;
    let b = b.check(&principal)?;
    let mut tx = state.pool.begin().await?;
    let old = repo::source(&mut tx, id).await?;
    if old.kind != b.kind {
        return Err(ApiError::validation(
            "the kind of a source cannot be changed",
        ));
    }
    repo::update_source(&mut tx, id, &b.input()).await?;
    let source = repo::source(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &source_event("event_source.update", &source),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(source))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IncidentSeverityBody {
    /// `low`, `medium`, `high`, `critical` or `off`.
    pub incident_severity: String,
}

/// Choose which events of a source open incidents, also for the source of an
/// integration.
#[utoipa::path(put, path = "/api/v1/soc/sources/{id}/incident-severity", tag = "security events",
    request_body = IncidentSeverityBody,
    responses((status = 200, body = SecuritySource), (status = 403), (status = 404), (status = 422)))]
pub async fn set_incident_severity(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
    Json(b): Json<IncidentSeverityBody>,
) -> ApiResult<Json<SecuritySource>> {
    principal.require(Permission::SecuritySourcesWrite)?;
    if !INCIDENT_SEVERITIES.contains(&b.incident_severity.as_str()) {
        return Err(bad_incident_severity());
    }
    let mut tx = state.pool.begin().await?;
    let source = repo::set_incident_severity(&mut tx, id, &b.incident_severity).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &source_event("event_source.update", &source),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(source))
}

/// Give a webhook a new token. The old one stops working at once.
#[utoipa::path(post, path = "/api/v1/soc/sources/{id}/token", tag = "security events",
    responses((status = 200, body = SourceWithToken), (status = 403), (status = 404), (status = 422)))]
pub async fn renew_token(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SourceWithToken>> {
    principal.require(Permission::SecuritySourcesWrite)?;
    let mut tx = state.pool.begin().await?;
    let source = repo::source(&mut tx, id).await?;
    if source.kind != "webhook" {
        return Err(ApiError::validation("only a webhook has a token"));
    }
    let token = new_token()?;
    repo::set_token(&mut tx, id, &token.hash).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &source_event("event_source.new_token", &source),
    )
    .await?;
    tx.commit().await?;
    let token = Some(token.plaintext);
    Ok(Json(SourceWithToken { source, token }))
}

/// Delete a source. Its events stay until their retention ends.
#[utoipa::path(delete, path = "/api/v1/soc/sources/{id}", tag = "security events",
    responses((status = 204), (status = 403), (status = 404)))]
pub async fn delete_source(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    principal.require(Permission::SecuritySourcesWrite)?;
    let mut tx = state.pool.begin().await?;
    let source = repo::source(&mut tx, id).await?;
    repo::delete_source(&mut tx, id).await?;
    invoker_audit::record(
        &mut *tx,
        &principal.actor(),
        &source_event("event_source.delete", &source),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// --------------------------------------------------------------- searching

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventPage {
    /// 1 to 200, 50 when omitted.
    pub limit: Option<i64>,
    /// `next` of the page before.
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Events {
    pub items: Vec<EventRow>,
    /// For the next page; `null` at the end.
    pub next: Option<String>,
}

fn check(mut f: EventFilter) -> ApiResult<EventFilter> {
    let (from, to) = f.period();
    if from >= to {
        return Err(ApiError::validation("the period must end after its start"));
    }
    for (name, v) in [
        ("search", &mut f.search),
        ("min_severity", &mut f.min_severity),
        ("category", &mut f.category),
        ("outcome", &mut f.outcome),
        ("username", &mut f.username),
        ("technique", &mut f.technique),
        ("rule_id", &mut f.rule_id),
        ("correlation_id", &mut f.correlation_id),
    ] {
        *v = v
            .take()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if v.as_ref()
            .is_some_and(|s| s.chars().count() > 255 || s.contains('\0'))
        {
            return Err(ApiError::validation(format!("{name} is too long")));
        }
    }
    if f.search
        .as_ref()
        .is_some_and(|s| !(2..=200).contains(&s.chars().count()))
    {
        return Err(ApiError::validation("search for 2 to 200 characters"));
    }
    let known =
        |v: &Option<String>, names: &[&str]| v.as_deref().is_none_or(|v| names.contains(&v));
    if !known(&f.min_severity, Severity::NAMES)
        || !known(&f.category, Category::NAMES)
        || !known(&f.outcome, Outcome::NAMES)
    {
        return Err(ApiError::validation(
            "unknown severity, category or outcome",
        ));
    }
    if f.technique
        .as_deref()
        .is_some_and(|t| !invoker_security_events::is_technique(t))
    {
        return Err(ApiError::validation(
            "a technique looks like T1110 or T1110.001",
        ));
    }
    Ok(f)
}

/// The place in the list, as text that says nothing to a client.
fn cursor(e: &EventRow) -> String {
    format!(
        "{}_{}",
        e.occurred_at.unix_timestamp_nanos() / 1000,
        e.id.simple()
    )
}

fn read_cursor(s: &str) -> Option<(OffsetDateTime, Uuid)> {
    let (at, id) = s.split_once('_')?;
    let micros: i64 = at.parse().ok()?;
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000).ok()?;
    Some((at, id.parse().ok()?))
}

/// Security events, newest first. Users limited to host groups see those of
/// their hosts.
#[utoipa::path(get, path = "/api/v1/soc/events", tag = "security events",
    params(EventFilter, EventPage), responses((status = 200, body = Events), (status = 403), (status = 422), (status = 429)))]
pub async fn events(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<EventFilter>,
    Query(page): Query<EventPage>,
) -> ApiResult<Json<Events>> {
    let allowed = principal.require_hosts(Permission::SecurityEventsRead)?;
    let f = check(f)?;
    let before = match page.cursor.as_deref().filter(|c| !c.is_empty()) {
        Some(c) => Some(read_cursor(c).ok_or_else(|| ApiError::validation("unknown cursor"))?),
        None => None,
    };
    let limit = page.limit.unwrap_or(50).clamp(1, 200);
    let _slot = slot(&state.search_slots).await?;
    let mut items = repo::search(&state.pool, &f, allowed, before, limit + 1).await?;
    let more = items.len() as i64 > limit;
    items.truncate(limit as usize);
    let next = items.last().filter(|_| more).map(cursor);
    Ok(Json(Events { items, next }))
}

/// Counts of the events that the same filter finds.
#[utoipa::path(get, path = "/api/v1/soc/events/summary", tag = "security events",
    params(EventFilter), responses((status = 200, body = EventSummary), (status = 403), (status = 422), (status = 429)))]
pub async fn events_summary(
    State(state): State<AppState>,
    principal: Principal,
    Query(f): Query<EventFilter>,
) -> ApiResult<Json<EventSummary>> {
    let allowed = principal.require_hosts(Permission::SecurityEventsRead)?;
    let f = check(f)?;
    let _slot = slot(&state.search_slots).await?;
    Ok(Json(repo::summary(&state.pool, &f, allowed).await?))
}

/// One event with everything that is known about it.
#[utoipa::path(get, path = "/api/v1/soc/events/{id}", tag = "security events",
    responses((status = 200, body = EventDetail), (status = 403), (status = 404)))]
pub async fn event(
    State(state): State<AppState>,
    principal: Principal,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<EventDetail>> {
    let allowed = principal.require_hosts(Permission::SecurityEventsRead)?;
    Ok(Json(repo::get(&state.pool, id, allowed).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        for (given, stored) in [
            ("10.0.0.5", "10.0.0.5/32"),
            (" 10.1.2.3/16 ", "10.1.0.0/16"),
            ("::ffff:10.0.0.5", "10.0.0.5/32"),
            ("2001:db8::1/64", "2001:db8::/64"),
            ("10.0.0.0/8", "10.0.0.0/8"),
        ] {
            assert_eq!(network(given).expect(given), stored);
        }
        for bad in [
            "",
            "x",
            "10.0.0.0/33",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.1/",
            "10.0.0.1/8/8",
        ] {
            assert!(network(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bodies() {
        let count = |s: &str| records(s.as_bytes()).map(|r| r.len());
        assert_eq!(count(r#"{"a": 1}"#), Ok(1));
        assert_eq!(count(r#"[{"a": 1}, {}]"#), Ok(2));
        assert_eq!(count("{\"a\": 1}\n{\"a\": 2}\n"), Ok(2));
        assert_eq!(count(""), Ok(0));
        assert!(count("hello").is_err());
        assert!(count(&"{}\n".repeat(MAX_BATCH + 1)).is_err());
    }
}
