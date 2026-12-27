//! Security incidents: which events belong together, how urgent they are, and
//! what people decided. Everything here follows fixed rules. See
//! docs/architecture/adr/0016-incidents.md.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use invoker_egress::is_public;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::repo::alerts::clip;
use crate::repo::security_events::time_of;
use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

/// An event joins an incident whose last event is at most this long ago.
const WINDOW_HOURS: i32 = 24;
/// Events kept as evidence with an incident. All are counted.
const MAX_EVIDENCE: i64 = 500;
/// What an incident can be recognised by.
const MAX_KEYS: usize = 50;

const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

fn rank(severity: &str) -> usize {
    SEVERITIES.iter().position(|s| *s == severity).unwrap_or(0)
}

/// `info` is no severity of an incident: a person may open one all the same.
fn at_least_low(severity: &str) -> &str {
    if rank(severity) == 0 { "low" } else { severity }
}

// ---------------------------------------------------------------- grouping

#[derive(Clone, Debug, FromRow)]
struct Event {
    id: Uuid,
    occurred_at: OffsetDateTime,
    source_id: Uuid,
    source_name: String,
    agent_id: Option<Uuid>,
    host: Option<String>,
    source_ip: Option<String>,
    username: Option<String>,
    severity: String,
    outcome: Option<String>,
    title: String,
    rule_id: Option<String>,
    techniques: Vec<String>,
    correlation_id: Option<String>,
}

impl Event {
    fn rule(&self) -> &str {
        self.rule_id.as_deref().unwrap_or(&self.title)
    }

    /// What it shares with others that belong to the same incident, and why.
    /// Always about one host, so that a busy address or rule does not pull
    /// everything into one incident.
    fn keys(&self) -> Vec<(&'static str, String)> {
        // The same host for all sources, however they write its name.
        let host = match (self.agent_id, &self.host) {
            (Some(id), _) => Some(id.to_string()),
            (None, Some(h)) => Some(h.to_lowercase()),
            _ => None,
        };
        let about = host
            .clone()
            .or_else(|| self.username.clone())
            .or_else(|| self.source_ip.clone())
            .unwrap_or_default();
        let mut out = vec![(
            "rule",
            format!("{}|{}|{about}", self.source_id, self.rule()),
        )];
        // Behind an internal address can be a proxy that everybody uses.
        let ip = self
            .source_ip
            .as_deref()
            .filter(|i| i.parse::<IpAddr>().is_ok_and(is_public));
        if let (Some(ip), Some(host)) = (ip, host) {
            out.push(("address", format!("{ip}|{host}")));
        }
        if let Some(c) = &self.correlation_id {
            out.push(("correlation", format!("{}|{c}|{about}", self.source_id)));
        }
        out
    }
}

fn stored_key((kind, value): &(&'static str, String)) -> String {
    use sha2::{Digest, Sha256};
    format!("{kind}:{}", &hex::encode(Sha256::digest(value))[..32])
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Placed {
    /// Events that were looked at.
    pub events: usize,
    pub opened: usize,
    pub muted: usize,
}

/// Put waiting events of one customer into incidents.
pub async fn place_waiting(pool: &PgPool, batch: i64) -> DbResult<Placed> {
    let mut tx = pool.begin().await?;
    // One worker at a time. The others have nothing to do here.
    let mine: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('security_incident_queue'))")
            .fetch_one(&mut *tx)
            .await?;
    if !mine {
        return Ok(Placed::default());
    }
    let tenant: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM security_incident_queue ORDER BY id LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?;
    let Some(tenant) = tenant else {
        return Ok(Placed::default());
    };
    lock_customer(&mut tx, tenant).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "DELETE FROM security_incident_queue WHERE id IN ( \
           SELECT id FROM security_incident_queue WHERE tenant_id = $1 ORDER BY id LIMIT $2) RETURNING event_id",
    )
    .bind(tenant)
    .bind(batch)
    .fetch_all(&mut *tx)
    .await?;
    let (mut out, _) = place(&mut tx, tenant, &ids, None).await?;
    out.events = ids.len();
    tx.commit().await?;
    Ok(out)
}

/// One at a time for each customer: two events that belong together must not
/// open two incidents, and the numbers have no gaps.
async fn lock_customer(conn: &mut PgConnection, tenant: Uuid) -> DbResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('incidents' || $1::text, 0))")
        .bind(tenant)
        .execute(conn)
        .await?;
    Ok(())
}

/// Open an incident with an event that a person chose, or find the one that
/// it belongs to. Returns the incident and whether it is new.
pub async fn open_from_event(
    conn: &mut PgConnection,
    event: Uuid,
    allowed: Option<&[Uuid]>,
    user: &str,
) -> DbResult<(Uuid, bool)> {
    let tenant: Uuid = load(conn, &[event], allowed)
        .await?
        .first()
        .map(|(t, _)| *t)
        .ok_or(DbError::NotFound)?;
    lock_customer(conn, tenant).await?;
    let (placed, touched) = place(conn, tenant, &[event], Some(user)).await?;
    let id = touched.into_iter().next().ok_or(DbError::NotFound)?;
    // It may be about a host that this person must not see.
    let seen: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM security_incidents WHERE id = $1 AND ($2::uuid[] IS NULL OR agent_id = ANY($2))",
    )
    .bind(id)
    .bind(allowed)
    .fetch_optional(conn)
    .await?;
    seen.ok_or(DbError::NotFound)?;
    Ok((id, placed.opened > 0))
}

#[derive(FromRow)]
struct Loaded {
    tenant_id: Uuid,
    #[sqlx(flatten)]
    event: Event,
}

async fn load(
    conn: &mut PgConnection,
    ids: &[Uuid],
    allowed: Option<&[Uuid]>,
) -> DbResult<Vec<(Uuid, Event)>> {
    let times: Vec<OffsetDateTime> = ids.iter().filter_map(|i| time_of(*i)).collect();
    let (Some(first), Some(last)) = (times.iter().min(), times.iter().max()) else {
        return Ok(vec![]);
    };
    let rows: Vec<Loaded> = sqlx::query_as(
        "SELECT e.tenant_id, e.id, e.occurred_at, e.source_id, s.name AS source_name, e.agent_id, e.host, \
           host(e.source_ip) AS source_ip, e.username, e.severity, e.outcome, e.title, e.rule_id, e.techniques, \
           e.correlation_id \
         FROM security_events e JOIN security_sources s ON s.id = e.source_id \
         WHERE e.id = ANY($1) AND e.occurred_at >= $2 AND e.occurred_at < $3 \
           AND ($4::uuid[] IS NULL OR e.agent_id = ANY($4)) ORDER BY e.occurred_at, e.id",
    )
    .bind(ids)
    .bind(first)
    .bind(*last + time::Duration::milliseconds(1))
    .bind(allowed)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| (r.tenant_id, r.event)).collect())
}

#[derive(FromRow)]
struct ActiveMute {
    id: Uuid,
    source_id: Uuid,
    rule: String,
    host: Option<String>,
    agent_id: Option<Uuid>,
}

impl ActiveMute {
    fn covers(&self, e: &Event) -> bool {
        self.source_id == e.source_id
            && self.rule == e.rule()
            && match (&self.host, self.agent_id, e.agent_id) {
                (None, ..) => true,
                (_, Some(a), Some(b)) => a == b,
                (Some(h), ..) => e
                    .host
                    .as_deref()
                    .is_some_and(|o| o.to_lowercase() == h.to_lowercase()),
            }
    }
}

/// The incident that counted this event without keeping it as evidence,
/// because it had enough. Without this a person would count it again.
async fn counted_only(conn: &mut PgConnection, tenant: Uuid, e: &Event) -> DbResult<Option<Uuid>> {
    let keys: Vec<String> = e.keys().iter().map(stored_key).collect();
    Ok(sqlx::query_scalar(
        "SELECT id FROM security_incidents WHERE tenant_id = $1 AND keys && $2 AND events > $3 \
           AND $4 BETWEEN first_event_at AND last_event_at ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant)
    .bind(keys)
    .bind(MAX_EVIDENCE)
    .bind(e.occurred_at)
    .fetch_optional(conn)
    .await?)
}

/// Returns the incidents that got events. `by`: a person wants an incident,
/// so no mute counts.
async fn place(
    conn: &mut PgConnection,
    tenant: Uuid,
    ids: &[Uuid],
    by: Option<&str>,
) -> DbResult<(Placed, HashSet<Uuid>)> {
    let mut out = Placed::default();
    let mut touched = HashSet::new();
    let events = load(conn, ids, None).await?;
    let mutes: Vec<ActiveMute> = if by.is_none() {
        sqlx::query_as(
            "SELECT id, source_id, rule, host, agent_id FROM security_mutes WHERE tenant_id = $1 AND until > now()",
        )
        .bind(tenant)
        .fetch_all(&mut *conn)
        .await?
    } else {
        vec![]
    };
    let mut hits: BTreeMap<Uuid, i64> = BTreeMap::new();
    for (_, e) in events.iter().filter(|(t, _)| *t == tenant) {
        if let Some(m) = mutes.iter().find(|m| m.covers(e)) {
            *hits.entry(m.id).or_default() += 1;
            out.muted += 1;
            continue;
        }
        let known: Option<Uuid> = sqlx::query_scalar(
            "SELECT x.incident_id FROM security_incident_events x JOIN security_incidents i ON i.id = x.incident_id \
             WHERE x.event_id = $1 AND i.tenant_id = $2 ORDER BY i.created_at DESC LIMIT 1",
        )
        .bind(e.id)
        .bind(tenant)
        .fetch_optional(&mut *conn)
        .await?;
        let known = match known {
            None if by.is_some() => counted_only(conn, tenant, e).await?,
            k => k,
        };
        if let Some(id) = known {
            touched.insert(id);
            continue;
        }
        let (id, new) = join_or_open(conn, tenant, e, by).await?;
        out.opened += usize::from(new);
        touched.insert(id);
    }
    for (id, n) in hits {
        sqlx::query("UPDATE security_mutes SET hits = hits + $2 WHERE id = $1")
            .bind(id)
            .bind(n)
            .execute(&mut *conn)
            .await?;
    }
    for id in &touched {
        rate(conn, *id).await?;
    }
    Ok((out, touched))
}

async fn join_or_open(
    conn: &mut PgConnection,
    tenant: Uuid,
    e: &Event,
    by: Option<&str>,
) -> DbResult<(Uuid, bool)> {
    let kinds = e.keys();
    let keys: Vec<String> = kinds.iter().map(stored_key).collect();
    let severity = at_least_low(&e.severity);
    let found: Option<(Uuid, Vec<String>, String)> = sqlx::query_as(
        "SELECT id, keys, severity FROM security_incidents \
         WHERE tenant_id = $1 AND status <> 'closed' AND keys && $2 \
           AND last_event_at > $3::timestamptz - make_interval(hours => $4) \
           AND first_event_at < $3::timestamptz + make_interval(hours => $4) \
         ORDER BY created_at LIMIT 1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(&keys)
    .bind(e.occurred_at)
    .bind(WINDOW_HOURS)
    .fetch_optional(&mut *conn)
    .await?;
    let (id, reason) = if let Some((id, mut has, old)) = found {
        let shared = keys.iter().position(|k| has.contains(k)).unwrap_or(0);
        for k in keys {
            if has.len() < MAX_KEYS && !has.contains(&k) {
                has.push(k);
            }
        }
        let worse = rank(severity) > rank(&old);
        sqlx::query(
            "UPDATE security_incidents SET keys = $2, events = events + 1, \
               first_event_at = least(first_event_at, $3), last_event_at = greatest(last_event_at, $3), \
               severity = CASE WHEN $4 THEN $5 ELSE severity END WHERE id = $1",
        )
        .bind(id)
        .bind(&has)
        .bind(e.occurred_at)
        .bind(worse)
        .bind(severity)
        .execute(&mut *conn)
        .await?;
        if worse {
            let text = format!("Severity raised from {old} to {severity}: {}", e.title);
            step(conn, id, None, "severity", &text).await?;
        }
        (id, kinds[shared].0)
    } else {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO security_incidents (tenant_id, number, title, severity, priority, host, agent_id, keys, \
               events, first_event_at, last_event_at) \
             SELECT $1, 1 + COALESCE((SELECT max(number) FROM security_incidents WHERE tenant_id = $1), 0), \
               $2, $3, 0, $4, $5, $6, 1, $7, $7 RETURNING id",
        )
        .bind(tenant)
        .bind(clip(&e.title, 300))
        .bind(severity)
        .bind(&e.host)
        .bind(e.agent_id)
        .bind(&keys)
        .bind(e.occurred_at)
        .fetch_one(&mut *conn)
        .await?;
        let text = if by.is_some() {
            "Opened from an event"
        } else {
            "Opened by the first event"
        };
        step(conn, id, by, "opened", text).await?;
        (id, if by.is_some() { "person" } else { "first" })
    };
    sqlx::query(
        "INSERT INTO security_incident_events (incident_id, event_id, occurred_at, reason, source_name, severity, \
           title, host, source_ip, username, outcome, rule_id, techniques) \
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11, $12, $13 \
         WHERE (SELECT count(*) FROM security_incident_events WHERE incident_id = $1) < $14 \
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(e.id)
    .bind(e.occurred_at)
    .bind(reason)
    .bind(&e.source_name)
    .bind(&e.severity)
    .bind(&e.title)
    .bind(&e.host)
    .bind(&e.source_ip)
    .bind(&e.username)
    .bind(&e.outcome)
    .bind(&e.rule_id)
    .bind(&e.techniques)
    .bind(MAX_EVIDENCE)
    .execute(conn)
    .await?;
    Ok((id, reason == "first" || reason == "person"))
}

// ---------------------------------------------------------------- priority

/// One part of a priority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Reason {
    pub points: i16,
    pub text: String,
}

#[derive(Debug, Default, FromRow)]
struct Facts {
    severity: String,
    events: i64,
    rules: i64,
    criticality: Option<String>,
    kev: i64,
    critical: i64,
}

/// How urgent it is, from 0 to 100, as a sum that a person can follow.
fn priority(f: &Facts) -> Vec<Reason> {
    let mut out = vec![];
    let mut add = |points, text: String| out.push(Reason { points, text });
    add(
        match f.severity.as_str() {
            "critical" => 65,
            "high" => 50,
            "medium" => 35,
            _ => 20,
        },
        format!("Severity {}", f.severity),
    );
    if f.events >= 10 {
        let points = if f.events >= 100 { 10 } else { 5 };
        add(
            points,
            format!("{} events or more", if points == 10 { 100 } else { 10 }),
        );
    }
    if f.rules > 1 {
        add(5, "Different rules reported it".into());
    }
    match f.criticality.as_deref() {
        Some("critical") => add(10, "The host is critical".into()),
        Some("high") => add(5, "The criticality of the host is high".into()),
        _ => {}
    }
    let cves = |n: i64| if n == 1 { "1 open CVE" } else { "open CVEs" };
    if f.kev > 0 {
        let what = cves(f.kev);
        add(
            10,
            format!("The host has {what} that attackers are known to use (CISA KEV)"),
        );
    } else if f.critical > 0 {
        let what = cves(f.critical);
        add(5, format!("The host has {what} of critical risk"));
    }
    out
}

async fn rate(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    let f: Facts = sqlx::query_as(
        "SELECT i.severity, i.events, \
           (SELECT count(DISTINCT COALESCE(x.rule_id, x.title)) FROM security_incident_events x \
             WHERE x.incident_id = i.id) AS rules, \
           a.criticality, COALESCE(v.kev, 0) AS kev, COALESCE(v.critical, 0) AS critical \
         FROM security_incidents i LEFT JOIN agents a ON a.id = i.agent_id \
         LEFT JOIN LATERAL (SELECT count(DISTINCT v.cve_id) FILTER (WHERE c.kev) AS kev, \
             count(DISTINCT v.cve_id) FILTER (WHERE v.risk_level = 'critical') AS critical \
           FROM vulnerability_assessments v JOIN cves c ON c.id = v.cve_id \
           WHERE v.agent_id = i.agent_id AND v.resolved_at IS NULL AND v.exception_id IS NULL \
             AND v.state IN ('vulnerable', 'potentially_affected')) v ON TRUE \
         WHERE i.id = $1",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    let reasons = priority(&f);
    let sum: i16 = reasons.iter().map(|r| r.points).sum();
    sqlx::query("UPDATE security_incidents SET priority = $2, reasons = $3 WHERE id = $1")
        .bind(id)
        .bind(sum.min(100))
        .bind(Json(&reasons))
        .execute(conn)
        .await?;
    Ok(())
}

/// Add to the record of an incident. `actor` is `None` for the platform.
pub async fn step(
    conn: &mut PgConnection,
    id: Uuid,
    actor: Option<&str>,
    kind: &str,
    text: &str,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO security_incident_steps (incident_id, actor_name, kind, text) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(actor)
    .bind(kind)
    .bind(clip(text, 16_000))
    .execute(conn)
    .await?;
    Ok(())
}

// ----------------------------------------------------------------- reading

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Incident {
    pub id: Uuid,
    pub number: i32,
    pub title: String,
    pub severity: String,
    /// `new`, `investigating`, `contained` or `closed`.
    pub status: String,
    /// Of a closed one: `true_positive`, `false_positive` or `benign`.
    pub verdict: Option<String>,
    pub priority: i16,
    pub host: Option<String>,
    pub agent_id: Option<Uuid>,
    pub assignee_id: Option<Uuid>,
    pub assignee: Option<String>,
    pub events: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub first_event_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_event_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub closed_at: Option<OffsetDateTime>,
}

const COLUMNS: &str = "i.id, i.number, i.title, i.severity, i.status, i.verdict, i.priority, i.host, i.agent_id, \
     i.assignee_id, COALESCE(NULLIF(u.display_name, ''), u.username) AS assignee, i.events, i.first_event_at, i.last_event_at, i.created_at, i.closed_at";
const FROM: &str = "FROM security_incidents i LEFT JOIN users u ON u.id = i.assignee_id";

#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IncidentFilter {
    /// `new`, `investigating`, `contained`, `closed`, or `open` for all that
    /// are not closed.
    pub status: Option<String>,
    pub severity: Option<String>,
    pub verdict: Option<String>,
    /// Only those that nobody has.
    pub unassigned: Option<bool>,
    pub assignee_id: Option<Uuid>,
    pub agent_id: Option<Uuid>,
    /// Part of the title or host, or the number.
    pub search: Option<String>,
}

/// Open ones first, by priority; closed ones by time.
pub async fn list(
    pool: &PgPool,
    f: &IncidentFilter,
    allowed: Option<&[Uuid]>,
    page: PageRequest,
) -> DbResult<Page<Incident>> {
    const WHERE: &str = "($1::uuid[] IS NULL OR i.agent_id = ANY($1)) \
         AND ($2::text IS NULL OR i.status = $2 OR ($2 = 'open' AND i.status <> 'closed')) \
         AND ($3::text IS NULL OR i.severity = $3) AND ($4::text IS NULL OR i.verdict = $4) \
         AND (NOT $5 OR i.assignee_id IS NULL) AND ($6::uuid IS NULL OR i.assignee_id = $6) \
         AND ($7::uuid IS NULL OR i.agent_id = $7) \
         AND ($8::text IS NULL OR i.title ILIKE $8 OR i.host ILIKE $8 OR i.number::text = $9)";
    macro_rules! filter {
        ($q:expr) => {
            $q.bind(allowed)
                .bind(f.status.as_deref())
                .bind(f.severity.as_deref())
                .bind(f.verdict.as_deref())
                .bind(f.unassigned.unwrap_or(false))
                .bind(f.assignee_id)
                .bind(f.agent_id)
                .bind(f.search.as_deref().map(like_pattern))
                .bind(f.search.as_deref().map(|s| s.trim_start_matches('#')))
        };
    }
    let page = page.clamped();
    let total = filter!(sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM security_incidents i WHERE {WHERE}"
    ))))
    .fetch_one(pool)
    .await?;
    let items = filter!(sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE {WHERE} \
         ORDER BY i.status = 'closed', CASE WHEN i.status <> 'closed' THEN i.priority END DESC, \
           COALESCE(i.closed_at, i.last_event_at) DESC, i.id LIMIT $10 OFFSET $11"
    ))))
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Evidence {
    pub event_id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub occurred_at: OffsetDateTime,
    /// Why it belongs here: `first`, `rule` (the same rule on the same host),
    /// `address` (the same outside address on the same host), `correlation`
    /// (its source says so) or `person`.
    pub reason: String,
    pub source_name: String,
    pub severity: String,
    pub title: String,
    pub host: Option<String>,
    pub source_ip: Option<String>,
    pub username: Option<String>,
    pub outcome: Option<String>,
    pub rule_id: Option<String>,
    pub techniques: Vec<String>,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Step {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub at: OffsetDateTime,
    /// Empty: the platform.
    pub actor_name: Option<String>,
    pub kind: String,
    pub text: String,
}

/// An earlier incident of the same kind, and what became of it.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Earlier {
    pub id: Uuid,
    pub number: i32,
    pub title: String,
    pub verdict: Option<String>,
    /// It had every rule that this one has. Otherwise only some of them, or
    /// the same outside address.
    pub same_rules: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub closed_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct IncidentDetail {
    pub incident: Incident,
    /// What the priority is made of.
    pub reasons: Vec<Reason>,
    /// The first 500 events that joined, the latest on top.
    pub evidence: Vec<Evidence>,
    pub steps: Vec<Step>,
    pub earlier: Vec<Earlier>,
}

pub async fn get(pool: &PgPool, id: Uuid, allowed: Option<&[Uuid]>) -> DbResult<IncidentDetail> {
    let incident: Incident = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE i.id = $1 AND ($2::uuid[] IS NULL OR i.agent_id = ANY($2))"
    )))
    .bind(id)
    .bind(allowed)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)?;
    let Json(reasons) = sqlx::query_scalar("SELECT reasons FROM security_incidents WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await?;
    // All about the host of the incident, so whoever sees one may see the other.
    let evidence = sqlx::query_as(
        "SELECT x.event_id, x.occurred_at, x.reason, x.source_name, x.severity, x.title, x.host, \
           host(x.source_ip) AS source_ip, x.username, x.outcome, x.rule_id, x.techniques \
         FROM security_incident_events x WHERE x.incident_id = $1 \
         ORDER BY x.occurred_at DESC, x.event_id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    let steps = sqlx::query_as(
        "SELECT at, actor_name, kind, text FROM security_incident_steps WHERE incident_id = $1 ORDER BY id DESC LIMIT 500",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    let earlier = sqlx::query_as(
        "SELECT o.id, o.number, o.title, o.verdict, o.closed_at, \
           cardinality(i.keys) < $3 AND NOT EXISTS (SELECT 1 FROM unnest(i.keys) k \
             WHERE k LIKE 'rule:%' AND k <> ALL(o.keys)) AS same_rules \
         FROM security_incidents o \
           JOIN security_incidents i ON i.id = $1 \
         WHERE o.tenant_id = i.tenant_id AND o.id <> i.id AND o.status = 'closed' AND o.keys && i.keys \
           AND ($2::uuid[] IS NULL OR o.agent_id = ANY($2)) ORDER BY o.closed_at DESC LIMIT 5",
    )
    .bind(id)
    .bind(allowed)
    // With all places taken, a rule can be missing.
    .bind(MAX_KEYS as i32)
    .fetch_all(pool)
    .await?;
    Ok(IncidentDetail {
        incident,
        reasons,
        evidence,
        steps,
        earlier,
    })
}

/// Events of an incident that differ only in their time.
#[derive(Clone, Debug, FromRow)]
pub struct EventGroup {
    /// The first of them.
    pub event_id: Uuid,
    pub events: i64,
    pub first_at: OffsetDateTime,
    pub last_at: OffsetDateTime,
    pub source_name: String,
    pub severity: String,
    pub title: String,
    pub host: Option<String>,
    pub source_ip: Option<String>,
    pub username: Option<String>,
    pub outcome: Option<String>,
    pub rule_id: Option<String>,
    pub techniques: Vec<String>,
}

/// The evidence of an incident in groups, the most severe first, and among
/// these what succeeded. Also how many groups there are.
pub async fn event_groups(pool: &PgPool, id: Uuid, limit: i64) -> DbResult<(Vec<EventGroup>, i64)> {
    let groups = sqlx::query_as(
        "SELECT (array_agg(event_id ORDER BY occurred_at, event_id))[1] AS event_id, count(*) AS events, \
           min(occurred_at) AS first_at, max(occurred_at) AS last_at, source_name, severity, title, host, \
           host(source_ip) AS source_ip, username, outcome, rule_id, techniques \
         FROM security_incident_events WHERE incident_id = $1 \
         GROUP BY source_name, severity, title, host, source_ip, username, outcome, rule_id, techniques \
         ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low'], severity) NULLS LAST, \
           COALESCE(outcome IN ('success', 'allowed'), false) DESC, count(*) DESC, min(occurred_at), 1 LIMIT $2",
    )
    .bind(id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT DISTINCT source_name, severity, title, host, source_ip, username, outcome, \
           rule_id, techniques FROM security_incident_events WHERE incident_id = $1) g",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok((groups, total))
}

/// Figures about the kept events of an incident.
#[derive(Clone, Debug, FromRow)]
pub struct Figures {
    pub kept: i64,
    /// Or allowed.
    pub succeeded: i64,
    /// Or blocked.
    pub failed: i64,
    pub users: i64,
    pub addresses: i64,
    pub rules: i64,
}

pub async fn figures(pool: &PgPool, id: Uuid) -> DbResult<Figures> {
    Ok(sqlx::query_as(
        "SELECT count(*) AS kept, count(*) FILTER (WHERE outcome IN ('success', 'allowed')) AS succeeded, \
           count(*) FILTER (WHERE outcome IN ('failure', 'blocked')) AS failed, count(DISTINCT username) AS users, \
           count(DISTINCT source_ip) AS addresses, count(DISTINCT COALESCE(rule_id, title)) AS rules \
         FROM security_incident_events WHERE incident_id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?)
}

/// The host of an incident, if it is enrolled.
pub async fn host_of(pool: &PgPool, id: Uuid) -> DbResult<Option<Uuid>> {
    sqlx::query_scalar("SELECT agent_id FROM security_incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(DbError::NotFound)
}

// ---------------------------------------------------------------- deciding

/// One incident, locked against changes by others.
pub async fn lock(
    conn: &mut PgConnection,
    id: Uuid,
    allowed: Option<&[Uuid]>,
) -> DbResult<Incident> {
    sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {COLUMNS} {FROM} WHERE i.id = $1 AND ($2::uuid[] IS NULL OR i.agent_id = ANY($2)) FOR UPDATE OF i"
    )))
    .bind(id)
    .bind(allowed)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

/// `verdict` belongs to `closed`, and to nothing else.
pub async fn set_status(
    conn: &mut PgConnection,
    id: Uuid,
    status: &str,
    verdict: Option<&str>,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE security_incidents SET status = $2, verdict = $3, \
           closed_at = CASE WHEN $2 = 'closed' THEN now() END WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(verdict)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

pub async fn assign(conn: &mut PgConnection, id: Uuid, user: Option<Uuid>) -> DbResult<()> {
    sqlx::query("UPDATE security_incidents SET assignee_id = $2 WHERE id = $1")
        .bind(id)
        .bind(user)
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Assignee {
    pub id: Uuid,
    pub name: String,
}

/// People of the customer who may see and work on an incident about this
/// host.
pub async fn assignees(
    conn: &mut PgConnection,
    tenant: Uuid,
    agent: Option<Uuid>,
) -> DbResult<Vec<Assignee>> {
    Ok(sqlx::query_as(
        "SELECT u.id, COALESCE(NULLIF(u.display_name, ''), u.username) AS name FROM users u WHERE u.is_active AND u.tenant_id = $1 \
           AND 2 = (SELECT count(DISTINCT p.permission_code) FROM user_roles r \
             JOIN role_permissions p ON p.role_id = r.role_id \
             WHERE r.user_id = u.id AND p.permission_code IN ('security_events.read', 'incidents.write')) \
           AND (NOT u.restricted_to_groups OR EXISTS (SELECT 1 FROM user_host_groups g \
             JOIN host_group_members m ON m.group_id = g.group_id WHERE g.user_id = u.id AND m.agent_id = $2)) \
         ORDER BY 2 LIMIT 500",
    )
    .bind(tenant)
    .bind(agent)
    .fetch_all(conn)
    .await?)
}

// ------------------------------------------------------------------- mutes

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Mute {
    pub id: Uuid,
    pub source_name: String,
    pub rule: String,
    pub title: String,
    /// Empty: on every host.
    pub host: Option<String>,
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub until: OffsetDateTime,
    /// Events that opened no incident because of it.
    pub hits: i64,
    pub creator_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
}

const MUTES: &str = "SELECT m.id, s.name AS source_name, m.rule, m.title, m.host, m.reason, m.until, m.hits, \
     m.creator_name, m.created_at FROM security_mutes m JOIN security_sources s ON s.id = m.source_id";

/// Those that still count.
pub async fn mutes(pool: &PgPool) -> DbResult<Vec<Mute>> {
    Ok(sqlx::query_as(AssertSqlSafe(format!(
        "{MUTES} WHERE m.until > now() ORDER BY m.until, m.id LIMIT 500"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn mute(conn: &mut PgConnection, id: Uuid) -> DbResult<Mute> {
    sqlx::query_as(AssertSqlSafe(format!("{MUTES} WHERE m.id = $1")))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound)
}

/// Mute the rule of an event, on its host or everywhere.
pub async fn create_mute(
    conn: &mut PgConnection,
    event: Uuid,
    every_host: bool,
    days: i32,
    reason: &str,
    user: &str,
) -> DbResult<Uuid> {
    let events = load(conn, &[event], None).await?;
    let (tenant, e) = events.first().ok_or(DbError::NotFound)?;
    let host = e.host.as_deref().filter(|_| !every_host);
    if host.is_none() && !every_host {
        return Err(DbError::Conflict(
            "the event names no host; mute the rule on every host".into(),
        ));
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO security_mutes (tenant_id, source_id, rule, title, host, reason, until, creator_name, agent_id) \
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(days => $7), $8, $9) RETURNING id",
    )
    .bind(tenant)
    .bind(e.source_id)
    .bind(e.rule())
    .bind(clip(&e.title, 300))
    .bind(host)
    .bind(reason)
    .bind(days)
    .bind(user)
    .bind(e.agent_id.filter(|_| host.is_some()))
    .fetch_one(conn)
    .await?)
}

pub async fn delete_mute(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query("DELETE FROM security_mutes WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

// --------------------------------------------------------------- alerting

#[derive(Debug, FromRow)]
pub struct Open {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub number: i32,
    pub title: String,
    pub severity: String,
    pub priority: i16,
    pub host: Option<String>,
    pub agent_id: Option<Uuid>,
}

/// Alerts about incidents for one customer in an hour. Critical ones have
/// as many places of their own, so that others cannot take them.
pub const ALERTS_PER_HOUR: i64 = 20;

/// All that are not closed, the most urgent first.
pub async fn open(conn: &mut PgConnection) -> DbResult<Vec<Open>> {
    Ok(sqlx::query_as(
        "SELECT id, tenant_id, number, title, severity, priority, host, agent_id \
         FROM security_incidents WHERE status <> 'closed' ORDER BY priority DESC, number",
    )
    .fetch_all(conn)
    .await?)
}

/// Alerts of this kind in the last hour, for each customer and for critical
/// ones and others.
pub async fn alerts_in_the_last_hour(
    conn: &mut PgConnection,
    kind: &str,
) -> DbResult<Vec<(Uuid, bool, i64)>> {
    Ok(sqlx::query_as(
        "SELECT tenant_id, severity = 'critical', count(*) FROM alert_events \
         WHERE kind = $1 AND recovery_of IS NULL AND created_at > now() - interval '1 hour' GROUP BY 1, 2",
    )
    .bind(kind)
    .fetch_all(conn)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(host: Option<&str>, ip: Option<&str>) -> Event {
        Event {
            id: Uuid::nil(),
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            source_id: Uuid::nil(),
            source_name: "Wazuh".into(),
            agent_id: None,
            host: host.map(str::to_owned),
            source_ip: ip.map(str::to_owned),
            username: None,
            severity: "high".into(),
            outcome: None,
            title: "Login refused".into(),
            rule_id: Some("5710".into()),
            techniques: vec![],
            correlation_id: None,
        }
    }

    #[test]
    fn what_belongs_together() {
        let kinds = |e: &Event| e.keys().into_iter().map(|k| k.0).collect::<Vec<_>>();
        assert_eq!(
            kinds(&event(Some("web-1"), Some("8.8.8.8"))),
            ["rule", "address"]
        );
        // Everybody may come through the same proxy.
        assert_eq!(kinds(&event(Some("web-1"), Some("10.0.0.1"))), ["rule"]);
        assert_eq!(kinds(&event(None, Some("8.8.8.8"))), ["rule"]);
        let keys = |h| stored_key(&event(Some(h), None).keys()[0]);
        assert_eq!(keys("web-1"), keys("WEB-1"));
        assert_ne!(keys("web-1"), keys("web-2"));
    }

    #[test]
    fn a_priority_is_a_sum_of_reasons() {
        let mut f = Facts {
            severity: "high".into(),
            events: 1,
            rules: 1,
            ..Facts::default()
        };
        let sum = |f: &Facts| priority(f).iter().map(|r| r.points).sum::<i16>();
        assert_eq!(sum(&f), 50);
        f.criticality = Some("critical".into());
        f.kev = 2;
        f.critical = 5;
        assert_eq!(sum(&f), 70);
        f.severity = "critical".into();
        f.events = 1000;
        f.rules = 3;
        assert_eq!(sum(&f), 100);
    }
}
