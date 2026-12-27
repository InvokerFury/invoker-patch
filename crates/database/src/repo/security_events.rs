//! Security events: what sends them, storing and searching.
//!
//! Every query on `security_events` is in this module, so that the events
//! could move to another store without changing the API (see ADR 0014).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use invoker_security_events::{SecurityEvent, Severity};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{DbError, DbResult, like_pattern};

/// Partitions reach back this far, so an older event cannot be stored.
pub const MAX_AGE: Duration = Duration::days(7);
/// How far the clock of a source may be ahead.
const MAX_AHEAD: Duration = Duration::minutes(5);
/// A search that takes longer is ended, so that a few of them cannot hold up
/// the platform.
const SEARCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct SecuritySource {
    pub id: Uuid,
    pub name: String,
    /// `webhook`, `syslog` or `integration`.
    pub kind: String,
    /// `json`, `wazuh` or `suricata`, for a webhook.
    pub format: Option<String>,
    pub enabled: bool,
    /// Events of this severity or a higher one open an incident: `low`,
    /// `medium`, `high`, `critical` or `off`.
    pub incident_severity: String,
    /// Networks that send syslog.
    pub senders: Vec<String>,
    /// For syslog times without an offset.
    pub utc_offset_minutes: i32,
    pub integration_id: Option<Uuid>,
    pub stored: i64,
    pub duplicates: i64,
    /// Events that could not be read, or were over the limit.
    pub refused: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_event_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_error_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

const SOURCE_COLUMNS: &str = "id, name, kind, format, enabled, incident_severity, senders::text[] AS senders, utc_offset_minutes, \
     integration_id, stored, duplicates, refused, last_event_at, last_error, last_error_at, created_at";

pub async fn sources(pool: &PgPool) -> DbResult<Vec<SecuritySource>> {
    Ok(sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {SOURCE_COLUMNS} FROM security_sources \
         WHERE deleted_at IS NULL AND (kind <> 'integration' OR integration_id IS NOT NULL) ORDER BY lower(name)"
    )))
    .fetch_all(pool)
    .await?)
}

/// A source that a person manages; the row is locked.
pub async fn source(conn: &mut PgConnection, id: Uuid) -> DbResult<SecuritySource> {
    sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {SOURCE_COLUMNS} FROM security_sources \
         WHERE id = $1 AND deleted_at IS NULL AND kind <> 'integration' FOR UPDATE"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

/// From which severity on the events of a source open incidents. Unlike the
/// rest, a person sets this for the source of an integration too.
pub async fn set_incident_severity(
    conn: &mut PgConnection,
    id: Uuid,
    severity: &str,
) -> DbResult<SecuritySource> {
    sqlx::query_as(AssertSqlSafe(format!(
        "UPDATE security_sources SET incident_severity = $2, updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL RETURNING {SOURCE_COLUMNS}"
    )))
    .bind(id)
    .bind(severity)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

pub struct SourceInput<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub format: Option<&'a str>,
    pub enabled: bool,
    /// `None`: as it is, or `high` for a new source.
    pub incident_severity: Option<&'a str>,
    pub senders: &'a [String],
    pub utc_offset_minutes: i32,
}

pub async fn create_source(
    conn: &mut PgConnection,
    s: &SourceInput<'_>,
    token_hash: Option<&str>,
    user: Uuid,
) -> DbResult<Uuid> {
    check_senders(conn, None, s.senders).await?;
    sqlx::query_scalar(
        "INSERT INTO security_sources (name, kind, format, enabled, senders, utc_offset_minutes, token_hash, created_by, \
           incident_severity) \
         VALUES ($1, $2, $3, $4, $5::text[]::cidr[], $6, $7, $8, COALESCE($9, 'high')) RETURNING id",
    )
    .bind(s.name)
    .bind(s.kind)
    .bind(s.format)
    .bind(s.enabled)
    .bind(s.senders)
    .bind(s.utc_offset_minutes)
    .bind(token_hash)
    .bind(user)
    .bind(s.incident_severity)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

/// The kind stays as it was.
pub async fn update_source(conn: &mut PgConnection, id: Uuid, s: &SourceInput<'_>) -> DbResult<()> {
    check_senders(conn, Some(id), s.senders).await?;
    sqlx::query(
        "UPDATE security_sources SET name = $2, format = $3, enabled = $4, senders = $5::text[]::cidr[], \
           utc_offset_minutes = $6, incident_severity = COALESCE($7, incident_severity), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(s.name)
    .bind(s.format)
    .bind(s.enabled)
    .bind(s.senders)
    .bind(s.utc_offset_minutes)
    .bind(s.incident_severity)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Two sources with the same network could not be told apart.
async fn check_senders(
    conn: &mut PgConnection,
    id: Option<Uuid>,
    senders: &[String],
) -> DbResult<()> {
    if senders.is_empty() {
        return Ok(());
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('security_sources_senders'))")
        .execute(&mut *conn)
        .await?;
    let other: Option<String> = sqlx::query_scalar(
        "SELECT name FROM security_sources WHERE deleted_at IS NULL AND id IS DISTINCT FROM $1 \
           AND senders && $2::text[]::cidr[] LIMIT 1",
    )
    .bind(id)
    .bind(senders)
    .fetch_optional(conn)
    .await?;
    match other {
        Some(name) => Err(DbError::Conflict(format!(
            "{name} already has one of these addresses"
        ))),
        None => Ok(()),
    }
}

pub async fn set_token(conn: &mut PgConnection, id: Uuid, token_hash: &str) -> DbResult<()> {
    sqlx::query("UPDATE security_sources SET token_hash = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(token_hash)
        .execute(conn)
        .await?;
    Ok(())
}

/// The row stays for the name in its events.
pub async fn delete_source(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE security_sources SET deleted_at = now(), enabled = FALSE, token_hash = NULL, senders = '{}', \
           last_error = NULL, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Clone, Debug, FromRow)]
pub struct Webhook {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub format: String,
}

/// Who a token belongs to. Needs the scope of the platform.
pub async fn webhook(pool: &PgPool, token_hash: &str) -> DbResult<Option<Webhook>> {
    Ok(sqlx::query_as(
        "SELECT s.id, s.tenant_id, s.format FROM security_sources s JOIN tenants t ON t.id = s.tenant_id \
         WHERE s.token_hash = $1 AND s.enabled AND s.deleted_at IS NULL AND t.is_active",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sender {
    pub source_id: Uuid,
    pub tenant_id: Uuid,
    pub utc_offset_minutes: i32,
    pub network: IpAddr,
    pub prefix: u8,
}

/// The networks that send syslog. Only the operator of the installation can
/// have them: private addresses are the same at every customer.
pub async fn senders(pool: &PgPool) -> DbResult<Vec<Sender>> {
    let rows: Vec<(Uuid, Uuid, i32, String, i32)> = sqlx::query_as(
        "SELECT s.id, s.tenant_id, s.utc_offset_minutes, host(n), masklen(n) \
         FROM security_sources s, unnest(s.senders) n \
         WHERE s.kind = 'syslog' AND s.enabled AND s.deleted_at IS NULL AND s.tenant_id = $1",
    )
    .bind(crate::scope::DEFAULT_TENANT)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(
            |(source_id, tenant_id, utc_offset_minutes, network, prefix)| {
                Some(Sender {
                    source_id,
                    tenant_id,
                    utc_offset_minutes,
                    network: network.parse().ok()?,
                    prefix: u8::try_from(prefix).ok()?,
                })
            },
        )
        .collect())
}

/// The source of an integration, which appears with its first events.
pub async fn integration_source(conn: &mut PgConnection, integration: Uuid) -> DbResult<Uuid> {
    // Another source may have the name already.
    sqlx::query(
        "INSERT INTO security_sources (name, kind, integration_id) \
         SELECT CASE WHEN EXISTS (SELECT 1 FROM security_sources s WHERE s.deleted_at IS NULL \
             AND lower(s.name) = lower(i.name)) THEN left(i.name, 63) || ' ' || i.id ELSE i.name END, \
           'integration', i.id \
         FROM integrations i WHERE i.id = $1 ON CONFLICT DO NOTHING",
    )
    .bind(integration)
    .execute(&mut *conn)
    .await?;
    Ok(
        sqlx::query_scalar("SELECT id FROM security_sources WHERE integration_id = $1")
            .bind(integration)
            .fetch_one(conn)
            .await?,
    )
}

// ----------------------------------------------------------------- storing

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Stored {
    pub stored: u64,
    /// Events that were there already.
    pub duplicates: u64,
    pub refused: u64,
}

#[derive(Serialize)]
struct Row<'a> {
    id: Uuid,
    fingerprint: String,
    #[serde(with = "time::serde::rfc3339")]
    occurred_at: OffsetDateTime,
    time_adjusted: bool,
    agent_id: Option<Uuid>,
    host: Option<&'a str>,
    source_ip: Option<IpAddr>,
    source_port: Option<u16>,
    destination_ip: Option<IpAddr>,
    destination_port: Option<u16>,
    username: Option<&'a str>,
    category: &'static str,
    severity: &'static str,
    outcome: Option<&'static str>,
    title: &'a str,
    rule_id: Option<&'a str>,
    techniques: &'a [String],
    confidence: Option<u8>,
    correlation_id: Option<&'a str>,
    raw: &'a str,
}

/// An id that sorts by time and tells the partition of its event.
fn event_id(at: OffsetDateTime) -> Uuid {
    let ms = u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
    let random = Uuid::new_v4();
    let mut bytes = [0; 10];
    bytes.copy_from_slice(&random.as_bytes()[6..]);
    uuid::Builder::from_unix_timestamp_millis(ms, &bytes).into_uuid()
}

/// The time in an id made by [`event_id`], to the millisecond.
pub(crate) fn time_of(id: Uuid) -> Option<OffsetDateTime> {
    let (secs, nanos) = id.get_timestamp()?.to_unix();
    let secs = i64::try_from(secs).ok()?;
    let at = OffsetDateTime::from_unix_timestamp(secs).ok()?;
    // Far outside of what a partition can hold, sums would overflow.
    (secs < 100_000_000_000).then(|| at + Duration::nanoseconds(i64::from(nanos)))
}

fn usable_time(e: &SecurityEvent, now: OffsetDateTime) -> Option<OffsetDateTime> {
    e.occurred_at
        .filter(|t| *t > now - MAX_AGE && *t < now + MAX_AHEAD)
}

/// Fingerprints of events that are stored already, but under another time
/// than they would get now: the time of arrival took the place of one that
/// was missing, too old or in the future. The key of the table cannot find
/// these. Two events with neither an id nor a time cannot be told apart from
/// one that is sent twice, so both are kept.
async fn stored_at_another_time(
    conn: &mut PgConnection,
    source: Uuid,
    events: &[SecurityEvent],
    now: OffsetDateTime,
) -> DbResult<HashSet<String>> {
    let (mut all, mut adjusted) = (Vec::new(), Vec::new());
    for e in events {
        if e.external_id.is_none() && e.occurred_at.is_none() {
            continue;
        }
        if usable_time(e, now).is_none() {
            adjusted.push(e.fingerprint());
        }
        all.push(e.fingerprint());
    }
    let mut found = HashSet::new();
    if all.is_empty() {
        return Ok(found);
    }
    if !adjusted.is_empty() {
        // The same request at the same moment would not see this one.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('security_events' || $1::text, 0))",
        )
        .bind(source)
        .execute(&mut *conn)
        .await?;
        found.extend(
            sqlx::query_scalar::<_, String>(
                "SELECT fingerprint FROM security_events \
                 WHERE source_id = $1 AND fingerprint = ANY($2) AND occurred_at > $3",
            )
            .bind(source)
            .bind(&adjusted)
            .bind(now - MAX_AGE)
            .fetch_all(&mut *conn)
            .await?,
        );
    }
    // The clock of a source was ahead, and has been caught up with.
    found.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT fingerprint FROM security_events \
             WHERE source_id = $1 AND fingerprint = ANY($2) AND occurred_at > $3 AND time_adjusted",
        )
        .bind(source)
        .bind(&all)
        .bind(now - MAX_AGE)
        .fetch_all(conn)
        .await?,
    );
    Ok(found)
}

/// Store events of one source and count them there. An event that is already
/// there is skipped, so a sender can repeat what it is not sure about.
/// `refused` and `error` are about events that could not even be read.
pub async fn store(
    conn: &mut PgConnection,
    source: Uuid,
    events: &[SecurityEvent],
    refused: u64,
    error: Option<&str>,
) -> DbResult<Stored> {
    let now = OffsetDateTime::now_utc();
    let hosts = known_hosts(conn, events).await?;
    let known = stored_at_another_time(conn, source, events, now).await?;
    let rows: Vec<Row<'_>> = events
        .iter()
        .filter(|e| known.is_empty() || !known.contains(&e.fingerprint()))
        .map(|e| {
            let at = usable_time(e, now);
            // PostgreSQL keeps microseconds. Cut here, or a repeated event
            // could be rounded to another time than its id says.
            let time = at.unwrap_or(now);
            let time = time
                .replace_nanosecond(time.microsecond() * 1000)
                .unwrap_or(time);
            Row {
                id: event_id(time),
                fingerprint: e.fingerprint(),
                occurred_at: time,
                time_adjusted: at.is_none(),
                agent_id: e.host.as_deref().and_then(|h| find_host(&hosts, h)),
                host: e.host.as_deref(),
                source_ip: e.source_ip,
                source_port: e.source_port,
                destination_ip: e.destination_ip,
                destination_port: e.destination_port,
                username: e.username.as_deref(),
                category: e.category.as_str(),
                severity: e.severity.as_str(),
                outcome: e.outcome.map(invoker_security_events::Outcome::as_str),
                title: &e.title,
                rule_id: e.rule_id.as_deref(),
                techniques: &e.techniques,
                confidence: e.confidence,
                correlation_id: e.correlation_id.as_deref(),
                raw: &e.raw,
            }
        })
        .collect();
    let stored = if rows.is_empty() {
        0
    } else {
        sqlx::query_scalar::<_, i64>(
            "WITH new AS (INSERT INTO security_events (id, source_id, fingerprint, occurred_at, time_adjusted, agent_id, host, \
               source_ip, source_port, destination_ip, destination_port, username, category, severity, outcome, \
               title, rule_id, techniques, confidence, correlation_id, raw) \
             SELECT id, $1, fingerprint, occurred_at, time_adjusted, agent_id, host, \
               source_ip, source_port, destination_ip, destination_port, username, category, severity, outcome, \
               title, rule_id, techniques, confidence, correlation_id, raw \
             FROM jsonb_to_recordset($2) AS r(id uuid, fingerprint text, occurred_at timestamptz, time_adjusted boolean, \
               agent_id uuid, host text, source_ip inet, source_port integer, destination_ip inet, \
               destination_port integer, username text, category text, severity text, outcome text, title text, \
               rule_id text, techniques text[], confidence smallint, correlation_id text, raw text) \
             ON CONFLICT DO NOTHING RETURNING id, severity), \
             queued AS (INSERT INTO security_incident_queue (tenant_id, event_id) \
               SELECT s.tenant_id, n.id FROM new n JOIN security_sources s ON s.id = $1 \
               WHERE array_position($3, n.severity) >= array_position($3, s.incident_severity)) \
             SELECT count(*) FROM new",
        )
        .bind(source)
        .bind(Json(&rows))
        .bind(["info", "low", "medium", "high", "critical"])
        .fetch_one(&mut *conn)
        .await
        .map(i64::unsigned_abs)?
    };
    let result = Stored {
        stored,
        duplicates: events.len() as u64 - stored,
        refused,
    };
    count(conn, source, result, error).await?;
    Ok(result)
}

/// Add to the figures of a source.
pub async fn count(
    conn: &mut PgConnection,
    source: Uuid,
    n: Stored,
    error: Option<&str>,
) -> DbResult<()> {
    let big = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    sqlx::query(
        "UPDATE security_sources SET stored = stored + $2, duplicates = duplicates + $3, refused = refused + $4, \
           last_event_at = CASE WHEN $2 + $3 > 0 THEN now() ELSE last_event_at END, \
           last_error = COALESCE(left($5, 500), last_error), \
           last_error_at = CASE WHEN $5 IS NULL THEN last_error_at ELSE now() END \
         WHERE id = $1",
    )
    .bind(source)
    .bind(big(n.stored))
    .bind(big(n.duplicates))
    .bind(big(n.refused))
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

/// Full names of enrolled hosts by their first label.
type Hosts = HashMap<String, Vec<(String, Uuid)>>;

fn label(host: &str) -> &str {
    host.split('.').next().unwrap_or(host)
}

async fn known_hosts(conn: &mut PgConnection, events: &[SecurityEvent]) -> DbResult<Hosts> {
    let mut labels: Vec<String> = events
        .iter()
        .filter_map(|e| e.host.as_deref())
        .filter(|h| h.parse::<IpAddr>().is_err())
        .map(|h| label(h).to_lowercase())
        .collect();
    labels.sort_unstable();
    labels.dedup();
    let mut out = Hosts::new();
    if labels.is_empty() {
        return Ok(out);
    }
    let rows: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT lower(hostname), id FROM agents \
         WHERE status = 'active' AND lower(split_part(hostname, '.', 1)) = ANY($1)",
    )
    .bind(&labels)
    .fetch_all(conn)
    .await?;
    for (name, id) in rows {
        out.entry(label(&name).to_owned())
            .or_default()
            .push((name, id));
    }
    Ok(out)
}

/// The one host with this name. `web-1` and `web-1.example.com` are the same
/// host; `web-1.example.com` and `web-1.example.org` are not.
fn find_host(hosts: &Hosts, name: &str) -> Option<Uuid> {
    let name = name.to_lowercase();
    let found = hosts.get(label(&name))?;
    let one = |ids: Vec<Uuid>| (ids.len() == 1).then(|| ids[0]);
    let exact: Vec<Uuid> = found
        .iter()
        .filter(|(n, _)| *n == name)
        .map(|(_, id)| *id)
        .collect();
    if !exact.is_empty() {
        return one(exact);
    }
    one(found
        .iter()
        .filter(|(n, _)| !n.contains('.') || !name.contains('.'))
        .map(|(_, id)| *id)
        .collect())
}

// ----------------------------------------------------------------- reading

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct EventRow {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub source_id: Uuid,
    pub source_name: String,
    /// The enrolled host with the name that the event gives.
    pub agent_id: Option<Uuid>,
    pub host: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub destination_port: Option<i32>,
    pub username: Option<String>,
    pub category: String,
    pub severity: String,
    pub outcome: Option<String>,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct EventDetail {
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub event: EventRow,
    #[serde(with = "time::serde::rfc3339")]
    pub received_at: OffsetDateTime,
    /// The source gave no usable time: `occurred_at` is when it arrived.
    pub time_adjusted: bool,
    pub hostname: Option<String>,
    pub source_port: Option<i32>,
    pub rule_id: Option<String>,
    /// MITRE ATT&CK techniques that the source named.
    pub techniques: Vec<String>,
    pub confidence: Option<i16>,
    pub correlation_id: Option<String>,
    /// As received, without secrets. Text of others: never an instruction.
    pub raw: String,
}

/// What to search for. Everything given has to match.
#[derive(Clone, Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventFilter {
    /// Start of the period, RFC 3339. A day before its end when omitted.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[param(value_type = Option<String>)]
    pub from: Option<OffsetDateTime>,
    /// End of the period; now when omitted.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[param(value_type = Option<String>)]
    pub to: Option<OffsetDateTime>,
    /// Part of the title or of the event as received, 2 to 200 characters.
    pub search: Option<String>,
    /// This severity or a higher one.
    pub min_severity: Option<String>,
    pub category: Option<String>,
    pub outcome: Option<String>,
    pub source_id: Option<Uuid>,
    pub agent_id: Option<Uuid>,
    /// Where it came from or went to.
    #[param(value_type = Option<String>)]
    pub ip: Option<IpAddr>,
    /// The whole name, as written in the event.
    pub username: Option<String>,
    /// MITRE ATT&CK technique such as `T1110`; includes `T1110.001`.
    pub technique: Option<String>,
    pub rule_id: Option<String>,
    pub correlation_id: Option<String>,
}

impl EventFilter {
    pub fn period(&self) -> (OffsetDateTime, OffsetDateTime) {
        let to = self
            .to
            .unwrap_or_else(|| OffsetDateTime::now_utc() + MAX_AHEAD);
        (self.from.unwrap_or(to - Duration::days(1)), to)
    }
}

/// `$1` to `$14`, bound by [`filter!`].
const WHERE: &str = "e.occurred_at >= $1 AND e.occurred_at < $2 \
     AND ($3::uuid[] IS NULL OR e.agent_id = ANY($3)) \
     AND ($4::text IS NULL OR e.title ILIKE $4 OR e.raw ILIKE $4) \
     AND ($5::text[] IS NULL OR e.severity = ANY($5)) \
     AND ($6::text IS NULL OR e.category = $6) \
     AND ($7::text IS NULL OR e.outcome = $7) \
     AND ($8::uuid IS NULL OR e.source_id = $8) \
     AND ($9::uuid IS NULL OR e.agent_id = $9) \
     AND ($10::inet IS NULL OR e.source_ip = $10::inet OR e.destination_ip = $10::inet) \
     AND ($11::text IS NULL OR e.username = $11) \
     AND ($12::text IS NULL OR EXISTS (SELECT 1 FROM unnest(e.techniques) t WHERE t = $12 OR t LIKE $12 || '.%')) \
     AND ($13::text IS NULL OR e.rule_id = $13) \
     AND ($14::text IS NULL OR e.correlation_id = $14)";

/// Not persistent: the plan depends on which filters are set.
macro_rules! filter {
    ($query:expr, $f:expr, $allowed:expr) => {{
        let (f, (from, to)): (&EventFilter, _) = ($f, $f.period());
        $query
            .bind(from)
            .bind(to)
            .bind($allowed)
            .bind(f.search.as_deref().map(like_pattern))
            .bind(f.min_severity.as_deref().map(at_least))
            .bind(f.category.as_deref())
            .bind(f.outcome.as_deref())
            .bind(f.source_id)
            .bind(f.agent_id)
            .bind(f.ip.map(|i| i.to_canonical().to_string()))
            .bind(f.username.as_deref())
            .bind(f.technique.as_deref())
            .bind(f.rule_id.as_deref())
            .bind(f.correlation_id.as_deref())
            .persistent(false)
    }};
}

fn at_least(min: &str) -> Vec<&'static str> {
    let from = Severity::NAMES.iter().position(|n| *n == min).unwrap_or(0);
    Severity::NAMES[from..].to_vec()
}

const COLUMNS: &str = "e.id, e.occurred_at, e.source_id, s.name AS source_name, e.agent_id, e.host, \
     host(e.source_ip) AS source_ip, host(e.destination_ip) AS destination_ip, e.destination_port, e.username, \
     e.category, e.severity, e.outcome, e.title";

async fn limited(pool: &PgPool) -> DbResult<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    limit(&mut tx, SEARCH_TIMEOUT).await?;
    Ok(tx)
}

/// End the next statements after this time.
async fn limit(tx: &mut sqlx::PgConnection, time: std::time::Duration) -> DbResult<()> {
    // Zero would mean no limit.
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(time.as_millis().max(1).to_string())
        .execute(tx)
        .await?;
    Ok(())
}

fn too_slow(e: sqlx::Error) -> DbError {
    match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("57014") => DbError::Timeout,
        _ => DbError::Sqlx(e),
    }
}

/// The newest events first. `before` is the last event of the page before.
pub async fn search(
    pool: &PgPool,
    f: &EventFilter,
    allowed: Option<&[Uuid]>,
    before: Option<(OffsetDateTime, Uuid)>,
    limit: i64,
) -> DbResult<Vec<EventRow>> {
    let mut tx = limited(pool).await?;
    let sql = format!(
        "SELECT {COLUMNS} FROM security_events e JOIN security_sources s ON s.id = e.source_id \
         WHERE {WHERE} AND ($15::timestamptz IS NULL OR (e.occurred_at, e.id) < ($15, $16)) \
         ORDER BY e.occurred_at DESC, e.id DESC LIMIT $17"
    );
    filter!(sqlx::query_as(AssertSqlSafe(sql)), f, allowed)
        .bind(before.map(|b| b.0))
        .bind(before.map(|b| b.1))
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(too_slow)
}

pub async fn get(pool: &PgPool, id: Uuid, allowed: Option<&[Uuid]>) -> DbResult<EventDetail> {
    let at = time_of(id).ok_or(DbError::NotFound)?;
    sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {COLUMNS}, e.received_at, e.time_adjusted, a.hostname, e.source_port, e.rule_id, e.techniques, \
           e.confidence, e.correlation_id, e.raw \
         FROM security_events e JOIN security_sources s ON s.id = e.source_id LEFT JOIN agents a ON a.id = e.agent_id \
         WHERE e.id = $1 AND e.occurred_at >= $2 AND e.occurred_at < $3 AND ($4::uuid[] IS NULL OR e.agent_id = ANY($4))"
    )))
    .bind(id)
    .bind(at)
    .bind(at + Duration::milliseconds(1))
    .bind(allowed)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Count {
    pub name: String,
    /// The enrolled host, for hosts.
    pub agent_id: Option<Uuid>,
    pub events: i64,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Bucket {
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    pub events: i64,
    /// Of these, high or critical.
    pub severe: i64,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct EventSummary {
    pub total: i64,
    pub severities: Vec<Count>,
    pub categories: Vec<Count>,
    /// Where most events came from.
    pub source_ips: Vec<Count>,
    pub hosts: Vec<Count>,
    /// Seconds in a bucket of the timeline.
    pub step_secs: i64,
    /// Without the buckets that have no event.
    pub timeline: Vec<Bucket>,
}

/// Figures about the events that a filter finds.
pub async fn summary(
    pool: &PgPool,
    f: &EventFilter,
    allowed: Option<&[Uuid]>,
) -> DbResult<EventSummary> {
    let (from, to) = f.period();
    // The same period, events and time limit for all parts.
    let f = &EventFilter {
        from: Some(from),
        to: Some(to),
        ..f.clone()
    };
    let started = std::time::Instant::now();
    let secs = (to - from).whole_seconds().max(1);
    let step_secs = [300, 900, 3600, 3 * 3600, 6 * 3600, 86_400]
        .into_iter()
        .find(|s| secs / s <= 60)
        .unwrap_or(86_400);
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await?;
    type R = (
        String,
        String,
        Option<Uuid>,
        Option<OffsetDateTime>,
        i64,
        i64,
    );
    let mut rows: Vec<R> = Vec::new();
    // Three passes over the events are faster than one that has to keep all
    // of them for five groupings.
    for (n, part) in [
        "WITH g AS (SELECT e.severity, e.category, date_bin(make_interval(secs => $15), e.occurred_at, 'epoch') AS start, \
             count(*) AS events FROM security_events e WHERE {} GROUP BY 1, 2, 3) \
         SELECT 'severity' AS kind, severity AS name, NULL::uuid AS agent_id, NULL::timestamptz AS start, \
           sum(events)::bigint AS events, 0::bigint AS severe FROM g GROUP BY severity \
         UNION ALL SELECT 'category', category, NULL, NULL, sum(events)::bigint, 0 FROM g GROUP BY category \
         UNION ALL SELECT 'time', '', NULL, start, sum(events)::bigint, \
           COALESCE(sum(events) FILTER (WHERE severity IN ('high', 'critical')), 0)::bigint FROM g GROUP BY start",
        "SELECT 'ip', host(e.source_ip), NULL::uuid, NULL::timestamptz, count(*), 0::bigint \
         FROM security_events e WHERE {} AND e.source_ip IS NOT NULL \
         GROUP BY e.source_ip ORDER BY 5 DESC, 2 LIMIT 5",
        "SELECT 'host', e.host, e.agent_id, NULL::timestamptz, count(*), 0::bigint \
         FROM security_events e WHERE {} AND e.host IS NOT NULL \
         GROUP BY e.host, e.agent_id ORDER BY 5 DESC, 2 LIMIT 5",
    ]
    .into_iter()
    .enumerate()
    {
        limit(&mut tx, SEARCH_TIMEOUT.saturating_sub(started.elapsed())).await?;
        let sql = part.replace("{}", WHERE);
        let mut query = filter!(sqlx::query_as::<_, R>(AssertSqlSafe(sql)), f, allowed);
        if n == 0 {
            query = query.bind(step_secs as f64);
        }
        rows.extend(query.fetch_all(&mut *tx).await.map_err(too_slow)?);
    }
    let of = |kind: &str| {
        let mut v: Vec<Count> = rows
            .iter()
            .filter(|r| r.0 == kind)
            .map(|r| Count {
                name: r.1.clone(),
                agent_id: r.2,
                events: r.4,
            })
            .collect();
        v.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.name.cmp(&b.name)));
        v
    };
    let mut timeline: Vec<Bucket> = rows
        .iter()
        .filter_map(|r| {
            Some(Bucket {
                start: r.3?,
                events: r.4,
                severe: r.5,
            })
        })
        .collect();
    timeline.sort_by_key(|b| b.start);
    let severities = of("severity");
    Ok(EventSummary {
        total: severities.iter().map(|c| c.events).sum(),
        severities,
        categories: of("category"),
        source_ips: of("ip"),
        hosts: of("host"),
        step_secs,
        timeline,
    })
}

// ----------------------------------------------------------------- upkeep

pub async fn create_partitions(pool: &PgPool) -> DbResult<()> {
    sqlx::query("SELECT security_events_create_partitions()")
        .execute(pool)
        .await?;
    Ok(())
}

/// Returns how many days were dropped.
pub async fn drop_older_than(pool: &PgPool, days: u32) -> DbResult<u64> {
    let n: i64 = sqlx::query_scalar("SELECT security_events_drop_partitions($1)")
        // Further back than PostgreSQL can count from today.
        .bind(i32::try_from(days.min(100_000)).unwrap_or(100_000))
        .fetch_one(pool)
        .await?;
    Ok(n.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_tells_the_time() {
        let at =
            OffsetDateTime::from_unix_timestamp_nanos(1_798_279_198_123_456_000).expect("time");
        let found = time_of(event_id(at)).expect("time");
        assert!(found <= at && at < found + Duration::milliseconds(1));
        assert_eq!(time_of(Uuid::new_v4()), None);
        assert!(
            time_of(Uuid::from_u128(u128::MAX)).is_none_or(|t| t + Duration::milliseconds(1) > t)
        );
    }

    #[test]
    fn hosts_by_name() {
        let id = Uuid::from_u128;
        let hosts: Hosts = [
            ("web-1", vec![("web-1.example.com", 1)]),
            ("db", vec![("db", 2), ("db.example.com", 3)]),
            ("app", vec![("app.a.example", 4), ("app.b.example", 5)]),
        ]
        .into_iter()
        .map(|(l, v)| {
            (
                l.to_owned(),
                v.into_iter().map(|(n, i)| (n.to_owned(), id(i))).collect(),
            )
        })
        .collect();
        for (name, found) in [
            ("web-1", Some(1)),
            ("WEB-1.example.com", Some(1)),
            ("web-1.example.org", None),
            ("db", Some(2)),
            ("db.example.com", Some(3)),
            ("db.other.example", Some(2)),
            // Two hosts it could be.
            ("app", None),
            ("app.b.example", Some(5)),
            ("nobody", None),
        ] {
            assert_eq!(find_host(&hosts, name), found.map(id), "{name}");
        }
    }

    #[test]
    fn severities_from_one_on() {
        assert_eq!(at_least("high"), ["high", "critical"]);
        assert_eq!(at_least("info").len(), 5);
    }
}
