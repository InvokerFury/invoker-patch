//! Optional integrations (Zabbix, Wazuh): configuration, external hosts
//! and their links to agents, and imported problems/alerts. The sealed
//! credential is only read by [`secret`] and never selected into listings.

use std::collections::HashSet;

use invoker_integrations::correlate::{self, Agent};
use invoker_integrations::{ExternalEvent, ExternalHost};
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::channels::SecretChange;
use crate::{DbError, DbResult, Page, PageRequest};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Integration {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub enabled: bool,
    #[schema(value_type = Object)]
    pub settings: Json<serde_json::Value>,
    /// Whether a credential is stored. Its value is never returned.
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    /// `never`, `running`, `ok` or `failed`.
    pub status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_attempt_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub last_success_at: Option<OffsetDateTime>,
    pub last_duration_ms: Option<i64>,
    pub last_error: Option<String>,
    pub consecutive_failures: i32,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub next_run_at: OffsetDateTime,
    /// External hosts seen in the last poll, and how many are linked to an agent.
    pub hosts: i64,
    pub linked_hosts: i64,
    pub open_events: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
}

const COLS: &str = "i.id, i.kind, i.name, i.enabled, i.settings, (i.secret IS NOT NULL) AS has_secret, \
    i.secret_hint, i.status, i.last_attempt_at, i.last_success_at, i.last_duration_ms, i.last_error, \
    i.consecutive_failures, i.next_run_at, \
    (SELECT count(*) FROM integration_hosts h WHERE h.integration_id = i.id) AS hosts, \
    (SELECT count(*) FROM integration_hosts h WHERE h.integration_id = i.id AND h.agent_id IS NOT NULL) AS linked_hosts, \
    (SELECT count(*) FROM integration_events e WHERE e.integration_id = i.id AND e.resolved_at IS NULL) AS open_events, \
    i.created_at FROM integrations i";

pub async fn list(pool: &PgPool) -> DbResult<Vec<Integration>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} ORDER BY i.name"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<Integration> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} WHERE i.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(DbError::NotFound)
}

/// Settings, sealed credential and cursor, for polling.
pub struct Stored {
    pub settings: serde_json::Value,
    pub secret: Option<String>,
    pub cursor: serde_json::Value,
}

pub async fn secret<'e>(db: impl PgExecutor<'e>, id: Uuid) -> DbResult<Stored> {
    let row: Option<(
        Json<serde_json::Value>,
        Option<String>,
        Json<serde_json::Value>,
    )> = sqlx::query_as("SELECT settings, secret, cursor FROM integrations WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?;
    let (settings, secret, cursor) = row.ok_or(DbError::NotFound)?;
    Ok(Stored {
        settings: settings.0,
        secret,
        cursor: cursor.0,
    })
}

pub struct NewIntegration<'a> {
    pub id: Uuid,
    pub kind: &'a str,
    pub name: &'a str,
    pub enabled: bool,
    pub settings: serde_json::Value,
    pub sealed_secret: Option<String>,
    pub secret_hint: Option<String>,
    pub created_by: Option<Uuid>,
}

pub async fn create(conn: &mut PgConnection, n: &NewIntegration<'_>) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO integrations (id, kind, name, enabled, settings, secret, secret_hint, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(n.id)
    .bind(n.kind)
    .bind(n.name)
    .bind(n.enabled)
    .bind(Json(&n.settings))
    .bind(&n.sealed_secret)
    .bind(&n.secret_hint)
    .bind(n.created_by)
    .execute(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Update an integration. A change of settings or credential schedules a
/// poll right away and clears the last error.
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    enabled: bool,
    settings: &serde_json::Value,
    secret: &SecretChange,
) -> DbResult<()> {
    let (set, sealed, hint) = match secret {
        SecretChange::Keep => (false, None, None),
        SecretChange::Clear => (true, None, None),
        SecretChange::Set { sealed, hint } => (true, Some(sealed.as_str()), Some(hint.as_str())),
    };
    let n = sqlx::query(
        "UPDATE integrations SET name = $2, enabled = $3, settings = $4, \
           secret = CASE WHEN $5 THEN $6 ELSE secret END, \
           secret_hint = CASE WHEN $5 THEN $7 ELSE secret_hint END, \
           next_run_at = now(), consecutive_failures = 0, updated_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .bind(name)
    .bind(enabled)
    .bind(Json(settings))
    .bind(set)
    .bind(sealed)
    .bind(hint)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    // Its security events stay; the name is free again.
    sqlx::query(
        "UPDATE security_sources SET deleted_at = now(), enabled = FALSE, updated_at = now() WHERE integration_id = $1",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    let n = sqlx::query("DELETE FROM integrations WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Poll as soon as a worker is free.
pub async fn request_run(pool: &PgPool, id: Uuid) -> DbResult<bool> {
    Ok(
        sqlx::query("UPDATE integrations SET next_run_at = now() WHERE id = $1 AND enabled")
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Claim one due integration. A `running` claim older than `lease_secs`
/// (crashed worker) can be taken over.
pub async fn claim_due(pool: &PgPool, lease_secs: i64) -> DbResult<Option<(Uuid, Uuid)>> {
    Ok(sqlx::query_as(
        "UPDATE integrations SET status = 'running', last_attempt_at = now() WHERE id = ( \
           SELECT id FROM integrations WHERE enabled AND next_run_at <= now() \
             AND tenant_id IN (SELECT x.id FROM tenants x WHERE x.is_active) \
             AND (status <> 'running' OR last_attempt_at < now() - make_interval(secs => $1)) \
           ORDER BY next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
         RETURNING id, tenant_id",
    )
    .bind(lease_secs as f64)
    .fetch_optional(pool)
    .await?)
}

pub async fn finish_success(
    conn: &mut PgConnection,
    id: Uuid,
    duration_ms: i64,
    interval_secs: u32,
    cursor: &serde_json::Value,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE integrations SET status = 'ok', last_success_at = now(), last_duration_ms = $2, \
           last_error = NULL, consecutive_failures = 0, cursor = $4, \
           next_run_at = now() + make_interval(secs => $3) WHERE id = $1",
    )
    .bind(id)
    .bind(duration_ms)
    .bind(f64::from(interval_secs))
    .bind(Json(cursor))
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a failed poll. Stored hosts and events are kept; the retry backs
/// off from 1 minute up to the poll interval.
pub async fn finish_failure(
    pool: &PgPool,
    id: Uuid,
    duration_ms: i64,
    interval_secs: u32,
    error: &str,
) -> DbResult<()> {
    let error: String = error.chars().take(1000).collect();
    sqlx::query(
        "UPDATE integrations SET status = 'failed', last_duration_ms = $2, last_error = $3, \
           consecutive_failures = consecutive_failures + 1, \
           next_run_at = now() + make_interval(secs => \
             LEAST($4, 60 * power(2, LEAST(consecutive_failures, 10)))) \
         WHERE id = $1",
    )
    .bind(id)
    .bind(duration_ms)
    .bind(error)
    .bind(f64::from(interval_secs))
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Default, Clone, Copy, Serialize, utoipa::ToSchema)]
pub struct ApplyStats {
    pub hosts: usize,
    pub removed_hosts: u64,
    pub new_links: usize,
    pub events: usize,
    pub resolved_events: u64,
}

/// Store one poll: external hosts (hosts missing from it are removed),
/// automatic links for hosts without a decided link, events with their
/// agent, and, when the poll returned every open problem, resolution of
/// the problems that are gone.
pub async fn apply_snapshot(
    conn: &mut PgConnection,
    id: Uuid,
    hosts: &[ExternalHost],
    events: &[ExternalEvent],
    events_complete: bool,
) -> DbResult<ApplyStats> {
    let mut stats = ApplyStats {
        hosts: hosts.len(),
        events: events.len(),
        ..ApplyStats::default()
    };
    let ext_ids: Vec<&str> = hosts.iter().map(|h| h.external_id.as_str()).collect();
    let names: Vec<&str> = hosts.iter().map(|h| h.name.as_str()).collect();
    let displays: Vec<Option<&str>> = hosts.iter().map(|h| h.display_name.as_deref()).collect();
    let ips: Vec<String> = hosts.iter().map(|h| h.ips.join(",")).collect();
    let avail: Vec<&str> = hosts.iter().map(|h| h.availability).collect();
    let status: Vec<Option<&str>> = hosts.iter().map(|h| h.status.as_deref()).collect();
    let disabled: Vec<bool> = hosts.iter().map(|h| h.disabled).collect();
    sqlx::query(
        "INSERT INTO integration_hosts (integration_id, external_id, name, display_name, ips, \
           availability, external_status, disabled) \
         SELECT $1, u.ext, u.name, u.display, COALESCE(string_to_array(NULLIF(u.ips, ''), ','), '{}'), u.avail, u.status, u.disabled \
         FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::bool[]) \
           AS u(ext, name, display, ips, avail, status, disabled) \
         ON CONFLICT (integration_id, external_id) DO UPDATE SET name = EXCLUDED.name, \
           display_name = EXCLUDED.display_name, ips = EXCLUDED.ips, availability = EXCLUDED.availability, \
           external_status = EXCLUDED.external_status, disabled = EXCLUDED.disabled, last_seen_at = now()",
    )
    .bind(id)
    .bind(&ext_ids)
    .bind(&names)
    .bind(&displays)
    .bind(&ips)
    .bind(&avail)
    .bind(&status)
    .bind(&disabled)
    .execute(&mut *conn)
    .await?;
    stats.removed_hosts = sqlx::query(
        "DELETE FROM integration_hosts WHERE integration_id = $1 AND NOT (external_id = ANY($2))",
    )
    .bind(id)
    .bind(&ext_ids)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    // Automatic correlation.
    let decided: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT external_id, agent_id FROM integration_hosts \
         WHERE integration_id = $1 AND link_method IS NOT NULL",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let fixed: HashSet<String> = decided.iter().map(|(e, _)| e.clone()).collect();
    let taken: HashSet<Uuid> = decided.iter().filter_map(|(_, a)| *a).collect();
    let agents: Vec<(Uuid, String, Json<serde_json::Value>)> = sqlx::query_as(
        "SELECT id, hostname, COALESCE(facts -> 'ip_addresses', '[]'::jsonb) FROM agents \
         WHERE status = 'active'",
    )
    .fetch_all(&mut *conn)
    .await?;
    let agents: Vec<Agent> = agents
        .into_iter()
        .map(|(id, hostname, ips)| Agent {
            id,
            hostname,
            ips: serde_json::from_value(ips.0).unwrap_or_default(),
        })
        .collect();
    let links = correlate::correlate(&agents, hosts, &fixed, &taken);
    stats.new_links = links.len();
    for (ext, agent, method) in &links {
        sqlx::query(
            "UPDATE integration_hosts SET agent_id = $3, link_method = $4, linked_at = now() \
             WHERE integration_id = $1 AND external_id = $2 AND link_method IS NULL",
        )
        .bind(id)
        .bind(ext)
        .bind(agent)
        .bind(method.as_str())
        .execute(&mut *conn)
        .await?;
    }

    // Events.
    let ev_ids: Vec<&str> = events.iter().map(|e| e.external_id.as_str()).collect();
    let ev_hosts: Vec<&str> = events.iter().map(|e| e.external_host_id.as_str()).collect();
    let sev: Vec<&str> = events.iter().map(|e| e.severity).collect();
    let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
    let rules: Vec<Option<&str>> = events.iter().map(|e| e.rule_id.as_deref()).collect();
    let acks: Vec<bool> = events.iter().map(|e| e.acknowledged).collect();
    let data: Vec<Json<&serde_json::Value>> = events.iter().map(|e| Json(&e.data)).collect();
    let at: Vec<OffsetDateTime> = events.iter().map(|e| e.occurred_at).collect();
    let point: Vec<bool> = events.iter().map(|e| e.point_in_time).collect();
    sqlx::query(
        "INSERT INTO integration_events (integration_id, external_id, external_host_id, agent_id, \
           severity, title, rule_id, acknowledged, data, occurred_at, resolved_at) \
         SELECT $1, u.ext, u.host, h.agent_id, u.sev, u.title, u.rule, u.ack, u.data, u.at, \
           CASE WHEN u.point THEN u.at END \
         FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bool[], \
                     $8::jsonb[], $9::timestamptz[], $10::bool[]) \
           AS u(ext, host, sev, title, rule, ack, data, at, point) \
         LEFT JOIN integration_hosts h ON h.integration_id = $1 AND h.external_id = u.host \
         ON CONFLICT (integration_id, external_id) DO UPDATE SET severity = EXCLUDED.severity, \
           title = EXCLUDED.title, acknowledged = EXCLUDED.acknowledged, data = EXCLUDED.data, \
           agent_id = EXCLUDED.agent_id, last_seen_at = now(), resolved_at = EXCLUDED.resolved_at",
    )
    .bind(id)
    .bind(&ev_ids)
    .bind(&ev_hosts)
    .bind(&sev)
    .bind(&titles)
    .bind(&rules)
    .bind(&acks)
    .bind(&data)
    .bind(&at)
    .bind(&point)
    .execute(&mut *conn)
    .await?;
    if events_complete {
        stats.resolved_events = sqlx::query(
            "UPDATE integration_events SET resolved_at = now() \
             WHERE integration_id = $1 AND resolved_at IS NULL AND NOT (external_id = ANY($2))",
        )
        .bind(id)
        .bind(&ev_ids)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    relink_events(&mut *conn, id).await?;
    Ok(stats)
}

/// Point events at the agent their external host is linked to now.
async fn relink_events(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE integration_events e SET agent_id = h.agent_id \
         FROM integration_hosts h \
         WHERE e.integration_id = $1 AND h.integration_id = $1 AND h.external_id = e.external_host_id \
           AND e.agent_id IS DISTINCT FROM h.agent_id",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct IntegrationHost {
    pub external_id: String,
    pub name: String,
    pub display_name: Option<String>,
    pub ips: Vec<String>,
    pub availability: String,
    pub external_status: Option<String>,
    pub disabled: bool,
    pub agent_id: Option<Uuid>,
    pub agent_hostname: Option<String>,
    /// `hostname`, `ip`, `manual`, `excluded` or none (unlinked).
    pub link_method: Option<String>,
    pub open_events: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_seen_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, Default, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkFilter {
    #[default]
    All,
    Linked,
    Unlinked,
}

pub async fn hosts(
    pool: &PgPool,
    id: Uuid,
    filter: LinkFilter,
    q: Option<&str>,
    page: PageRequest,
) -> DbResult<Page<IntegrationHost>> {
    let cond = match filter {
        LinkFilter::All => "",
        LinkFilter::Linked => " AND h.agent_id IS NOT NULL",
        LinkFilter::Unlinked => " AND h.agent_id IS NULL",
    };
    let page = page.clamped();
    let search = q
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::like_pattern);
    let where_ = format!(
        "WHERE h.integration_id = $1{cond} AND ($2::text IS NULL OR h.name ILIKE $2 \
           OR h.display_name ILIKE $2 OR a.hostname ILIKE $2)"
    );
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM integration_hosts h LEFT JOIN agents a ON a.id = h.agent_id {where_}"
    )))
    .bind(id)
    .bind(&search)
    .fetch_one(pool)
    .await?;
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT h.external_id, h.name, h.display_name, h.ips, h.availability, h.external_status, \
           h.disabled, h.agent_id, a.hostname AS agent_hostname, h.link_method, \
           (SELECT count(*) FROM integration_events e WHERE e.integration_id = h.integration_id \
              AND e.external_host_id = h.external_id AND e.resolved_at IS NULL) AS open_events, \
           h.last_seen_at \
         FROM integration_hosts h LEFT JOIN agents a ON a.id = h.agent_id {where_} \
         ORDER BY (h.agent_id IS NULL) DESC, lower(h.name) LIMIT $3 OFFSET $4"
    )))
    .bind(id)
    .bind(&search)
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

/// An operator's link decision for one external host.
#[derive(Debug, Clone, Copy)]
pub enum LinkDecision {
    /// Link to this agent (replaces any other external host linked to it).
    Agent(Uuid),
    /// Not one of our hosts: never link automatically.
    Exclude,
    /// Forget the decision; automatic correlation applies again.
    Automatic,
}

pub async fn set_link(
    conn: &mut PgConnection,
    id: Uuid,
    external_id: &str,
    decision: LinkDecision,
) -> DbResult<()> {
    if let LinkDecision::Agent(agent) = decision {
        // The agent can only be linked once per integration: free it first,
        // and keep the other host out of automatic correlation.
        sqlx::query(
            "UPDATE integration_hosts SET agent_id = NULL, link_method = 'excluded', linked_at = now() \
             WHERE integration_id = $1 AND agent_id = $2 AND external_id <> $3",
        )
        .bind(id)
        .bind(agent)
        .bind(external_id)
        .execute(&mut *conn)
        .await?;
    }
    let (agent, method) = match decision {
        LinkDecision::Agent(a) => (Some(a), Some("manual")),
        LinkDecision::Exclude => (None, Some("excluded")),
        LinkDecision::Automatic => (None, None),
    };
    let n = sqlx::query(
        "UPDATE integration_hosts SET agent_id = $3, link_method = $4, linked_at = now() \
         WHERE integration_id = $1 AND external_id = $2",
    )
    .bind(id)
    .bind(external_id)
    .bind(agent)
    .bind(method)
    .execute(&mut *conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    relink_events(conn, id).await
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostLink {
    pub integration_id: Uuid,
    pub integration_name: String,
    pub kind: String,
    pub integration_status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub integration_last_success_at: Option<OffsetDateTime>,
    pub external_id: String,
    pub name: String,
    pub availability: String,
    pub external_status: Option<String>,
    pub disabled: bool,
    pub link_method: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_seen_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Event {
    pub id: i64,
    pub integration_id: Uuid,
    pub integration_name: String,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub rule_id: Option<String>,
    pub acknowledged: bool,
    #[schema(value_type = Object)]
    pub data: Json<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub occurred_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub resolved_at: Option<OffsetDateTime>,
}

/// External context of one agent: its links and recent events (open first).
pub async fn host_context(
    pool: &PgPool,
    agent_id: Uuid,
    event_limit: i64,
) -> DbResult<(Vec<HostLink>, Vec<Event>)> {
    let links = sqlx::query_as(
        "SELECT i.id AS integration_id, i.name AS integration_name, i.kind, i.status AS integration_status, \
           i.last_success_at AS integration_last_success_at, h.external_id, h.name, h.availability, \
           h.external_status, h.disabled, h.link_method, h.last_seen_at \
         FROM integration_hosts h JOIN integrations i ON i.id = h.integration_id \
         WHERE h.agent_id = $1 ORDER BY i.name",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    let events = sqlx::query_as(
        "SELECT e.id, e.integration_id, i.name AS integration_name, i.kind, e.severity, e.title, \
           e.rule_id, e.acknowledged, e.data, e.occurred_at, e.resolved_at \
         FROM integration_events e JOIN integrations i ON i.id = e.integration_id \
         WHERE e.agent_id = $1 \
         ORDER BY (e.resolved_at IS NULL) DESC, e.occurred_at DESC LIMIT $2",
    )
    .bind(agent_id)
    .bind(event_limit)
    .fetch_all(pool)
    .await?;
    Ok((links, events))
}

/// Delete events resolved more than `days` ago (retention job). Alerts are
/// stored resolved at the time they were raised.
pub async fn purge_events_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    let cutoff = OffsetDateTime::now_utc() - time::Duration::days(days);
    Ok(
        sqlx::query("DELETE FROM integration_events WHERE resolved_at < $1")
            .bind(cutoff)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// Credentials sealed with a key other than `key_id` (rotation).
pub async fn sealed_with_other_key(pool: &PgPool, key_id: &str) -> DbResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, secret FROM integrations \
         WHERE secret IS NOT NULL AND split_part(secret, '.', 2) <> $1",
    )
    .bind(key_id)
    .fetch_all(pool)
    .await?)
}

pub async fn replace_sealed<'e>(
    db: impl PgExecutor<'e>,
    id: Uuid,
    old: &str,
    new: &str,
) -> DbResult<bool> {
    Ok(
        sqlx::query("UPDATE integrations SET secret = $3 WHERE id = $1 AND secret = $2")
            .bind(id)
            .bind(old)
            .bind(new)
            .execute(db)
            .await?
            .rows_affected()
            > 0,
    )
}
