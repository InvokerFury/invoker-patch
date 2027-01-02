//! Alert events (the transactional outbox), routing through alert rules,
//! escalation and the per-channel delivery queue.
//!
//! [`emit`] and [`resolve`] take the caller's connection so an event is
//! committed with the change that caused it, or not at all.

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{dependencies, maintenance};
use crate::{DbError, DbResult, Page, PageRequest};

pub const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

/// Kinds about whether hosts, services, addresses and devices work now.
pub const MONITORING: &[&str] = &[
    "host.offline",
    "host.service_failed",
    "host.check_failed",
    "host.container_unhealthy",
    "host.cpu_high",
    "host.load_high",
    "host.memory_high",
    "host.swap_high",
    "host.limit_near",
    "host.disk_full",
    "host.disk_filling",
    "host.inodes_low",
    "host.disk_slow",
    "host.disk_read_only",
    "host.interface_down",
    "host.interface_busy",
    "host.interface_errors",
    "host.clock_off",
    "external.unavailable",
    "external.certificate",
    "external.domain",
    "network.device_down",
    "network.port_down",
    "network.port_errors",
];

/// Event kinds raised by the platform, with what they mean.
pub const KINDS: &[(&str, &str)] = &[
    (
        "vulnerability.kev",
        "A host has CVEs in the CISA Known Exploited Vulnerabilities catalogue (new ones re-notify)",
    ),
    (
        "vulnerability.critical",
        "A host has critical-risk findings (new ones re-notify)",
    ),
    (
        "vulnerability.epss",
        "A host has CVEs with a high EPSS exploitation probability",
    ),
    (
        "vulnerability.sla_overdue",
        "A host has findings past their remediation target",
    ),
    (
        "vulnerability.new",
        "New vulnerabilities were detected on a host",
    ),
    (
        "vulnerability.fix_available",
        "A fix became available for open findings on a host",
    ),
    (
        "vulnerability.remediated",
        "Findings were confirmed fixed by a new assessment",
    ),
    (
        "host.reboot_required",
        "A host needs a reboot to finish applying updates",
    ),
    (
        "host.end_of_life",
        "A host's OS release or module stream no longer gets security fixes",
    ),
    (
        "notifications.failing",
        "Messages to a channel are not delivered",
    ),
    (
        "server.clock_off",
        "The clock of this server differs from the time servers",
    ),
    (
        "host.offline",
        "A host has not been heard of for some minutes",
    ),
    ("host.service_failed", "A systemd service on a host failed"),
    (
        "host.check_failed",
        "A service check on a host failed twice in a row",
    ),
    (
        "host.services_outdated",
        "Services on a host still use files that an update replaced and need a restart",
    ),
    (
        "host.container_unhealthy",
        "A Docker container fails its health check or keeps restarting",
    ),
    (
        "host.cpu_high",
        "The processors of a host were almost fully used for 15 minutes",
    ),
    (
        "host.memory_high",
        "The memory of a host was almost fully used for 15 minutes",
    ),
    (
        "host.load_high",
        "More tasks than the processors of a host can handle waited for 15 minutes",
    ),
    ("host.disk_full", "A filesystem on a host is almost full"),
    (
        "host.disk_filling",
        "At its present growth, a filesystem on a host will soon be full",
    ),
    (
        "host.swap_high",
        "The swap space of a host was almost fully used for 15 minutes",
    ),
    (
        "host.limit_near",
        "A host is close to the kernel's limit of processes or open files",
    ),
    (
        "host.inodes_low",
        "A filesystem on a host has almost no inodes left for new files",
    ),
    (
        "host.disk_slow",
        "Requests to a disk of a host took long for 15 minutes",
    ),
    (
        "host.disk_read_only",
        "A filesystem on a host became read-only, often after a disk error",
    ),
    (
        "host.interface_down",
        "A network card of a host that was in use lost its link",
    ),
    (
        "host.interface_busy",
        "A network card of a host was almost fully used for 15 minutes",
    ),
    (
        "host.interface_errors",
        "Packets on a network card of a host had errors for 15 minutes",
    ),
    (
        "host.clock_off",
        "The clock of a host differs from that of the server",
    ),
    ("host.rebooted", "A host was started again"),
    (
        "host.accounts_changed",
        "The list of accounts on a host (/etc/passwd) changed",
    ),
    (
        "host.system_changed",
        "The name or the operating system version of a host changed",
    ),
    (
        "external.unavailable",
        "A website or port that the server checks did not answer as expected twice in a row",
    ),
    (
        "external.certificate",
        "The certificate of a checked address ends soon or is not trusted",
    ),
    (
        "external.domain",
        "The registration of a checked domain ends soon",
    ),
    (
        "network.device_down",
        "A network device did not answer over SNMP twice in a row",
    ),
    (
        "network.port_down",
        "A watched port of a network device is down",
    ),
    (
        "network.port_errors",
        "Many packets on a watched port of a network device have errors",
    ),
    (
        "security.incident",
        "Security events opened an incident, or made an open one more severe",
    ),
    (
        "patch.approval_needed",
        "A patch job is planned and waits for approval",
    ),
    (
        "patch.schedule_missed",
        "A patch schedule could not create its job",
    ),
    ("patch.started", "A patch job started"),
    (
        "patch.completed",
        "A patch job completed and every host was verified",
    ),
    (
        "patch.failed",
        "A patch job failed or completed with failures",
    ),
    ("patch.cancelled", "A patch job was cancelled"),
    (
        "patch.verification_failed",
        "A host did not match its approved plan after patching",
    ),
    (
        "patch.health_failed",
        "After patching, a host did not come back or failed a health check",
    ),
    (
        "audit.forwarding_failed",
        "The audit log does not reach the syslog server",
    ),
    (
        "exception.approval_needed",
        "Someone asks to accept a CVE and waits for approval",
    ),
    (
        "exception.ended",
        "An accepted CVE counts again: the exception expired or the CVE is now exploited",
    ),
    (
        "service_restart.approval_needed",
        "Someone asks to restart services and waits for approval",
    ),
    (
        "service_restart.failed",
        "A requested restart of services failed on a host",
    ),
    (
        "runbook.approval_needed",
        "Someone asks to run a runbook that changes a host and waits for approval",
    ),
    (
        "runbook.failed",
        "A runbook that changes a host failed or got no answer",
    ),
    ("report.failed", "A scheduled report could not be sent"),
];

/// Order of a severity, for comparisons (unknown = info).
pub fn severity_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(0)
}

/// SQL expression for the rank of a severity column.
const RANK: &str = "array_position(ARRAY['info','low','medium','high','critical'], {})";

fn rank(col: &str) -> String {
    RANK.replace("{}", col)
}

/// An event to record. Text fields come partly from external data (CVE
/// descriptions, package names, host names): they are stored and later
/// rendered as plain text, never interpreted.
#[derive(Debug, Clone, Default)]
pub struct NewEvent {
    /// `area.what`, e.g. `vulnerability.new`, `patch.failed`.
    pub kind: String,
    pub severity: String,
    pub dedup_key: String,
    pub title: String,
    pub summary: String,
    pub details: serde_json::Value,
    pub agent_id: Option<Uuid>,
    /// Hosts it is about when there is no `agent_id`: only for alert rules
    /// limited to hosts, groups, environments or criticalities.
    pub host_ids: Vec<Uuid>,
    pub cve_id: Option<String>,
    pub patch_job_id: Option<Uuid>,
    pub kev: bool,
    /// Host criticality; looked up from `agent_id` when `None`.
    pub criticality: Option<String>,
    /// The customer it is for, when neither the host nor the patch job says
    /// so. Without any it goes to the operator of the installation.
    pub tenant_id: Option<Uuid>,
    /// A fact rather than an ongoing problem (a patch job finished, fixes
    /// became available): stored already resolved, so it is sent once,
    /// never deduplicated, escalated or followed by a recovery.
    pub informational: bool,
}

/// At most `max` bytes, the mark included: a database without an encoding
/// counts bytes, not characters.
pub(crate) fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// A title as it is stored, to compare it with that of an open event.
pub fn stored_title(title: &str) -> String {
    clip(title, 300)
}

/// What [`emit`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emitted {
    /// A new event, to be routed to channels.
    New(i64),
    /// An unresolved event with this dedup key already exists: counted
    /// again, nothing is sent.
    Repeated(i64),
}

impl Emitted {
    pub fn id(self) -> i64 {
        match self {
            Emitted::New(id) | Emitted::Repeated(id) => id,
        }
    }
}

/// Record an event in the caller's transaction.
pub async fn emit(conn: &mut PgConnection, e: &NewEvent) -> DbResult<Emitted> {
    if !SEVERITIES.contains(&e.severity.as_str()) {
        return Err(DbError::Conflict(format!(
            "unknown severity {}",
            e.severity
        )));
    }
    let row: (i64, bool) = sqlx::query_as(
        "INSERT INTO alert_events (kind, severity, dedup_key, title, summary, details, agent_id, cve_id, \
           patch_job_id, kev, criticality, state, resolved_at, host_ids, tenant_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
           COALESCE($11, (SELECT criticality FROM agents WHERE id = $7)), \
           CASE WHEN $12 THEN 'resolved' ELSE 'open' END, CASE WHEN $12 THEN now() END, $13, \
           COALESCE((SELECT tenant_id FROM agents WHERE id = $7), (SELECT tenant_id FROM patch_jobs WHERE id = $9), \
             $14, invoker_tenant_id(), '00000000-0000-0000-0000-000000000001')) \
         ON CONFLICT (tenant_id, dedup_key) WHERE state <> 'resolved' AND recovery_of IS NULL \
         DO UPDATE SET occurrences = alert_events.occurrences + 1, last_seen_at = now() \
         RETURNING id, (xmax = 0)",
    )
    .bind(&e.kind)
    .bind(&e.severity)
    .bind(clip(&e.dedup_key, 300))
    .bind(clip(&e.title, 300))
    .bind(clip(&e.summary, 4000))
    .bind(Json(&e.details))
    .bind(e.agent_id)
    .bind(&e.cve_id)
    .bind(e.patch_job_id)
    .bind(e.kev)
    .bind(&e.criticality)
    .bind(e.informational)
    .bind(&e.host_ids)
    .bind(e.tenant_id)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)?;
    Ok(if row.1 {
        Emitted::New(row.0)
    } else {
        Emitted::Repeated(row.0)
    })
}

/// Resolve the open event with this dedup key, if any, and record a
/// recovery event for it (sent to the channels that were told about the
/// problem, when their rule asks for recoveries). Returns the recovery
/// event id.
pub async fn resolve(
    conn: &mut PgConnection,
    dedup_key: &str,
    recovery: &NewEvent,
) -> DbResult<Option<i64>> {
    type Original = (
        i64,
        String,
        Option<Uuid>,
        Option<String>,
        bool,
        Option<String>,
    );
    let original: Option<Original> = sqlx::query_as(
        "UPDATE alert_events SET state = 'resolved', resolved_at = now() \
             WHERE dedup_key = $1 AND state <> 'resolved' AND recovery_of IS NULL \
             RETURNING id, severity, agent_id, cve_id, kev, criticality",
    )
    .bind(dedup_key)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, severity, agent, cve, kev, criticality)) = original else {
        return Ok(None);
    };
    let rec: i64 = sqlx::query_scalar(
        "INSERT INTO alert_events (kind, severity, dedup_key, title, summary, details, agent_id, cve_id, \
           patch_job_id, kev, criticality, state, recovery_of, resolved_at, tenant_id) \
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'resolved', id, now(), tenant_id \
         FROM alert_events WHERE id = $12 RETURNING id",
    )
    .bind(&recovery.kind)
    .bind(severity)
    .bind(clip(dedup_key, 300))
    .bind(clip(&recovery.title, 300))
    .bind(clip(&recovery.summary, 4000))
    .bind(Json(&recovery.details))
    .bind(recovery.agent_id.or(agent))
    .bind(recovery.cve_id.clone().or(cve))
    .bind(recovery.patch_job_id)
    .bind(kev)
    .bind(criticality)
    .bind(id)
    .fetch_one(conn)
    .await?;
    Ok(Some(rec))
}

// ---------------------------------------------------------------- routing

/// Whether the notifications of the alert `e` are held back now, by a
/// maintenance period or an outage in front. `kinds` is the placeholder of
/// [`MONITORING`]. The statement starts with [`waiting`].
fn held(kinds: &str) -> String {
    format!(
        "({} OR e.id IN (SELECT id FROM waiting))",
        maintenance::held(kinds)
    )
}

/// `WITH` the alerts behind an outage, found once for a statement.
fn waiting() -> String {
    format!("WITH waiting AS MATERIALIZED ({})", dependencies::waiting())
}

/// Decide about alerts that were held back and that nothing holds any more.
/// Those of problems that are still there are routed again, by the rules and
/// channels as they are now; the others are dropped. Returns how many are
/// routed again.
pub async fn release_held(pool: &PgPool) -> DbResult<u64> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE notification_deliveries d SET status = 'suppressed' FROM alert_events e \
         WHERE e.id = d.event_id AND d.status = 'held' AND e.state = 'resolved'",
    )
    .execute(&mut *tx)
    .await?;
    let released = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{}, free AS (DELETE FROM notification_deliveries d USING alert_events e \
             WHERE e.id = d.event_id AND d.status = 'held' AND e.state <> 'resolved' AND NOT {} RETURNING d.event_id) \
         UPDATE alert_events SET routed_at = NULL, released_at = now() WHERE id IN (SELECT event_id FROM free)",
        waiting(),
        held("$1")
    )))
    .bind(MONITORING)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(released)
}

/// When a rule `r` is for the alert `e`, each with what it is about. The same
/// conditions route alerts and explain why one was not sent.
pub(crate) fn conditions() -> [(&'static str, String); 7] {
    [
        (
            "kind",
            "(cardinality(r.event_kinds) = 0 OR e.kind = ANY(r.event_kinds))".into(),
        ),
        (
            "severity",
            format!("{} >= {}", rank("e.severity"), rank("r.min_severity")),
        ),
        (
            "criticality",
            "(cardinality(r.criticalities) = 0 OR COALESCE(e.criticality = ANY(r.criticalities), FALSE) \
              OR EXISTS (SELECT 1 FROM agents ag \
                WHERE ag.id = ANY(e.host_ids) AND ag.criticality = ANY(r.criticalities)))"
                .into(),
        ),
        (
            "host",
            "(cardinality(r.agent_ids) = 0 OR COALESCE(e.agent_id = ANY(r.agent_ids), FALSE) \
              OR COALESCE(e.host_ids && r.agent_ids, FALSE))"
                .into(),
        ),
        (
            "group",
            "(cardinality(r.group_ids) = 0 OR EXISTS (SELECT 1 FROM host_group_members m \
                WHERE (m.agent_id = e.agent_id OR m.agent_id = ANY(e.host_ids)) AND m.group_id = ANY(r.group_ids)))"
                .into(),
        ),
        (
            "environment",
            "(cardinality(r.environments) = 0 OR EXISTS (SELECT 1 FROM agents ag \
                WHERE (ag.id = e.agent_id OR ag.id = ANY(e.host_ids)) AND ag.environment = ANY(r.environments)))"
                .into(),
        ),
        // It is about vulnerabilities. A rule that names other kinds as well
        // wants those too, they can never be in the catalogue.
        (
            "kev",
            "(NOT r.kev_only OR e.kev \
              OR (e.kind = ANY(r.event_kinds) AND e.kind NOT LIKE 'vulnerability.%'))"
                .into(),
        ),
    ]
}

/// What may send alerts that went nowhere before.
#[derive(Debug, Clone, Copy)]
pub enum Way {
    Rule(Uuid),
    Channel(Uuid),
}

/// Look again for a rule for the open alerts that nobody was told about,
/// because `way` is new or was changed. An alert that a muted rule matched
/// was held back on purpose and stays as it is.
///
/// An alert that is being routed at this moment is locked, so this waits for
/// that and does not miss it.
pub async fn route_untold(conn: &mut PgConnection, way: Way) -> DbResult<u64> {
    let (tenant, id) = match way {
        Way::Rule(id) => (
            "SELECT tenant_id FROM alert_rules WHERE id = $1 AND enabled",
            id,
        ),
        Way::Channel(id) => (
            "SELECT tenant_id FROM notification_channels WHERE id = $1 AND enabled",
            id,
        ),
    };
    // Only constants are put together here.
    Ok(sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE alert_events e SET routed_at = NULL, released_at = now() \
         WHERE e.tenant_id = ({tenant}) AND e.state = 'open' AND e.recovery_of IS NULL AND NOT e.told_before \
           AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.event_id = e.id)"
    )))
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Route events that have not been routed yet into deliveries. Returns
/// (events routed, deliveries created).
pub async fn route_pending(pool: &PgPool, batch: i64) -> DbResult<(usize, u64)> {
    let mut tx = pool.begin().await?;
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM alert_events WHERE routed_at IS NULL ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED",
    )
    .bind(batch)
    .fetch_all(&mut *tx)
    .await?;
    if ids.is_empty() {
        return Ok((0, 0));
    }
    // Problems: every enabled rule that matches, to each of its enabled
    // channels. A channel reached by a muted and an unmuted rule is sent.
    // The rule that is kept with a message decides about escalation, so one
    // that escalates comes first, and the one made with the channel last.
    let mut created = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{} INSERT INTO notification_deliveries (event_id, rule_id, channel_id, status) \
         SELECT DISTINCT ON (e.id, c.id) e.id, r.id, c.id, \
           CASE WHEN COALESCE(r.muted_until > now(), FALSE) THEN 'suppressed' WHEN {} THEN 'held' ELSE 'pending' END \
         FROM alert_events e \
         JOIN alert_rules r ON r.enabled AND r.tenant_id = e.tenant_id \
           AND {} \
         JOIN notification_channels c ON c.id = ANY(r.channel_ids) AND c.enabled AND c.tenant_id = e.tenant_id \
         JOIN tenants x ON x.id = e.tenant_id AND x.is_active \
         WHERE e.id = ANY($1) AND e.recovery_of IS NULL \
         ORDER BY e.id, c.id, COALESCE(r.muted_until > now(), FALSE), r.automatic, r.escalate_after_minutes NULLS LAST \
         ON CONFLICT DO NOTHING",
        waiting(),
        held("$2"),
        conditions()
            .map(|(_, sql)| sql)
            .join(" AND ")
    )))
    .bind(&ids)
    .bind(MONITORING)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Recoveries: the channels that were (or are being) told about the
    // problem, if their rule wants recoveries. So does a channel that gets
    // every alert, and one whose rule was replaced by another since.
    created += sqlx::query(
        "INSERT INTO notification_deliveries (event_id, rule_id, channel_id) \
         SELECT DISTINCT ON (e.id, d.channel_id) e.id, d.rule_id, d.channel_id \
         FROM alert_events e \
         JOIN notification_deliveries d ON d.event_id = e.recovery_of \
           AND d.status IN ('pending', 'sending', 'sent', 'failed') \
         JOIN notification_channels c ON c.id = d.channel_id AND c.enabled \
         JOIN tenants x ON x.id = e.tenant_id AND x.is_active \
         WHERE e.id = ANY($1) AND e.recovery_of IS NOT NULL \
           AND EXISTS (SELECT 1 FROM alert_rules r WHERE r.tenant_id = e.tenant_id AND r.notify_recovery \
             AND (r.id = d.rule_id OR (r.enabled AND d.channel_id = ANY(r.channel_ids) \
               AND (r.automatic OR d.rule_id IS NULL)))) \
         ORDER BY e.id, d.channel_id \
         ON CONFLICT DO NOTHING",
    )
    .bind(&ids)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("UPDATE alert_events SET routed_at = now() WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((ids.len(), created))
}

/// Notify escalation channels about events still open (not acknowledged
/// or resolved) after their rule's escalation delay. Each event escalates
/// once per channel. Returns the escalated event ids.
pub async fn escalate_due(pool: &PgPool) -> DbResult<Vec<i64>> {
    let mut tx = pool.begin().await?;
    let ids: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{} INSERT INTO notification_deliveries (event_id, rule_id, channel_id, purpose) \
         SELECT DISTINCT ON (e.id, ch) e.id, r.id, ch, 'escalation' \
         FROM alert_events e \
         JOIN notification_deliveries d ON d.event_id = e.id AND d.purpose = 'notify' \
           AND d.status NOT IN ('suppressed', 'held') \
         JOIN alert_rules r ON r.id = d.rule_id AND r.enabled AND r.escalate_after_minutes IS NOT NULL \
           AND NOT COALESCE(r.muted_until > now(), FALSE) \
         CROSS JOIN LATERAL unnest(r.escalation_channel_ids) AS ch \
         JOIN notification_channels c ON c.id = ch AND c.enabled AND c.tenant_id = e.tenant_id \
         JOIN tenants x ON x.id = e.tenant_id AND x.is_active \
         WHERE e.state = 'open' AND e.recovery_of IS NULL \
           AND COALESCE(e.released_at, e.created_at) + make_interval(mins => r.escalate_after_minutes) < now() \
           AND NOT {} \
         ORDER BY e.id, ch \
         ON CONFLICT DO NOTHING RETURNING event_id",
        waiting(),
        held("$1")
    )))
    .bind(MONITORING)
    .fetch_all(&mut *tx)
    .await?;
    let mut ids = ids;
    ids.sort_unstable();
    ids.dedup();
    if !ids.is_empty() {
        sqlx::query("UPDATE alert_events SET escalated_at = COALESCE(escalated_at, now()) WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(ids)
}

// ---------------------------------------------------------------- delivery

/// A delivery taken for sending, with what is needed to send it.
#[derive(Debug, Clone, FromRow)]
pub struct Claimed {
    pub id: i64,
    pub tenant_id: Uuid,
    pub attempts: i32,
    pub purpose: String,
    pub event_id: i64,
    pub kind: String,
    pub dedup_key: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub agent_id: Option<Uuid>,
    pub hostname: Option<String>,
    pub cve_id: Option<String>,
    pub patch_job_id: Option<Uuid>,
    pub kev: bool,
    pub occurrences: i32,
    pub recovery_of: Option<i64>,
    /// The problem has ended since the event.
    pub over: bool,
    /// The event, or the end of what held it back.
    pub waiting_since: OffsetDateTime,
    pub channel_id: Uuid,
    pub channel_name: String,
    pub channel_kind: String,
    pub settings: Json<serde_json::Value>,
    pub secret: Option<String>,
}

/// Take up to `limit` due deliveries. A delivery stuck in `sending` past
/// its lock (worker crashed mid-send) is taken again.
pub async fn claim_due(pool: &PgPool, limit: i64, lock_secs: i64) -> DbResult<Vec<Claimed>> {
    Ok(sqlx::query_as(
        "WITH c AS ( \
           UPDATE notification_deliveries d SET status = 'sending', attempts = d.attempts + 1, claimed_at = now(), \
             locked_until = now() + make_interval(secs => $2) \
           WHERE d.id IN (SELECT id FROM notification_deliveries \
             WHERE ((status IN ('pending', 'failed') AND next_attempt_at <= now()) \
                OR (status = 'sending' AND locked_until < now())) \
               AND channel_id IN (SELECT p.id FROM notification_channels p \
                 JOIN tenants x ON x.id = p.tenant_id AND x.is_active) \
             ORDER BY next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED) \
           RETURNING d.id, d.attempts, d.purpose, d.event_id, d.channel_id) \
         SELECT c.id, e.tenant_id, c.attempts, c.purpose, e.id AS event_id, e.kind, e.dedup_key, e.severity, e.title, e.summary, \
           e.agent_id, a.hostname, e.cve_id, e.patch_job_id, e.kev, e.occurrences, e.recovery_of, \
           EXISTS (SELECT 1 FROM alert_events r WHERE r.recovery_of = e.id) AS over, \
           COALESCE(e.released_at, e.created_at) AS waiting_since, ch.id AS channel_id, ch.name AS channel_name, \
           ch.kind AS channel_kind, ch.settings, ch.secret \
         FROM c JOIN alert_events e ON e.id = c.event_id \
         JOIN notification_channels ch ON ch.id = c.channel_id \
         LEFT JOIN agents a ON a.id = e.agent_id \
         ORDER BY c.id",
    )
    .bind(limit)
    .bind(lock_secs as f64)
    .fetch_all(pool)
    .await?)
}

/// Hold a claimed delivery for `lock_secs` more. False when another worker
/// has taken it, because this one was too slow.
pub async fn renew(pool: &PgPool, d: &Claimed, lock_secs: i64) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE notification_deliveries SET locked_until = now() + make_interval(secs => $3) \
         WHERE id = $1 AND status = 'sending' AND attempts = $2",
    )
    .bind(d.id)
    .bind(d.attempts)
    .bind(lock_secs as f64)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Wait until no other worker opens or changes the ticket of this subject.
/// The lock ends with the transaction.
pub async fn lock_ticket(
    pool: &PgPool,
    channel: Uuid,
    subject: &str,
) -> DbResult<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("ticket:{channel}:{subject}"))
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// The ticket that was used last for this subject on this server.
pub async fn ticket(
    pool: &PgPool,
    channel: Uuid,
    subject: &str,
    server: &str,
) -> DbResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT reference FROM notification_tickets \
         WHERE channel_id = $1 AND subject = $2 AND server = $3",
    )
    .bind(channel)
    .bind(subject)
    .bind(server)
    .fetch_optional(pool)
    .await?)
}

pub struct UsedTicket<'a> {
    pub channel: Uuid,
    pub subject: &'a str,
    pub server: &'a str,
    pub reference: &'a str,
    pub label: &'a str,
    pub url: Option<&'a str>,
}

/// Remember the ticket of a subject, and show it on the delivery.
pub async fn set_ticket(pool: &PgPool, delivery: i64, t: &UsedTicket<'_>) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO notification_tickets (channel_id, subject, server, reference) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (channel_id, subject) DO UPDATE \
         SET server = EXCLUDED.server, reference = EXCLUDED.reference, updated_at = now()",
    )
    .bind(t.channel)
    .bind(t.subject)
    .bind(t.server)
    .bind(t.reference)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE notification_deliveries SET ticket_label = $2, ticket_url = $3 WHERE id = $1",
    )
    .bind(delivery)
    .bind(t.label)
    .bind(t.url)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `response` is what the service said when it accepted the message.
pub async fn mark_sent(pool: &PgPool, id: i64, channel: Uuid, response: &str) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE notification_deliveries SET status = 'sent', sent_at = now(), locked_until = NULL, \
           last_error = NULL, response = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(clip(response, 500))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE notification_channels SET last_success_at = now() WHERE id = $1")
        .bind(channel)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Record a failed attempt: retried at `retry_at`, or dead-lettered when
/// `None`; `next_attempt_at` then says when that was. Returns the new status.
pub async fn mark_failed(
    pool: &PgPool,
    id: i64,
    channel: Uuid,
    error: &str,
    retry_at: Option<OffsetDateTime>,
) -> DbResult<&'static str> {
    let status = if retry_at.is_some() { "failed" } else { "dead" };
    let error = clip(error, 1000);
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE notification_deliveries SET status = $2, last_error = $3, locked_until = NULL, \
           next_attempt_at = COALESCE($4, now()) WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(&error)
    .bind(retry_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE notification_channels SET last_failure_at = now(), last_error = $2 WHERE id = $1",
    )
    .bind(channel)
    .bind(&error)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(status)
}

/// Put a dead-lettered delivery back in the queue (after fixing a channel).
pub async fn retry_dead<'e>(db: impl PgExecutor<'e>, id: i64) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE notification_deliveries SET status = 'pending', attempts = 0, next_attempt_at = now(), \
           last_error = NULL WHERE id = $1 AND status = 'dead'",
    )
    .bind(id)
    .execute(db)
    .await?
    .rows_affected()
        > 0)
}

/// Delivery counts by status, for metrics and the dashboard.
pub async fn delivery_counts(pool: &PgPool) -> DbResult<Vec<(String, i64)>> {
    Ok(sqlx::query_as(
        "SELECT status, count(*) FROM notification_deliveries GROUP BY status ORDER BY status",
    )
    .fetch_all(pool)
    .await?)
}

// ---------------------------------------------------------------- events

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AlertEvent {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    #[schema(value_type = Object)]
    pub details: Json<serde_json::Value>,
    pub agent_id: Option<Uuid>,
    pub hostname: Option<String>,
    pub cve_id: Option<String>,
    pub patch_job_id: Option<Uuid>,
    pub kev: bool,
    pub state: String,
    pub recovery_of: Option<i64>,
    pub occurrences: i32,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_seen_at: OffsetDateTime,
    pub acknowledged_by_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub acknowledged_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub resolved_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub escalated_at: Option<OffsetDateTime>,
    pub deliveries_sent: i64,
    pub deliveries_failed: i64,
    /// How far its notifications got: `generated` (not routed yet),
    /// `unmatched` (no rule sends it, so nobody is told), `held`, `queued`,
    /// `processing`, `retrying`, `suppressed`, `delivered` or `dead_letter`.
    /// The worst one when there are several.
    pub delivery_stage: String,
    /// Tickets opened for it: `[{"label": "OPS-12", "url": "https://..."}]`.
    #[schema(value_type = Vec<Object>)]
    pub tickets: Json<serde_json::Value>,
    /// A maintenance period, or an outage of what is in front of it, holds its
    /// notifications back now.
    pub held: bool,
    /// What is in front, while its notifications wait for that. Also set
    /// while it is not certain yet whether that is down.
    pub behind: Option<String>,
    /// Whether the requesting user has read it.
    pub read: bool,
}

#[derive(Debug, Default, Clone)]
pub struct EventFilter<'a> {
    pub id: Option<i64>,
    /// A state, or `unresolved` for open and acknowledged ones.
    pub state: Option<&'a str>,
    pub min_severity: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub agent_id: Option<Uuid>,
    /// First part of the kind (`vulnerability`, `host` or `patch`), or
    /// `monitoring` for [`MONITORING`].
    pub category: Option<&'a str>,
    /// Match on title, summary or CVE id.
    pub search: Option<&'a str>,
    pub unread: Option<bool>,
    /// Whether maintenance or an outage in front holds it back now.
    pub held: Option<bool>,
    /// The most severe first, instead of the newest.
    pub worst_first: bool,
}

/// What the monitoring found on one day, in UTC.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct ProblemDay {
    /// `2027-01-31`
    pub day: String,
    /// Problems that began on this day with high or critical severity.
    pub severe: i64,
    pub other: i64,
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct PastProblem {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub agent_id: Option<Uuid>,
    /// What it is about, such as the service, check or device.
    #[schema(value_type = Object)]
    pub details: Json<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    /// Null while it lasts.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub resolved_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ProblemHistory {
    /// Every day of the period, also those without a problem.
    pub days: Vec<ProblemDay>,
    pub total: i64,
    /// The newest ones.
    pub problems: Vec<PastProblem>,
}

/// Problems of [`MONITORING`] that began in the last `days` days, today
/// included, of one host or of everything.
pub async fn problem_history(
    pool: &PgPool,
    days: i32,
    agent_id: Option<Uuid>,
    limit: i64,
) -> DbResult<ProblemHistory> {
    const FROM: &str = "FROM alert_events e WHERE e.recovery_of IS NULL AND e.kind = ANY($2) \
         AND e.created_at >= (((now() AT TIME ZONE 'UTC')::date - ($1 - 1))::timestamp AT TIME ZONE 'UTC') \
         AND ($3::uuid IS NULL OR e.agent_id = $3)";
    let severe = format!("{} >= {}", rank("p.severity"), rank("'high'"));
    let days: Vec<ProblemDay> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT to_char(d.day, 'YYYY-MM-DD') AS day, count(*) FILTER (WHERE {severe}) AS severe, \
           count(*) FILTER (WHERE NOT {severe}) AS other \
         FROM (SELECT (now() AT TIME ZONE 'UTC')::date - n AS day FROM generate_series(0, $1 - 1) n) d \
         LEFT JOIN (SELECT (e.created_at AT TIME ZONE 'UTC')::date AS day, e.severity {FROM}) p ON p.day = d.day \
         GROUP BY d.day ORDER BY d.day"
    )))
    .bind(days)
    .bind(MONITORING)
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    let problems = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT e.id, e.kind, e.severity, e.title, e.agent_id, e.details, e.created_at, e.resolved_at {FROM} \
         ORDER BY e.created_at DESC, e.id DESC LIMIT $4"
    )))
    .bind(days.len() as i32)
    .bind(MONITORING)
    .bind(agent_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(ProblemHistory {
        total: days.iter().map(|d| d.severe + d.other).sum(),
        days,
        problems,
    })
}

/// Alerts, newest first unless asked otherwise, with the read state of `user`.
pub async fn list_events(
    pool: &PgPool,
    user: Uuid,
    f: &EventFilter<'_>,
    page: PageRequest,
) -> DbResult<Page<AlertEvent>> {
    let page = page.clamped();
    let held = format!(
        "(e.state <> 'resolved' AND ({} OR e.id IN (SELECT id FROM waiting WHERE down)))",
        maintenance::held("$10")
    );
    let filter = format!(
        "($1::text IS NULL OR e.state = $1 OR ($1 = 'unresolved' AND e.state <> 'resolved')) \
         AND ($2::text IS NULL OR {} >= {}) \
         AND ($3::text IS NULL OR e.kind = $3) \
         AND ($4::uuid IS NULL OR e.agent_id = $4) \
         AND ($5::text IS NULL OR split_part(e.kind, '.', 1) = $5 OR ($5 = 'monitoring' AND e.kind = ANY($10))) \
         AND ($6::text IS NULL OR e.title ILIKE $6 OR e.summary ILIKE $6 OR e.cve_id ILIKE $6) \
         AND ($7::bool IS NULL OR $7 <> EXISTS (SELECT 1 FROM alert_reads r \
              WHERE r.alert_id = e.id AND r.user_id = $8)) \
         AND ($9::bigint IS NULL OR e.id = $9) \
         AND ($11::bool IS NULL OR $11 = {held})",
        rank("e.severity"),
        rank("$2::text")
    );
    let worst = match f.worst_first {
        true => format!("{} DESC, ", rank("e.severity")),
        false => String::new(),
    };
    let pattern = f
        .search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::like_pattern);
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{} SELECT count(*) FROM alert_events e WHERE {filter} AND $8::uuid IS NOT NULL",
        waiting()
    )))
    .bind(f.state)
    .bind(f.min_severity)
    .bind(f.kind)
    .bind(f.agent_id)
    .bind(f.category)
    .bind(&pattern)
    .bind(f.unread)
    .bind(user)
    .bind(f.id)
    .bind(MONITORING)
    .bind(f.held)
    .fetch_one(pool)
    .await?;
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} SELECT e.id, e.kind, e.severity, e.title, e.summary, e.details, e.agent_id, a.hostname, e.cve_id, \
           e.patch_job_id, e.kev, e.state, e.recovery_of, e.occurrences, e.created_at, e.last_seen_at, \
           u.username AS acknowledged_by_name, e.acknowledged_at, e.resolved_at, e.escalated_at, \
           (SELECT count(*) FROM notification_deliveries d WHERE d.event_id = e.id AND d.status = 'sent') \
             AS deliveries_sent, \
           (SELECT count(*) FROM notification_deliveries d WHERE d.event_id = e.id AND d.status = 'dead') \
             AS deliveries_failed, {} AS delivery_stage, \
           COALESCE((SELECT jsonb_agg(DISTINCT jsonb_build_object('label', d.ticket_label, 'url', d.ticket_url)) \
             FROM notification_deliveries d WHERE d.event_id = e.id AND d.ticket_label IS NOT NULL), '[]') \
             AS tickets, {held} AS held, w.name AS behind, \
           EXISTS (SELECT 1 FROM alert_reads r WHERE r.alert_id = e.id AND r.user_id = $8) AS read \
         FROM alert_events e LEFT JOIN agents a ON a.id = e.agent_id \
         LEFT JOIN users u ON u.id = e.acknowledged_by LEFT JOIN waiting w ON w.id = e.id \
         WHERE {filter} ORDER BY {worst}e.created_at DESC, e.id DESC LIMIT $12 OFFSET $13",
        waiting(),
        super::alert_trace::stage_of_event()
    )))
    .bind(f.state)
    .bind(f.min_severity)
    .bind(f.kind)
    .bind(f.agent_id)
    .bind(f.category)
    .bind(&pattern)
    .bind(f.unread)
    .bind(user)
    .bind(f.id)
    .bind(MONITORING)
    .bind(f.held)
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

/// Whether there is such an alert, and about this host.
pub async fn is_about(pool: &PgPool, id: i64, agent_id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_events WHERE id = $1 AND agent_id = $2)",
    )
    .bind(id)
    .bind(agent_id)
    .fetch_one(pool)
    .await?)
}

/// Alert counts for the notification center.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct AlertOverview {
    /// Open alerts this user has not read, by any severity.
    pub unread: i64,
    /// Open (unacknowledged) alerts, by severity and by subject.
    pub open: i64,
    pub critical: i64,
    pub high: i64,
    pub vulnerability: i64,
    pub patch: i64,
    pub host: i64,
}

pub async fn overview(pool: &PgPool, user: Uuid) -> DbResult<AlertOverview> {
    Ok(sqlx::query_as(
        "SELECT count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM alert_reads r \
             WHERE r.alert_id = e.id AND r.user_id = $1)) AS unread, \
           count(*) AS open, \
           count(*) FILTER (WHERE severity = 'critical') AS critical, \
           count(*) FILTER (WHERE severity = 'high') AS high, \
           count(*) FILTER (WHERE kind LIKE 'vulnerability.%') AS vulnerability, \
           count(*) FILTER (WHERE kind LIKE 'patch.%') AS patch, \
           count(*) FILTER (WHERE kind LIKE 'host.%') AS host \
         FROM alert_events e WHERE state = 'open' AND recovery_of IS NULL",
    )
    .bind(user)
    .fetch_one(pool)
    .await?)
}

/// Mark one alert read for a user. False when there is no such alert.
pub async fn mark_read(pool: &PgPool, id: i64, user: Uuid) -> DbResult<bool> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM alert_events WHERE id = $1)")
            .bind(id)
            .fetch_one(pool)
            .await?;
    if exists {
        sqlx::query(
            "INSERT INTO alert_reads (user_id, alert_id) \
             SELECT $2, id FROM alert_events WHERE id = $1 ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(user)
        .execute(pool)
        .await?;
    }
    Ok(exists)
}

/// Mark every alert up to `through` read for a user, so alerts raised
/// after the list was loaded stay unread. Returns how many changed.
pub async fn mark_all_read(pool: &PgPool, user: Uuid, through: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "INSERT INTO alert_reads (user_id, alert_id) \
         SELECT $1, id FROM alert_events WHERE id <= $2 ON CONFLICT DO NOTHING",
    )
    .bind(user)
    .bind(through)
    .execute(pool)
    .await?
    .rows_affected())
}

/// What an alert is about, to say how to fix it.
#[derive(Debug, FromRow)]
pub struct Problem {
    pub kind: String,
    #[sqlx(json)]
    pub details: serde_json::Value,
    pub agent_id: Option<Uuid>,
    pub state: String,
}

/// `None` for an unknown alert and for the news that a problem is over.
pub async fn problem(conn: &mut PgConnection, id: i64) -> DbResult<Option<Problem>> {
    Ok(sqlx::query_as(
        "SELECT kind, details, agent_id, state FROM alert_events WHERE id = $1 AND recovery_of IS NULL",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// Acknowledge an open event: stops escalation.
pub async fn acknowledge<'e>(db: impl PgExecutor<'e>, id: i64, user: Uuid) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE alert_events SET state = 'acknowledged', acknowledged_by = $2, acknowledged_at = now() \
         WHERE id = $1 AND state = 'open' AND recovery_of IS NULL",
    )
    .bind(id)
    .bind(user)
    .execute(db)
    .await?
    .rows_affected()
        > 0)
}

/// Delete resolved events (and their deliveries) older than `days`.
pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "DELETE FROM alert_events WHERE state = 'resolved' AND resolved_at < now() - make_interval(days => $1::int)",
    )
    .bind(days)
    .execute(pool)
    .await?
    .rows_affected())
}

// ---------------------------------------------------------------- scanners

/// Rows of `alert_scan_state` that say since when, and until when, hosts could
/// reach a server.
pub(super) const REACHABLE_SINCE: &str = "agents.reachable_since";
pub(super) const REACHABLE_UNTIL: &str = "agents.reachable_until";
/// A longer time without a server starts the count again.
pub(super) const REACHABLE_GAP_SECS: f64 = 120.0;

/// Note that hosts can reach this server now. Without it, every host would
/// look silent after the server itself was away.
pub async fn note_reachable(pool: &PgPool) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO alert_scan_state (name, scanned_until) VALUES ($1, now()) \
         ON CONFLICT (name) DO UPDATE SET scanned_until = now() \
         WHERE NOT EXISTS (SELECT 1 FROM alert_scan_state u \
           WHERE u.name = $2 AND u.scanned_until > now() - make_interval(secs => $3))",
    )
    .bind(REACHABLE_SINCE)
    .bind(REACHABLE_UNTIL)
    .bind(REACHABLE_GAP_SECS)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO alert_scan_state (name, scanned_until) VALUES ($1, now()) \
         ON CONFLICT (name) DO UPDATE SET scanned_until = now()",
    )
    .bind(REACHABLE_UNTIL)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// An active host and how long it has been silent.
#[derive(Debug, Clone, FromRow)]
pub struct Contact {
    pub agent_id: Uuid,
    pub hostname: String,
    /// The last heartbeat, or the enrollment before the first one.
    pub last_seen: OffsetDateTime,
    pub online: bool,
    /// Seconds in which the host could have reported but did not: time
    /// without a server does not count.
    pub silent_secs: f64,
}

/// Every active host, or `None` when no server can be reached by hosts now,
/// so that nothing can be said about them.
pub async fn contacts(pool: &PgPool, offline_after_secs: i64) -> DbResult<Option<Vec<Contact>>> {
    let since: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT s.scanned_until FROM alert_scan_state s JOIN alert_scan_state u ON u.name = $2 \
         WHERE s.name = $1 AND u.scanned_until > now() - make_interval(secs => $3)",
    )
    .bind(REACHABLE_SINCE)
    .bind(REACHABLE_UNTIL)
    .bind(REACHABLE_GAP_SECS)
    .fetch_optional(pool)
    .await?;
    let Some(since) = since else {
        return Ok(None);
    };
    Ok(Some(
        sqlx::query_as(
            "SELECT id AS agent_id, hostname, seen AS last_seen, \
               COALESCE(last_seen_at > now() - make_interval(secs => $2), false) AS online, \
               extract(epoch FROM now() - greatest(seen, $1))::float8 AS silent_secs \
             FROM (SELECT id, hostname, last_seen_at, COALESCE(last_seen_at, enrolled_at) AS seen \
               FROM agents WHERE status = 'active') a",
        )
        .bind(since)
        .bind(offline_after_secs as f64)
        .fetch_all(pool)
        .await?,
    ))
}

/// An unresolved problem event, for reconciliation by a scanner.
#[derive(Debug, Clone, FromRow)]
pub struct OpenProblem {
    pub id: i64,
    pub agent_id: Option<Uuid>,
    pub dedup_key: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub details: Json<serde_json::Value>,
}

/// Unresolved problem events of one kind.
pub async fn open_problems(conn: &mut PgConnection, kind: &str) -> DbResult<Vec<OpenProblem>> {
    Ok(sqlx::query_as(
        "SELECT id, agent_id, dedup_key, severity, title, summary, details FROM alert_events \
         WHERE kind = $1 AND state <> 'resolved' AND recovery_of IS NULL ORDER BY id",
    )
    .bind(kind)
    .fetch_all(conn)
    .await?)
}

/// Close a problem event that a newer event replaces (the problem grew).
/// No recovery is sent: the problem is not over.
pub async fn supersede(conn: &mut PgConnection, id: i64, by: i64) -> DbResult<()> {
    // Whoever was told of the old one was told of this problem.
    sqlx::query(
        "UPDATE alert_events n SET told_before = TRUE FROM alert_events o WHERE n.id = $2 AND o.id = $1 \
         AND (o.told_before OR EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.event_id = o.id \
           AND d.purpose = 'notify' AND d.status NOT IN ('held', 'suppressed')))",
    )
    .bind(id)
    .bind(by)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE alert_events SET state = 'resolved', resolved_at = now(), \
           details = details || jsonb_build_object('superseded_by', $2::bigint) \
         WHERE id = $1 AND state <> 'resolved'",
    )
    .bind(id)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(())
}

/// Update an open problem in place (it shrank): nothing is sent.
pub async fn refresh(
    conn: &mut PgConnection,
    id: i64,
    severity: &str,
    title: &str,
    summary: &str,
    details: &serde_json::Value,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE alert_events SET severity = $2, title = $3, summary = $4, details = $5, last_seen_at = now() \
         WHERE id = $1 AND state <> 'resolved'",
    )
    .bind(id)
    .bind(severity)
    .bind(clip(title, 300))
    .bind(clip(summary, 4000))
    .bind(Json(details))
    .execute(conn)
    .await?;
    Ok(())
}

/// Read and advance a scanner watermark under a row lock, so only one
/// worker scans a window. Returns `(from, to)`, or `None` when another
/// worker holds it.
pub async fn scan_window(
    conn: &mut PgConnection,
    name: &str,
    lag_secs: i64,
) -> DbResult<Option<(OffsetDateTime, OffsetDateTime)>> {
    let row: Option<(OffsetDateTime, OffsetDateTime)> = sqlx::query_as(
        "SELECT scanned_until, GREATEST(scanned_until, now() - make_interval(secs => $2)) \
         FROM alert_scan_state WHERE name = $1 FOR UPDATE SKIP LOCKED",
    )
    .bind(name)
    .bind(lag_secs as f64)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row)
}

pub async fn advance_window(
    conn: &mut PgConnection,
    name: &str,
    to: OffsetDateTime,
) -> DbResult<()> {
    sqlx::query("UPDATE alert_scan_state SET scanned_until = $2 WHERE name = $1")
        .bind(name)
        .bind(to)
        .execute(conn)
        .await?;
    Ok(())
}

/// Open events by severity, for the dashboard badge.
pub async fn open_counts(pool: &PgPool) -> DbResult<Vec<(String, i64)>> {
    Ok(sqlx::query_as(
        "SELECT severity, count(*) FROM alert_events \
         WHERE state = 'open' AND recovery_of IS NULL GROUP BY severity",
    )
    .fetch_all(pool)
    .await?)
}
