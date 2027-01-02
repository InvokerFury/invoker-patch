//! How far an alert got on its way from the event to a channel, and whether
//! the way works: for the dashboard, the metrics and the watchdog.

use serde::Serialize;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::alerts::{self, NewEvent};
use super::channels::{self, Delivery};
use crate::scope::DEFAULT_TENANT;
use crate::{DbError, DbResult, PageRequest};

/// The state of a delivery `d` for people.
pub(crate) const STAGE: &str = "CASE d.status WHEN 'pending' THEN 'queued' WHEN 'sending' THEN 'processing' \
    WHEN 'failed' THEN 'retrying' WHEN 'sent' THEN 'delivered' WHEN 'dead' THEN 'dead_letter' ELSE d.status END";

/// The state of the alert `e`: that of its delivery that needs attention
/// most, or why there is none.
pub(crate) fn stage_of_event() -> String {
    format!(
        "CASE WHEN e.routed_at IS NULL THEN 'generated' ELSE COALESCE((SELECT {STAGE} FROM notification_deliveries d \
           WHERE d.event_id = e.id ORDER BY array_position(\
             ARRAY['dead', 'failed', 'sending', 'pending', 'held', 'sent', 'suppressed'], d.status) LIMIT 1), 'unmatched') END"
    )
}

/// A rule, and why it does or does not send an alert.
#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct RuleCheck {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub muted: bool,
    /// What of the rule is not met: `kind`, `severity`, `criticality`,
    /// `host`, `group`, `environment` or `kev`. Empty when it matches.
    pub unmet: Vec<String>,
    pub min_severity: String,
    /// Channels of the rule that are enabled.
    pub channels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Trace {
    pub event_id: i64,
    /// The stage of the alert, as in the list of alerts.
    pub stage: String,
    /// When the event was written. That happens in the transaction of what
    /// caused it, so it is also when it was committed to the queue.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub generated_at: OffsetDateTime,
    /// When the worker last compared it with the rules.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub routed_at: Option<OffsetDateTime>,
    /// This tells that a problem is over: it goes to whoever was told of the
    /// problem, and the rules are not compared again.
    pub recovery: bool,
    /// The rules as they are now, which may differ from when it was routed.
    pub rules: Vec<RuleCheck>,
    pub deliveries: Vec<Delivery>,
}

pub async fn trace(pool: &PgPool, id: i64) -> DbResult<Trace> {
    type Row = (String, OffsetDateTime, Option<OffsetDateTime>, bool);
    // Only constants are put together here.
    let (stage, generated_at, routed_at, recovery): Row =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {}, e.created_at, e.routed_at, e.recovery_of IS NOT NULL FROM alert_events e WHERE e.id = $1",
            stage_of_event()
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(DbError::NotFound)?;
    let unmet = alerts::conditions()
        .map(|(what, sql)| format!("CASE WHEN NOT {sql} THEN '{what}' END"))
        .join(", ");
    let rules = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.id, r.name, r.enabled, COALESCE(r.muted_until > now(), FALSE) AS muted, \
           array_remove(ARRAY[{unmet}]::text[], NULL) AS unmet, r.min_severity, \
           ARRAY(SELECT c.name FROM notification_channels c WHERE c.id = ANY(r.channel_ids) AND c.enabled ORDER BY c.name) \
             AS channels \
         FROM alert_events e JOIN alert_rules r ON r.tenant_id = e.tenant_id \
         WHERE e.id = $1 AND e.recovery_of IS NULL ORDER BY r.name"
    )))
    .bind(id)
    .fetch_all(pool)
    .await?;
    let page = PageRequest {
        limit: 50,
        offset: 0,
    };
    Ok(Trace {
        event_id: id,
        stage,
        generated_at,
        routed_at,
        recovery,
        rules,
        deliveries: channels::deliveries(pool, None, None, Some(id), page)
            .await?
            .items,
    })
}

// ---------------------------------------------------------------- health

/// Parts of the worker that alerts depend on, by their row in
/// `alert_scan_state`, and after how many seconds without a finished pass
/// something is wrong.
pub const PARTS: [(&str, i64); 3] = [(DISPATCH, 300), (SCAN, 300), (HOST_SCAN, 300)];
/// Routing and sending.
pub const DISPATCH: &str = "done.dispatch";
/// Alerts about services, checks, vulnerabilities and devices.
pub const SCAN: &str = "done.scan";
/// Alerts about silent hosts and resources.
pub const HOST_SCAN: &str = "done.host_scan";

/// A message that waits longer than this is late.
pub const LATE_SECS: i64 = 900;

/// Note that a part finished a pass without an error.
pub async fn done(pool: &PgPool, part: &str) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO alert_scan_state (name, scanned_until) VALUES ($1, now()) \
         ON CONFLICT (name) DO UPDATE SET scanned_until = now() \
         WHERE alert_scan_state.scanned_until < now() - interval '20 seconds'",
    )
    .bind(part)
    .execute(pool)
    .await?;
    Ok(())
}

/// Parts of [`PARTS`] that did not finish a pass for too long. `delivers` is
/// `notifications.enabled`: without it, nobody is expected to send.
pub async fn stuck(pool: &PgPool, delivers: bool) -> DbResult<Vec<String>> {
    let (names, secs): (Vec<&str>, Vec<i64>) = PARTS
        .into_iter()
        .filter(|(part, _)| delivers || *part != DISPATCH)
        .unzip();
    Ok(sqlx::query_scalar(
        "SELECT p.name FROM unnest($1::text[], $2::bigint[]) WITH ORDINALITY p(name, secs, n) \
         LEFT JOIN alert_scan_state s ON s.name = p.name \
         WHERE COALESCE(s.scanned_until < now() - make_interval(secs => p.secs), TRUE) ORDER BY p.n",
    )
    .bind(names)
    .bind(secs)
    .fetch_all(pool)
    .await?)
}

/// Messages that should be sent by now.
#[derive(Debug, Clone, Default, Serialize, FromRow, utoipa::ToSchema)]
pub struct Queue {
    /// Waiting, being sent or to be tried again.
    pub waiting: i64,
    /// Age of the oldest of them.
    pub oldest_secs: Option<i64>,
    pub retrying: i64,
    /// Due for more than [`LATE_SECS`], so nobody sends them.
    pub overdue: i64,
    pub dead: i64,
    /// Alerts that were not compared with the rules yet.
    pub unrouted: i64,
}

pub async fn queue(pool: &PgPool) -> DbResult<Queue> {
    Ok(sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status <> 'dead') AS waiting, \
           extract(epoch FROM now() - min(created_at) FILTER (WHERE status <> 'dead'))::bigint AS oldest_secs, \
           count(*) FILTER (WHERE status = 'failed') AS retrying, \
           count(*) FILTER (WHERE status <> 'dead' AND next_attempt_at < now() - make_interval(secs => $1) \
             AND COALESCE(locked_until < now(), TRUE)) AS overdue, \
           count(*) FILTER (WHERE status = 'dead') AS dead, \
           (SELECT count(*) FROM alert_events WHERE routed_at IS NULL) AS unrouted \
         FROM notification_deliveries WHERE status IN ('pending', 'sending', 'failed', 'dead') \
           AND channel_id IN (SELECT c.id FROM notification_channels c JOIN tenants x ON x.id = c.tenant_id AND x.is_active)",
    )
    .bind(LATE_SECS as f64)
    .fetch_one(pool)
    .await?)
}

/// Whether alerts can reach people.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Health {
    /// What is wrong: `delivery_off` (`notifications.enabled` is off, and
    /// only `worker_stuck` is looked at then), `no_channel`, `no_rule` (alerts are recorded, but sent
    /// to nobody), `worker_stuck`, `late` (messages are due for more than
    /// 15 minutes), `channel_failing` or `unmatched` (an open alert of high or
    /// critical severity that no rule sends). Empty when all is well.
    pub problems: Vec<&'static str>,
    /// Parts of the worker that did not finish a pass for some minutes.
    pub stuck: Vec<String>,
    #[serde(flatten)]
    pub queue: Queue,
    /// Names of enabled channels whose last message failed.
    pub failing_channels: Vec<String>,
    /// Open alerts of high or critical severity that no rule sends.
    pub unmatched: i64,
}

pub async fn health(pool: &PgPool, delivers: bool) -> DbResult<Health> {
    let (stuck, queue, failing) =
        tokio::try_join!(stuck(pool, delivers), queue(pool), failing_channels(pool))?;
    let (channels, rules, unmatched): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM notification_channels WHERE enabled), \
           (SELECT count(*) FROM alert_rules r WHERE r.enabled AND EXISTS \
             (SELECT 1 FROM notification_channels c WHERE c.enabled AND c.id = ANY(r.channel_ids))), \
           (SELECT count(*) FROM alert_events e WHERE e.state = 'open' AND e.recovery_of IS NULL \
             AND e.routed_at IS NOT NULL AND e.severity IN ('high', 'critical') AND NOT e.told_before \
             AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.event_id = e.id))",
    )
    .fetch_one(pool)
    .await?;
    let mut problems = vec![];
    for (found, problem) in [
        (!delivers, "delivery_off"),
        (delivers && channels == 0, "no_channel"),
        (delivers && channels > 0 && rules == 0, "no_rule"),
        (!stuck.is_empty(), "worker_stuck"),
        (delivers && queue.overdue > 0, "late"),
        (delivers && !failing.is_empty(), "channel_failing"),
        (delivers && rules > 0 && unmatched > 0, "unmatched"),
    ] {
        if found {
            problems.push(problem);
        }
    }
    Ok(Health {
        problems,
        stuck,
        queue,
        failing_channels: failing.into_iter().map(|c| c.name).collect(),
        unmatched,
    })
}

#[derive(Debug, Clone, FromRow)]
pub struct FailingChannel {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub last_error: Option<String>,
    /// It gave up on a message, or has been trying for more than
    /// [`LATE_SECS`]. Without that it may only be a short hiccup, or a message
    /// that was queued again and not tried yet.
    pub gave_up: bool,
}

/// Enabled channels that gave up on a message, or have been trying for more
/// than [`LATE_SECS`], and accepted nothing since: no alert and no test.
pub async fn failing_channels(pool: &PgPool) -> DbResult<Vec<FailingChannel>> {
    let mut all = unproven_channels(pool).await?;
    all.retain(|c| c.gave_up);
    Ok(all)
}

/// Enabled channels that accepted nothing since their last failure.
pub async fn unproven_channels(pool: &PgPool) -> DbResult<Vec<FailingChannel>> {
    Ok(sqlx::query_as(
        // A message that it gave up on before it last worked says nothing
        // about now. `next_attempt_at` of a dead one is when it gave up.
        "SELECT c.id, c.tenant_id, c.name, c.last_error, \
           EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.channel_id = c.id \
             AND ((d.status = 'dead' AND d.next_attempt_at > w.at) \
               OR (d.status IN ('failed', 'sending') \
                 AND d.created_at < now() - make_interval(secs => $1)))) AS gave_up \
         FROM notification_channels c \
         CROSS JOIN LATERAL (SELECT GREATEST(COALESCE(c.last_success_at, '-infinity'), \
             CASE WHEN c.last_test_error IS NULL THEN COALESCE(c.last_test_at, '-infinity') \
               ELSE '-infinity' END) AS at) w \
         WHERE c.enabled AND c.last_failure_at > w.at \
         ORDER BY c.name",
    )
    .bind(LATE_SECS as f64)
    .fetch_all(pool)
    .await?)
}

/// What is said about a channel that fails. The message goes out through the
/// other channels of the rules.
pub fn failing_event(c: &FailingChannel) -> NewEvent {
    NewEvent {
        kind: "notifications.failing".into(),
        severity: "high".into(),
        dedup_key: format!("notifications.failing:{}", c.id),
        title: format!("Messages to {} are not delivered", c.name),
        summary: format!(
            "The last answer was: {}. Correct the channel, send a test, then queue the messages again \
             under Notifications > Delivery history.",
            c.last_error.as_deref().unwrap_or("none")
        ),
        details: serde_json::json!({ "channel": c.name }),
        tenant_id: Some(c.tenant_id),
        ..NewEvent::default()
    }
}

/// Why no alert can reach anybody now, for somebody outside who watches
/// this. `None` while alerts are found and sent. One channel that fails is
/// said through the others. Channels of other customers do not count: they
/// must not be able to silence the watchdog of the operator.
pub async fn blocked(pool: &PgPool, delivers: bool) -> DbResult<Option<String>> {
    let stuck = stuck(pool, delivers).await?;
    if !stuck.is_empty() {
        return Ok(Some(format!("no finished pass: {}", stuck.join(", "))));
    }
    // Without a server for the agents, a silent host cannot be told from one
    // that only cannot report. It is looked at only where hosts reported.
    let unreachable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_scan_state WHERE name = $1 \
           AND scanned_until < now() - make_interval(secs => $2)) \
         AND EXISTS (SELECT 1 FROM agents WHERE status = 'active')",
    )
    .bind(alerts::REACHABLE_UNTIL)
    .bind(alerts::REACHABLE_GAP_SECS)
    .fetch_one(pool)
    .await?;
    if unreachable {
        return Ok(Some("hosts cannot reach a server".to_owned()));
    }
    if !delivers {
        return Ok(None);
    }
    let overdue = queue(pool).await?.overdue;
    if overdue > 0 {
        return Ok(Some(format!("{overdue} messages are overdue")));
    }
    let failing: Vec<Uuid> = failing_channels(pool)
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect();
    // Channels that alerts go to, and how many of them work.
    let (used, working): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE c.id <> ALL($2)) FROM notification_channels c \
         WHERE c.enabled AND c.tenant_id = $1 AND EXISTS (SELECT 1 FROM alert_rules r \
           WHERE r.enabled AND r.tenant_id = c.tenant_id AND c.id = ANY(r.channel_ids))",
    )
    .bind(DEFAULT_TENANT)
    .bind(failing)
    .fetch_one(pool)
    .await?;
    Ok((used > 0 && working == 0).then(|| "every channel of the alert rules fails".to_owned()))
}
