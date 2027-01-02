//! Notification delivery: route new alert events to channels, escalate
//! events left open, and send due deliveries with retries.
//!
//! Every alert is written to `alert_events` in the same transaction as the
//! change that caused it (transactional outbox), so nothing is lost when a
//! channel or this worker is down. Deliveries are claimed with
//! `FOR UPDATE SKIP LOCKED`, retried with exponential backoff and
//! dead-lettered after `max_attempts`; dead letters stay visible and can
//! be requeued from the dashboard. Credentials are decrypted only in
//! memory, right before a send, and never logged.

use std::sync::Arc;
use std::time::Duration;

use invoker_config::NotificationConfig;
use invoker_database::repo::alert_trace;
use invoker_database::repo::alerts::{self, Claimed};
use invoker_database::scope;
use invoker_notification::{ChannelSettings, Message, Purpose, Sender, Subject, backoff};
use invoker_secrets::SecretBox;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;

/// How often the outbox is checked.
pub const TICK: Duration = Duration::from_secs(5);
/// Deliveries sent per tick.
const BATCH: i64 = 50;

pub struct Notifier {
    pub pool: PgPool,
    pub cfg: NotificationConfig,
    pub secrets: Arc<SecretBox>,
    pub sender: Sender,
    private_destinations: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TickStats {
    /// Held back by a maintenance period that is over.
    pub released: u64,
    pub routed: usize,
    pub escalated: usize,
    pub sent: usize,
    pub retried: usize,
    pub dead: usize,
}

impl Notifier {
    pub fn new(
        pool: PgPool,
        cfg: NotificationConfig,
        secrets: Arc<SecretBox>,
    ) -> anyhow::Result<Self> {
        let sender = Sender::new(
            &cfg.telegram_api_url,
            Duration::from_secs(cfg.send_timeout_secs),
        )
        .map_err(anyhow::Error::msg)?;
        Ok(Self {
            pool,
            cfg,
            secrets,
            sender,
            private_destinations: false,
        })
    }

    /// Let customers name addresses of private networks.
    pub fn private_destinations(mut self, allowed: bool) -> Self {
        self.private_destinations = allowed;
        self
    }

    /// One pass: route, escalate, then send what is due.
    pub async fn tick(&self) -> anyhow::Result<TickStats> {
        let mut stats = TickStats {
            released: alerts::release_held(&self.pool).await?,
            ..TickStats::default()
        };
        loop {
            let (events, created) = alerts::route_pending(&self.pool, 200).await?;
            metrics::counter!("invoker_alert_events_routed_total").increment(events as u64);
            metrics::counter!("invoker_notification_deliveries_created_total").increment(created);
            stats.routed += events;
            if events < 200 {
                break;
            }
        }
        stats.escalated = alerts::escalate_due(&self.pool).await?.len();
        // A ticket takes up to three requests.
        let lock = i64::try_from(self.cfg.send_timeout_secs.saturating_mul(4)).unwrap_or(600) + 30;
        let claimed = alerts::claim_due(&self.pool, BATCH, lock).await?;
        for d in claimed {
            // A slow channel is not a worker that stands still.
            alert_trace::done(&self.pool, alert_trace::DISPATCH).await?;
            // Two workers must not open two tickets for one problem.
            let _ticket = if matches!(d.channel_kind.as_str(), "jira" | "servicenow") {
                Some(alerts::lock_ticket(&self.pool, d.channel_id, &ticket_subject(&d)).await?)
            } else {
                None
            };
            // The locks of a batch start together, and the ones before may
            // have been slow.
            if !alerts::renew(&self.pool, &d, lock).await? {
                continue;
            }
            match self.deliver(&d).await {
                Ok(response) => {
                    alerts::mark_sent(&self.pool, d.id, d.channel_id, &response).await?;
                    // An escalation waits on purpose.
                    if d.purpose == "notify" {
                        let waited = OffsetDateTime::now_utc() - d.waiting_since;
                        metrics::histogram!("invoker_notification_latency_seconds", "channel" => d.channel_kind.clone())
                            .record(waited.as_seconds_f64().max(0.0));
                    }
                    metrics::counter!("invoker_notifications_sent_total", "channel" => d.channel_kind.clone()).increment(1);
                    tracing::info!(delivery = d.id, event = d.event_id, channel = %d.channel_name, "notification sent");
                    stats.sent += 1;
                }
                Err(e) => {
                    let attempts = u32::try_from(d.attempts).unwrap_or(u32::MAX);
                    let retry_at = (e.retryable && attempts < self.cfg.max_attempts).then(|| {
                        let wait = backoff(
                            attempts,
                            Duration::from_secs(self.cfg.base_backoff_secs),
                            Duration::from_secs(self.cfg.max_backoff_secs),
                            jitter(),
                        )
                        .max(e.retry_after.unwrap_or_default());
                        OffsetDateTime::now_utc() + wait
                    });
                    let status =
                        alerts::mark_failed(&self.pool, d.id, d.channel_id, &e.message, retry_at)
                            .await?;
                    metrics::counter!("invoker_notifications_failed_total", "channel" => d.channel_kind.clone(), "status" => status).increment(1);
                    if status == "dead" {
                        tracing::error!(delivery = d.id, event = d.event_id, channel = %d.channel_name, attempts, error = %e.message, "notification dead-lettered");
                        stats.dead += 1;
                    } else {
                        tracing::warn!(delivery = d.id, event = d.event_id, channel = %d.channel_name, attempts, error = %e.message, "notification failed; will retry");
                        stats.retried += 1;
                    }
                }
            }
        }
        self.report().await?;
        alert_trace::done(&self.pool, alert_trace::DISPATCH).await?;
        Ok(stats)
    }

    /// Figures about the queue for Prometheus.
    async fn report(&self) -> anyhow::Result<()> {
        // A status that no delivery has any more is 0, not its last figure.
        const STATUSES: [&str; 7] = [
            "pending",
            "sending",
            "failed",
            "sent",
            "dead",
            "suppressed",
            "held",
        ];
        let counts = alerts::delivery_counts(&self.pool).await?;
        for status in STATUSES {
            let n = counts.iter().find(|(s, _)| s == status).map_or(0, |c| c.1);
            metrics::gauge!("invoker_notification_deliveries", "status" => status).set(n as f64);
        }
        let q = alert_trace::queue(&self.pool).await?;
        metrics::gauge!("invoker_notification_oldest_waiting_seconds")
            .set(q.oldest_secs.unwrap_or(0) as f64);
        metrics::gauge!("invoker_notification_overdue").set(q.overdue as f64);
        metrics::gauge!("invoker_alert_events_unrouted").set(q.unrouted as f64);
        let failing = alert_trace::failing_channels(&self.pool).await?;
        metrics::gauge!("invoker_notification_channels_failing").set(failing.len() as f64);
        metrics::gauge!("invoker_notification_last_pass_timestamp_seconds")
            .set(OffsetDateTime::now_utc().unix_timestamp() as f64);
        Ok(())
    }

    async fn deliver(&self, d: &Claimed) -> Result<String, invoker_notification::SendError> {
        use invoker_notification::SendError;
        let settings = ChannelSettings::from_stored(&d.channel_kind, &d.settings.0)
            .map_err(|e| SendError::permanent(format!("channel settings are invalid: {e}")))?;
        let secret = match &d.secret {
            Some(sealed) => Some(
                self.secrets
                    .open(&channel_context(d.channel_id), sealed)
                    .map_err(|e| {
                        SendError::permanent(format!(
                            "the channel credential cannot be decrypted: {e}"
                        ))
                    })?,
            ),
            None => None,
        };
        let sender = self
            .sender
            .reaching(scope::reach(d.tenant_id, self.private_destinations));
        let msg = message_for(d, &self.cfg.public_url);
        let Some(server) = settings.ticket_server() else {
            return sender.send(&settings, secret.as_deref(), &msg).await;
        };
        let key = ticket_subject(d);
        let stored = |e| SendError::retry(format!("the ticket could not be looked up: {e}"));
        let known = alerts::ticket(&self.pool, d.channel_id, &key, &server)
            .await
            .map_err(stored)?;
        let subject = Subject {
            // Another channel or installation has its own tickets.
            key: &format!("{}:{key}", d.channel_id),
            known: known.as_deref(),
            over: d.over,
        };
        let ticket = sender
            .send_ticket(&settings, secret.as_deref(), &msg, Some(subject))
            .await?;
        let mut response = String::new();
        if let Some(t) = ticket {
            response = format!("Ticket {}", t.label);
            let used = alerts::UsedTicket {
                channel: d.channel_id,
                subject: &key,
                server: &server,
                reference: &t.reference,
                label: &t.label,
                url: t.url.as_deref(),
            };
            // The message has arrived: trying again would send it twice.
            if let Err(e) = alerts::set_ticket(&self.pool, d.id, &used).await {
                tracing::warn!(delivery = d.id, ticket = t.label, error = %e, "the ticket could not be stored");
            }
        }
        Ok(response)
    }
}

/// What gets one ticket: a patch job, the findings of one kind on one host,
/// or a single problem.
fn ticket_subject(d: &Claimed) -> String {
    match (d.patch_job_id, d.agent_id) {
        (Some(job), _) => format!("job:{job}"),
        // Their key changes with every new CVE.
        (None, Some(host)) if d.kind.starts_with("vulnerability.") => {
            format!("{}:{host}", d.kind)
        }
        _ => d.dedup_key.clone(),
    }
}

/// Encryption context binding a sealed credential to its channel.
pub fn channel_context(id: uuid::Uuid) -> String {
    format!("channel:{id}")
}

/// Build the message for a claimed delivery.
pub fn message_for(d: &Claimed, public_url: &str) -> Message {
    let purpose = if d.recovery_of.is_some() {
        Purpose::Recovery
    } else if d.purpose == "escalation" {
        Purpose::Escalation
    } else {
        Purpose::Notify
    };
    let base = public_url.trim_end_matches('/');
    let link = (!base.is_empty()).then(|| {
        if let Some(job) = d.patch_job_id {
            format!("{base}/patching/{job}")
        } else if let (Some(agent), Some(_)) = (d.agent_id, &d.cve_id) {
            format!("{base}/hosts/{agent}?tab=vulnerabilities")
        } else if let Some(cve) = &d.cve_id {
            format!("{base}/cves/{cve}")
        } else if let Some(agent) = d.agent_id {
            format!("{base}/hosts/{agent}")
        } else {
            format!("{base}/notifications")
        }
    });
    Message {
        event_id: Some(d.event_id),
        purpose,
        severity: d.severity.clone(),
        title: d.title.clone(),
        summary: d.summary.clone(),
        hostname: d.hostname.clone(),
        cve_id: d.cve_id.clone(),
        kev: d.kev,
        occurrences: d.occurrences,
        link,
    }
}

fn jitter() -> f64 {
    (uuid::Uuid::new_v4().as_u128() % 10_000) as f64 / 10_000.0
}

pub async fn run_loop(n: Notifier, mut stop: watch::Receiver<bool>) {
    if !n.secrets.is_enabled() {
        tracing::warn!(
            "no secrets master key is configured: channels with credentials cannot be used"
        );
    }
    metrics::gauge!("invoker_notification_last_pass_timestamp_seconds").set(0.0);
    loop {
        match n.tick().await {
            Ok(s) if s != TickStats::default() => tracing::debug!(?s, "notification tick"),
            Ok(_) => {}
            Err(e) => {
                metrics::counter!("invoker_notification_pass_failures_total").increment(1);
                tracing::error!(error = %format!("{e:#}"), "notification tick failed");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}
