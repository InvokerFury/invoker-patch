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
use invoker_database::repo::alerts::{self, Claimed};
use invoker_notification::{ChannelSettings, Message, Purpose, Sender, backoff};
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
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TickStats {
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
        })
    }

    /// One pass: route, escalate, then send what is due.
    pub async fn tick(&self) -> anyhow::Result<TickStats> {
        let mut stats = TickStats::default();
        loop {
            let (events, _) = alerts::route_pending(&self.pool, 200).await?;
            stats.routed += events;
            if events < 200 {
                break;
            }
        }
        stats.escalated = alerts::escalate_due(&self.pool).await?.len();
        let lock = i64::try_from(self.cfg.send_timeout_secs.saturating_mul(2)).unwrap_or(600) + 30;
        let claimed = alerts::claim_due(&self.pool, BATCH, lock).await?;
        for d in claimed {
            match self.deliver(&d).await {
                Ok(()) => {
                    alerts::mark_sent(&self.pool, d.id, d.channel_id).await?;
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
        if let Ok(counts) = alerts::delivery_counts(&self.pool).await {
            for (status, n) in counts {
                metrics::gauge!("invoker_notification_deliveries", "status" => status)
                    .set(n as f64);
            }
        }
        Ok(stats)
    }

    async fn deliver(&self, d: &Claimed) -> Result<(), invoker_notification::SendError> {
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
        let msg = message_for(d, &self.cfg.public_url);
        self.sender.send(&settings, secret.as_deref(), &msg).await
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
    loop {
        match n.tick().await {
            Ok(s) if s != TickStats::default() => tracing::debug!(?s, "notification tick"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "notification tick failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}
