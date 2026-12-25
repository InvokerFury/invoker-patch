//! Sends the audit log to the syslog server chosen in the dashboard.
//!
//! A record leaves the outbox only after it was sent, so an outage delays
//! records but does not lose them. A record can arrive twice; its id tells.

use std::time::Duration;

use invoker_audit::forward::{self, Destination};
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_notification::syslog::{self, Syslog};
use sqlx::PgPool;
use tokio::sync::watch;

const TICK: Duration = Duration::from_secs(2);
const MAX_WAIT: Duration = Duration::from_secs(60);
const BATCH: i64 = 200;
/// Short interruptions, such as a restart of the receiver, are normal.
const ALERT_AFTER: time::Duration = time::Duration::minutes(5);

#[derive(Default)]
pub struct Forwarder {
    open: Option<(Destination, Syslog)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub records: usize,
    pub failed: bool,
}

impl Forwarder {
    /// Send one batch.
    pub async fn tick(&mut self, pool: &PgPool) -> anyhow::Result<Sent> {
        let mut tx = pool.begin().await?;
        let Some(d) = forward::claim(&mut tx).await? else {
            self.open = None;
            return Ok(Sent::default());
        };
        let (ids, records) = forward::waiting(&mut tx, BATCH).await?;
        if ids.is_empty() {
            return Ok(Sent::default());
        }
        let host = syslog::hostname();
        let messages: Vec<String> = records
            .iter()
            .map(|r| forward::message(r, &d, &host, env!("CARGO_PKG_VERSION")))
            .collect();
        let done = self.send(&d, &messages).await;
        let failed = match done {
            Ok(()) => {
                forward::sent(&mut tx, &ids).await?;
                metrics::counter!("invoker_audit_forwarded_total").increment(messages.len() as u64);
                false
            }
            Err(error) => {
                self.open = None;
                tracing::warn!(host = d.host, port = d.port, %error, "the audit log could not be forwarded");
                if forward::failed(&mut tx, &error, ALERT_AFTER).await? && d.enabled {
                    alerts::emit(&mut tx, &alert(&d, &error)).await?;
                }
                true
            }
        };
        tx.commit().await?;
        Ok(Sent {
            records: if failed { 0 } else { messages.len() },
            failed,
        })
    }

    async fn send(&mut self, d: &Destination, messages: &[String]) -> Result<(), String> {
        if self.open.as_ref().is_none_or(|(used, _)| used != d) {
            let c = Syslog::open(
                &d.host,
                d.port,
                &d.transport,
                &d.framing,
                d.ca_pem.as_deref(),
            )
            .await?;
            self.open = Some((d.clone(), c));
        }
        match &mut self.open {
            Some((_, c)) => c.send(messages).await,
            None => Err("not connected".into()),
        }
    }
}

fn alert(d: &Destination, error: &str) -> NewEvent {
    NewEvent {
        kind: "audit.forwarding_failed".into(),
        severity: "high".into(),
        dedup_key: "audit.forwarding_failed".into(),
        title: "The audit log does not reach the SIEM".into(),
        summary: format!(
            "{}:{} has failed for more than {} minutes: {error}. The records are kept and sent once it works again.",
            d.host,
            d.port,
            ALERT_AFTER.whole_minutes()
        ),
        informational: true,
        ..NewEvent::default()
    }
}

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    let mut forwarder = Forwarder::default();
    let mut wait = TICK;
    loop {
        match forwarder.tick(&pool).await {
            Ok(s) if s.failed => wait = (wait * 2).min(MAX_WAIT),
            // More may wait.
            Ok(s) if s.records as i64 == BATCH => wait = Duration::ZERO,
            Ok(_) => wait = TICK,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "forwarding the audit log failed");
                wait = MAX_WAIT;
            }
        }
        match forward::give_up(&pool).await {
            Ok(0) => {}
            Ok(records) => tracing::warn!(
                records,
                "audit records from before forwarding was turned off were not sent"
            ),
            Err(e) => tracing::warn!(error = %e, "could not tidy the audit outbox"),
        }
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => break,
        }
    }
}
