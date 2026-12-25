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

pub struct Forwarder {
    /// Serve the destination in use, or the earlier ones.
    current: bool,
    open: Option<(Destination, Syslog)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub records: usize,
    pub failed: bool,
}

impl Forwarder {
    pub fn new(current: bool) -> Self {
        Self {
            current,
            open: None,
        }
    }

    /// Send one batch.
    pub async fn tick(&mut self, pool: &PgPool) -> anyhow::Result<Sent> {
        let mut tx = pool.begin().await?;
        let Some(claimed) = forward::claim(&mut tx, self.current).await? else {
            return Ok(Sent::default());
        };
        let (id, d) = (claimed.id, claimed.destination);
        let (ids, records) = forward::waiting(&mut tx, id, BATCH).await?;
        let host = syslog::hostname();
        let messages: Vec<String> = records
            .iter()
            .map(|r| forward::message(r, &d, &host, env!("CARGO_PKG_VERSION")))
            .collect();
        let done = self.send(&d, &messages).await;
        let failed = match done {
            Ok(()) => {
                forward::sent(&mut tx, id, &ids).await?;
                metrics::counter!("invoker_audit_forwarded_total").increment(messages.len() as u64);
                false
            }
            Err(error) => {
                self.open = None;
                tracing::warn!(host = d.host, port = d.port, %error, "the audit log could not be forwarded");
                if forward::failed(&mut tx, id, &error, ALERT_AFTER).await? {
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

pub async fn run_loop(pool: PgPool, stop: watch::Receiver<bool>) {
    // Apart, so that an earlier destination that is gone delays nothing.
    tokio::join!(
        serve(&pool, Forwarder::new(true), stop.clone()),
        serve(&pool, Forwarder::new(false), stop),
    );
}

/// How long to wait after a tick.
fn next_wait(last: Duration, sent: &Sent) -> Duration {
    if sent.failed {
        (last.max(TICK) * 2).min(MAX_WAIT)
    } else if sent.records as i64 == BATCH {
        // More may wait.
        Duration::ZERO
    } else {
        TICK
    }
}

async fn give_up(pool: &PgPool) -> anyhow::Result<u64> {
    let mut conn = pool.acquire().await?;
    Ok(forward::give_up(&mut conn).await?)
}

async fn serve(pool: &PgPool, mut forwarder: Forwarder, mut stop: watch::Receiver<bool>) {
    let mut wait = TICK;
    loop {
        match forwarder.tick(pool).await {
            Ok(sent) => wait = next_wait(wait, &sent),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "forwarding the audit log failed");
                wait = MAX_WAIT;
            }
        }
        if !forwarder.current {
            match give_up(pool).await {
                Ok(0) => {}
                Ok(records) => tracing::warn!(
                    records,
                    "audit records for a destination that is no longer used were not sent"
                ),
                Err(e) => tracing::warn!(error = %e, "could not tidy the audit outbox"),
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_after_each_failure_also_during_a_backlog() {
        let sent = |records, failed| Sent { records, failed };
        let mut wait = next_wait(TICK, &sent(BATCH as usize, false));
        assert_eq!(wait, Duration::ZERO);
        for expected in [4, 8, 16, 32, 60, 60] {
            wait = next_wait(wait, &sent(0, true));
            assert_eq!(wait.as_secs(), expected);
        }
        assert_eq!(next_wait(wait, &sent(1, false)), TICK);
    }
}
