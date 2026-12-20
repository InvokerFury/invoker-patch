//! The long-running agent loop: heartbeats, inventory uploads, certificate
//! renewal and the offline spool.
//!
//! The loop is single-threaded and does one thing at a time, which keeps CPU
//! and memory use predictable on busy production hosts.

use std::time::Duration;

use anyhow::Context;
use invoker_agent_protocol::{
    AgentHealth, Heartbeat, HeartbeatResponse, InventoryReport, RenewRequest, RenewResponse, paths,
};
use tokio::time::{Instant, sleep_until};

use crate::client::{self, AgentClient, SendError};
use crate::collect;
use crate::config::AgentConfigFile;
use crate::state::{State, spool};

/// Renew when less than a third of the validity, and at most ten days, remains.
const RENEW_BEFORE_MAX: time::Duration = time::Duration::days(10);

pub fn renewal_due(
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> bool {
    let validity: time::Duration = not_after - not_before;
    let threshold = std::cmp::min(validity / 3i32, RENEW_BEFORE_MAX);
    not_after - now <= threshold
}
const RENEW_CHECK_EVERY: Duration = Duration::from_secs(3600);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A revoked agent keeps checking slowly so an operator sees it, but never hammers the server.
const REJECTED_RETRY: Duration = Duration::from_secs(900);

#[derive(Debug, serde::Deserialize)]
struct InventoryAck {
    unchanged: bool,
    changes: usize,
    packages: usize,
}

pub fn backoff(failures: u32) -> Duration {
    let secs = 5u64.saturating_mul(1u64 << failures.min(10));
    Duration::from_secs(secs).min(MAX_BACKOFF)
}

struct Agent {
    cfg: AgentConfigFile,
    state: State,
    client: AgentClient,
    health: AgentHealth,
    hb_failures: u32,
    inv_failures: u32,
    /// From the last successful collection (RPM needs the package list to know).
    reboot_required: bool,
    next_heartbeat: Instant,
    next_inventory: Instant,
    next_renew_check: Instant,
}

pub async fn run(cfg: AgentConfigFile) -> anyhow::Result<()> {
    let state = State::load(&cfg.state_dir)
        .context("agent is not enrolled; run `invoker-agent enroll` first")?;
    let client = AgentClient::new(&state)?;
    tracing::info!(
        agent = %state.identity.agent_id,
        endpoint = %state.identity.agent_endpoint,
        version = env!("CARGO_PKG_VERSION"),
        "agent starting"
    );
    let now = Instant::now();
    let mut agent = Agent {
        health: AgentHealth {
            spooled_reports: u32::from(spool::exists(&state.spool_path())),
            ..Default::default()
        },
        cfg,
        state,
        client,
        hb_failures: 0,
        inv_failures: 0,
        reboot_required: false,
        next_heartbeat: now,
        next_inventory: now,
        next_renew_check: now,
    };

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let wake = agent
            .next_heartbeat
            .min(agent.next_inventory)
            .min(agent.next_renew_check);
        tokio::select! {
            _ = sleep_until(wake) => {}
            _ = sigterm.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
        let now = Instant::now();
        if now >= agent.next_renew_check {
            agent.renew_if_due().await;
        }
        if now >= agent.next_inventory {
            agent.inventory().await;
        }
        if now >= agent.next_heartbeat {
            agent.heartbeat().await;
        }
    }
    tracing::info!("agent stopping");
    Ok(())
}

impl Agent {
    fn hb_interval(&self) -> Duration {
        Duration::from_secs(self.state.identity.config.heartbeat_interval_secs.into())
    }

    fn inv_interval(&self) -> Duration {
        Duration::from_secs(self.state.identity.config.inventory_interval_secs.into())
    }

    fn note_error(&mut self, what: &str, err: &str) {
        let msg: String = format!("{what}: {err}")
            .chars()
            .filter(|c| !c.is_control())
            .take(2000)
            .collect();
        self.health.last_error = Some(msg);
    }

    async fn heartbeat(&mut self) {
        let live = collect::live_facts();
        self.health.rss_bytes = collect::system::rss_bytes();
        let hb = Heartbeat {
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            uptime_secs: live.uptime_secs,
            reboot_required: self.reboot_required_cheap(),
            load_average: live.load_average,
            health: self.health.clone(),
        };
        match self
            .client
            .post_json::<_, HeartbeatResponse>(paths::HEARTBEAT, &hb)
            .await
        {
            Ok(resp) => {
                if self.hb_failures > 0 {
                    tracing::info!(after_failures = self.hb_failures, "server reachable again");
                }
                self.hb_failures = 0;
                let skew = resp.server_time - client::now_unix();
                if skew.abs() > 120 {
                    tracing::warn!(
                        skew_secs = skew,
                        "clock differs from server; requests are rejected past 300s"
                    );
                }
                let config = resp.config.sanitized();
                if config != self.state.identity.config {
                    tracing::info!(?config, "server updated agent configuration");
                    self.state.identity.config = config;
                    if let Err(e) = self.state.save_identity() {
                        tracing::warn!(error = %e, "could not persist new configuration");
                    }
                }
                if resp.inventory_requested {
                    self.next_inventory = Instant::now();
                }
                if spool::exists(&self.state.spool_path())
                    && self.next_inventory > Instant::now() + backoff(0)
                {
                    // Connectivity is back: deliver the spooled report soon.
                    self.next_inventory = Instant::now();
                }
                self.next_heartbeat = Instant::now() + self.hb_interval();
            }
            Err(e) => {
                self.hb_failures += 1;
                let delay = match e {
                    SendError::Rejected(_) => REJECTED_RETRY,
                    _ => backoff(self.hb_failures).min(self.hb_interval().max(backoff(0))),
                };
                tracing::warn!(error = %e, retry_in_secs = delay.as_secs(), "heartbeat failed");
                self.note_error("heartbeat", &e.to_string());
                self.next_heartbeat = Instant::now() + delay;
            }
        }
    }

    /// Reboot flag for heartbeats without re-reading the package database:
    /// the last collected value, or the Debian flag file if it appeared since.
    fn reboot_required_cheap(&self) -> bool {
        self.reboot_required || std::path::Path::new("/var/run/reboot-required").exists()
    }

    async fn inventory(&mut self) {
        let path = self.state.spool_path();
        // A spooled report is delivered only if a fresh collection fails;
        // otherwise the fresh one supersedes it.
        let body = match collect::inventory_report(self.cfg.command_timeout()).await {
            Ok(report) => {
                self.reboot_required = report.facts.reboot_required;
                match encode(&report) {
                    Ok(gz) => {
                        tracing::debug!(
                            packages = report.packages.len(),
                            bytes = gz.len(),
                            "inventory collected"
                        );
                        gz
                    }
                    Err(e) => {
                        self.inventory_failed("encoding inventory", &e.to_string(), None);
                        return;
                    }
                }
            }
            Err(e) => match spool::take(&path) {
                Ok(Some(gz)) => {
                    tracing::warn!(error = %format!("{e:#}"), "collection failed; sending spooled report");
                    gz
                }
                _ => {
                    self.inventory_failed("collecting inventory", &format!("{e:#}"), None);
                    return;
                }
            },
        };
        match self
            .client
            .post_gzip_json::<InventoryAck>(paths::INVENTORY, body.clone())
            .await
        {
            Ok(ack) => {
                tracing::info!(
                    packages = ack.packages,
                    changes = ack.changes,
                    unchanged = ack.unchanged,
                    "inventory delivered"
                );
                let _ = spool::clear(&path);
                self.health.spooled_reports = 0;
                self.health.last_inventory_at = Some(client::now_unix());
                self.health.last_error = None;
                self.inv_failures = 0;
                self.next_inventory = Instant::now() + self.inv_interval();
            }
            Err(SendError::Refused { status, message }) => {
                // The server will never accept this payload; keeping it would block newer ones.
                let _ = spool::clear(&path);
                self.health.spooled_reports = 0;
                self.inventory_failed(
                    "inventory refused",
                    &format!("HTTP {status}: {message}"),
                    None,
                );
            }
            Err(e) => {
                match spool::store(&path, &body) {
                    Ok(()) => self.health.spooled_reports = 1,
                    Err(se) => tracing::warn!(error = %se, "could not write offline spool"),
                }
                let delay = self.retry_delay(&e, self.inv_failures + 1);
                self.inventory_failed("inventory upload", &e.to_string(), Some(delay));
            }
        }
    }

    fn inventory_failed(&mut self, what: &str, err: &str, delay: Option<Duration>) {
        self.inv_failures += 1;
        let delay =
            delay.unwrap_or_else(|| backoff(self.inv_failures).max(Duration::from_secs(60)));
        tracing::warn!(error = %err, retry_in_secs = delay.as_secs(), "{what} failed");
        self.note_error(what, err);
        self.next_inventory = Instant::now() + delay.min(self.inv_interval());
    }

    fn retry_delay(&self, e: &SendError, failures: u32) -> Duration {
        match e {
            SendError::Rejected(_) => REJECTED_RETRY,
            _ => backoff(failures),
        }
    }

    async fn renew_if_due(&mut self) {
        self.next_renew_check = Instant::now() + RENEW_CHECK_EVERY;
        let (not_before, not_after) = match invoker_pki::validity(&self.state.cert_pem) {
            Ok(t) => t,
            Err(e) => {
                tracing::error!(error = %e, "cannot read agent certificate");
                return;
            }
        };
        if !renewal_due(not_before, not_after, time::OffsetDateTime::now_utc()) {
            return;
        }
        tracing::info!(not_after = %not_after, "renewing agent certificate");
        // Rotate the key on every renewal; the old key is discarded after success.
        let hostname = collect::system::hostname();
        let (key_pem, csr_pem) = match invoker_pki::generate_agent_key_and_csr(&hostname) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "generating renewal key failed");
                return;
            }
        };
        match self
            .client
            .post_json::<_, RenewResponse>(paths::RENEW, &RenewRequest { csr_pem })
            .await
        {
            Ok(resp) => {
                if let Err(e) = invoker_pki::not_after(&resp.certificate_pem) {
                    tracing::error!(error = %e, "server returned an invalid certificate");
                    return;
                }
                if let Err(e) = self
                    .state
                    .save_certificate(resp.certificate_pem, Some(key_pem))
                {
                    tracing::error!(error = %e, "saving renewed certificate failed");
                    return;
                }
                match AgentClient::new(&self.state) {
                    Ok(c) => self.client = c,
                    Err(e) => tracing::error!(error = %e, "reloading client after renewal failed"),
                }
                tracing::info!("agent certificate renewed");
            }
            Err(e) => {
                tracing::warn!(error = %e, "certificate renewal failed; will retry");
                self.note_error("certificate renewal", &e.to_string());
                self.next_renew_check = Instant::now() + backoff(4).max(Duration::from_secs(300));
            }
        }
    }
}

fn encode(report: &InventoryReport) -> anyhow::Result<Vec<u8>> {
    client::gzip(&serde_json::to_vec(report)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_threshold() {
        let t0 = time::OffsetDateTime::UNIX_EPOCH;
        let d = time::Duration::days;
        // 30-day certificate: renew in the last 10 days.
        assert!(!renewal_due(t0, t0 + d(30), t0 + d(19)));
        assert!(renewal_due(t0, t0 + d(30), t0 + d(20)));
        // 6-day certificate: renew in the last 2 days, not immediately.
        assert!(!renewal_due(t0, t0 + d(6), t0 + d(1)));
        assert!(renewal_due(t0, t0 + d(6), t0 + d(4)));
        // Expired certificates are always due.
        assert!(renewal_due(t0, t0 + d(30), t0 + d(31)));
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(0), Duration::from_secs(5));
        assert_eq!(backoff(1), Duration::from_secs(10));
        assert_eq!(backoff(3), Duration::from_secs(40));
        assert_eq!(backoff(10), MAX_BACKOFF);
        assert_eq!(backoff(u32::MAX), MAX_BACKOFF);
    }
}
