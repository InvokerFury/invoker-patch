//! The long-running agent loop: heartbeats, inventory uploads, certificate
//! renewal and the offline spool.
//!
//! The loop is single-threaded and does one thing at a time, which keeps CPU
//! and memory use predictable on busy production hosts.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::Context;
use invoker_agent_protocol::jobs::{JobResult, Operation, SignedJob};
use invoker_agent_protocol::telemetry::{MetricsAck, MetricsReport};
use invoker_agent_protocol::{
    AgentHealth, Heartbeat, HeartbeatResponse, InventoryReport, RenewRequest, RenewResponse, paths,
};
use tokio::time::{Instant, sleep_until};
use uuid::Uuid;

use crate::client::{self, AgentClient, SendError};
use crate::collect;
use crate::config::AgentConfigFile;
use crate::jobs;
use crate::monitor;
use crate::state::{State, spool};
use crate::update;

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
/// A copy of another host: often enough that a server that was moved goes on
/// soon after the server noticed that the old one is gone.
const COPIED_RETRY: Duration = Duration::from_secs(120);
/// Least time between inventories sent early because a service failed, so a
/// service that keeps failing and recovering does not cause constant scans.
const SERVICE_REPORT_SPACING: Duration = Duration::from_secs(300);
const SERVICE_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Host name and machine-id, as the inventory reports them.
fn names() -> (String, String) {
    (
        collect::system::hostname(),
        collect::system::machine_id().unwrap_or_default(),
    )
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
    /// Failed services in the last report the server accepted, and when.
    /// `None` before the first report and on hosts without systemd.
    reported_failures: Option<(BTreeSet<String>, Instant)>,
    /// Services that still used replaced files in that report. Checked again
    /// so that a restart shows without waiting for the inventory interval.
    reported_outdated: BTreeSet<String>,
    next_outdated_check: Instant,
    /// Host name and machine-id in that report.
    reported_name: Option<(String, String)>,
    /// Containers with a problem in that report.
    reported_containers: BTreeSet<String>,
    next_heartbeat: Instant,
    next_inventory: Instant,
    next_renew_check: Instant,
    /// `None` while the server does not want metrics.
    next_sample: Option<Instant>,
    metrics: collect::metrics::Recorder,
    monitor: monitor::Monitor,
    /// `None` while there are no checks, and once they started.
    next_checks: Option<Instant>,
    executed: jobs::Executed,
    runner: jobs::Runner,
    /// The job being executed, at most one at a time.
    running: Option<(Uuid, tokio::task::JoinHandle<JobResult>)>,
    /// A finished job's result not yet accepted by the server.
    pending_result: Option<JobResult>,
    /// A self-update in progress (see [`crate::update`]).
    update: Option<update::Marker>,
}

pub async fn run(cfg: AgentConfigFile) -> anyhow::Result<()> {
    let state = State::load(&cfg.state_dir)
        .context("agent is not enrolled; run `invoker-agent enroll` first")?;
    let client = AgentClient::new(&state, cfg.server_proxy()?)?;
    tracing::info!(
        agent = %state.identity.agent_id,
        endpoint = %state.identity.agent_endpoint,
        version = env!("CARGO_PKG_VERSION"),
        "agent starting"
    );
    let monitor = monitor::Monitor::new(cfg.log_dirs.clone(), &cfg.state_dir);
    let now = Instant::now();
    let executed = jobs::Executed::load(&state.dir);
    let pending_result = jobs::pending::load(&state.dir);
    let runner = jobs::Runner::from_env();
    tracing::info!(?runner, "job runner");
    jobs::prune(&state.dir);
    let update = update::Marker::load(&state.dir);
    if let Some(m) = &update {
        // The update job's unit ended without a result on purpose; its
        // outcome is reported from the marker.
        jobs::forget_handed_over(&state.dir, m.job_id);
        tracing::info!(job = %m.job_id, from = %m.from_version, to = %m.to_version, state = ?m.state, "self-update in progress");
    }
    // A job handed to an exec unit before a restart: collect its result.
    let resumed = (runner == jobs::Runner::Systemd)
        .then(|| jobs::handed_over(&state.dir).into_iter().next())
        .flatten()
        .map(|id| {
            tracing::info!(job = %id, "waiting for job started before restart");
            let dir = state.dir.clone();
            let handle = tokio::spawn(async move {
                let now = client::now_unix();
                match jobs::wait_for_unit(id, &dir).await {
                    Ok(r) => r,
                    Err(e) => jobs::into_result(
                        id,
                        now,
                        client::now_unix(),
                        crate::patch::Outcome {
                            outcome: Some(invoker_agent_protocol::jobs::JobOutcome::Failed),
                            error: Some(format!("{e:#}")),
                            ..Default::default()
                        },
                        false,
                    ),
                }
            });
            (id, handle)
        });
    let mut agent = Agent {
        executed,
        runner,
        running: resumed,
        pending_result,
        update,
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
        reported_failures: None,
        reported_name: None,
        reported_outdated: BTreeSet::new(),
        reported_containers: BTreeSet::new(),
        next_outdated_check: Instant::now(),
        next_heartbeat: now,
        next_inventory: now,
        next_renew_check: now,
        next_sample: None,
        metrics: collect::metrics::Recorder::default(),
        monitor,
        next_checks: None,
    };
    agent.schedule_metrics();

    agent.check_probation().await;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let wake = agent
            .next_heartbeat
            .min(agent.next_inventory)
            .min(agent.next_renew_check);
        let wake = agent.next_sample.map_or(wake, |t| wake.min(t));
        let wake = agent.next_checks.map_or(wake, |t| wake.min(t));
        let finished = tokio::select! {
            _ = sleep_until(wake) => None,
            r = async {
                match agent.running.as_mut() {
                    Some((_, handle)) => handle.await,
                    None => std::future::pending().await,
                }
            } => Some(r),
            _ = sigterm.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        };
        if let Some(r) = finished {
            agent.job_finished(r).await;
        }
        let now = Instant::now();
        // First, so that the slower work below does not shift the samples.
        if agent.next_sample.is_some_and(|t| now >= t) {
            agent.sample_metrics();
        }
        if agent.next_checks.is_some_and(|t| now >= t) {
            agent.next_checks = None;
            agent.monitor.start().await;
        }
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
    if let Some((id, _)) = &agent.running {
        // Inline jobs stop with the agent; the exec unit (systemd runner)
        // keeps running and its result is picked up after the restart.
        tracing::warn!(job = %id, "agent stopping while a job runs");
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

    fn metrics_interval(&self) -> Option<Duration> {
        match self.state.identity.config.metrics_interval_secs {
            0 => None,
            secs => Some(Duration::from_secs(secs.into())),
        }
    }

    /// Start, stop or re-time the samples after the settings changed.
    fn schedule_metrics(&mut self) {
        match self.metrics_interval() {
            None => {
                self.next_sample = None;
                self.metrics = collect::metrics::Recorder::default();
            }
            Some(every) => {
                let soon = Instant::now() + every;
                if self.next_sample.is_none() {
                    self.metrics.record(client::now_unix());
                }
                self.next_sample = Some(self.next_sample.map_or(soon, |t| t.min(soon)));
            }
        }
    }

    fn sample_metrics(&mut self) {
        self.metrics.record(client::now_unix());
        self.next_sample = self.metrics_interval().map(|every| Instant::now() + every);
    }

    /// Send the waiting samples. Runs after a heartbeat, on its connection:
    /// a TLS handshake costs more than the samples.
    async fn deliver_metrics(&mut self) {
        let samples = self.metrics.waiting();
        if samples.is_empty() {
            return;
        }
        let sent = samples.len();
        let body = match serde_json::to_vec(&MetricsReport { samples })
            .map_err(anyhow::Error::from)
            .and_then(|json| client::gzip(&json))
        {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(error = %e, "encoding metrics failed");
                return;
            }
        };
        match self
            .client
            .post_gzip_json::<MetricsAck>(paths::METRICS, body)
            .await
        {
            Ok(ack) => {
                if ack.skipped > 0 {
                    tracing::warn!(skipped = ack.skipped, "server skipped metric samples");
                }
                self.metrics.delivered(sent);
            }
            Err(SendError::Refused { status, message }) => {
                tracing::warn!(status, %message, "metrics refused; dropping them");
                self.metrics.delivered(sent);
            }
            // Kept for the next heartbeat.
            Err(e) => tracing::warn!(error = %e, waiting = sent, "sending metrics failed"),
        }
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
            running_job: self.running.as_ref().map(|(id, _)| *id),
            checks: Some(self.monitor.report().await),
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
                let mut config = resp.config.sanitized();
                // The job key is pinned at enrollment; the server cannot
                // swap it through a heartbeat.
                if let Some(pinned) = &self.state.identity.config.job_signing_key
                    && config.job_signing_key.as_ref() != Some(pinned)
                {
                    if config.job_signing_key.is_some() {
                        tracing::warn!(
                            "server offered a different job signing key; keeping the pinned one"
                        );
                    }
                    config.job_signing_key = Some(pinned.clone());
                }
                if config != self.state.identity.config {
                    tracing::info!(?config, "server updated agent configuration");
                    self.state.identity.config = config;
                    if let Err(e) = self.state.save_identity() {
                        tracing::warn!(error = %e, "could not persist new configuration");
                    }
                    self.schedule_metrics();
                }
                self.monitor.delivered();
                if let Some(plan) = resp.checks {
                    tracing::info!(checks = plan.checks.len(), "server changed the checks");
                    self.monitor.set_plan(plan);
                    self.monitor.start().await;
                }
                self.deliver_metrics().await;
                if resp.inventory_requested {
                    self.next_inventory = Instant::now();
                }
                if self.pending_result.is_none() {
                    self.finish_update().await;
                }
                if self.pending_result.is_some() {
                    self.deliver_result().await;
                } else if resp.jobs_pending && self.running.is_none() && self.update.is_none() {
                    self.fetch_job().await;
                }
                if spool::exists(&self.state.spool_path())
                    && self.next_inventory > Instant::now() + backoff(0)
                {
                    // Connectivity is back: deliver the spooled report soon.
                    self.next_inventory = Instant::now();
                }
                self.report_service_changes().await;
                self.report_new_name();
                self.next_heartbeat = Instant::now() + self.hb_interval();
                self.next_checks = self.monitor.before(self.next_heartbeat);
            }
            Err(e) => {
                self.hb_failures += 1;
                let delay = match e {
                    SendError::Rejected(_) => REJECTED_RETRY,
                    SendError::Copied => COPIED_RETRY,
                    _ => backoff(self.hb_failures).min(self.hb_interval().max(backoff(0))),
                };
                tracing::warn!(error = %e, retry_in_secs = delay.as_secs(), "heartbeat failed");
                self.note_error("heartbeat", &e.to_string());
                if matches!(e, SendError::Copied) {
                    self.note_reached();
                }
                self.check_probation().await;
                self.next_heartbeat = Instant::now() + delay;
                // The next one that arrives has to tell how it is then.
                self.next_checks = self.monitor.before(self.next_heartbeat);
            }
        }
    }

    /// Fetch, verify and start the next job.
    async fn fetch_job(&mut self) {
        let signed = match self
            .client
            .post_json::<_, Option<SignedJob>>(paths::JOBS_NEXT, &serde_json::json!({}))
            .await
        {
            Ok(Some(j)) => j,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, "fetching job failed");
                return;
            }
        };
        let now = client::now_unix();
        let id = signed.job.id;
        if let Err(reason) = jobs::check(
            &signed,
            self.state.identity.config.job_signing_key.as_deref(),
            self.state.identity.agent_id,
            &self.executed,
            now,
        ) {
            tracing::warn!(job = %id, %reason, "job refused");
            self.set_result(jobs::rejected(id, reason, now)).await;
            return;
        }
        if let Err(e) = self.executed.record(id, signed.job.expires_at, now) {
            let reason = format!("cannot record job id, refusing to run: {e:#}");
            tracing::error!(job = %id, %reason);
            self.set_result(jobs::rejected(id, reason, now)).await;
            return;
        }
        if let Operation::UpdateAgent {
            release_id,
            release,
        } = &signed.job.operation
            && let Err(result) = self.prepare_update(id, *release_id, release, now).await
        {
            tracing::warn!(job = %id, error = ?result.error, "agent update refused");
            self.set_result(result).await;
            return;
        }
        tracing::info!(job = %id, operation = ?signed.job.operation, "job started");
        let handle = tokio::spawn(jobs::run(
            signed,
            self.state.dir.clone(),
            self.runner,
            self.cfg.command_timeout(),
        ));
        self.running = Some((id, handle));
    }

    async fn job_finished(&mut self, r: Result<JobResult, tokio::task::JoinError>) {
        let Some((id, _)) = self.running.take() else {
            return;
        };
        let now = client::now_unix();
        let result = r.unwrap_or_else(|e| {
            jobs::into_result(
                id,
                now,
                now,
                crate::patch::Outcome {
                    outcome: Some(invoker_agent_protocol::jobs::JobOutcome::Failed),
                    error: Some(format!("job task ended abnormally: {e}")),
                    ..Default::default()
                },
                false,
            )
        });
        tracing::info!(job = %id, outcome = result.outcome.as_str(), "job finished");
        self.reboot_required = self.reboot_required || result.reboot_required;
        // Package state may have changed: report it promptly.
        self.next_inventory = Instant::now();
        self.set_result(result).await;
    }

    /// Download and verify an offered release before handing the job to
    /// the exec unit, which verifies it again and installs it.
    async fn prepare_update(
        &mut self,
        id: Uuid,
        release_id: Uuid,
        release: &invoker_agent_protocol::release::SignedRelease,
        now: i64,
    ) -> Result<(), JobResult> {
        if self.runner != jobs::Runner::Systemd {
            return Err(jobs::rejected(
                id,
                "self-update needs the systemd job runner".into(),
                now,
            ));
        }
        update::verify_offer(&self.cfg, release).map_err(|r| jobs::rejected(id, r, now))?;
        let binary = self
            .client
            .get_bytes(
                &paths::release_binary(release_id),
                invoker_agent_protocol::release::MAX_BINARY_BYTES,
            )
            .await
            .map_err(|e| {
                jobs::failed(
                    id,
                    format!("downloading release: {e}"),
                    now,
                    client::now_unix(),
                )
            })?;
        update::stage(&self.state.dir, release_id, release, &binary)
            .map_err(|r| jobs::rejected(id, r, client::now_unix()))?;
        Ok(())
    }

    /// Report a finished self-update (after the first accepted heartbeat).
    async fn finish_update(&mut self) {
        let Some(m) = self.update.clone() else {
            return;
        };
        let now = client::now_unix();
        let running = update::RUNNING_VERSION;
        let result = match m.state {
            update::MarkerState::Installed if m.to_version == running => {
                tracing::info!(from = %m.from_version, to = %m.to_version, "self-update confirmed");
                let mut r = jobs::into_result(
                    m.job_id,
                    m.installed_at,
                    now,
                    crate::patch::Outcome {
                        outcome: Some(invoker_agent_protocol::jobs::JobOutcome::Succeeded),
                        exit_code: Some(0),
                        ..Default::default()
                    },
                    false,
                );
                r.output = format!(
                    "agent updated from {} to {}; running {running}",
                    m.from_version, m.to_version
                );
                r
            }
            // Waiting for the rollback unit.
            update::MarkerState::RollbackRequested if m.to_version == running => return,
            _ => {
                let reason = m.reason.clone().unwrap_or_else(|| {
                    format!("installed {} but the agent runs {running}", m.to_version)
                });
                tracing::warn!(%reason, "self-update failed");
                jobs::failed(m.job_id, reason, m.installed_at, now)
            }
        };
        update::Marker::clear(&self.state.dir);
        self.update = None;
        self.set_result(result).await;
    }

    /// A refused copy did reach the server. Going back to a version that does
    /// not say where it runs would mix it with the original again.
    fn note_reached(&mut self) {
        if let Some(m) = self.update.as_mut()
            && m.to_version == update::RUNNING_VERSION
            && m.state == update::MarkerState::Installed
            && !m.reached_server
        {
            m.reached_server = true;
            if let Err(e) = m.save(&self.state.dir) {
                tracing::warn!(error = %format!("{e:#}"), "cannot record that the server answered");
            }
        }
    }

    /// Roll back when a new binary has not reached the server in time.
    async fn check_probation(&mut self) {
        let Some(m) = self.update.as_mut() else {
            return;
        };
        if m.to_version != update::RUNNING_VERSION {
            return;
        }
        let now = client::now_unix();
        let request = match m.state {
            update::MarkerState::Installed if m.probation_over(now) => {
                m.state = update::MarkerState::RollbackRequested;
                m.reason = Some(format!(
                    "no accepted heartbeat within {}s of installing {}",
                    update::PROBATION.as_secs(),
                    m.to_version
                ));
                if let Err(e) = m.save(&self.state.dir) {
                    tracing::error!(error = %format!("{e:#}"), "cannot record rollback request");
                }
                true
            }
            // Requested before a restart: ask again.
            update::MarkerState::RollbackRequested => true,
            _ => false,
        };
        if request {
            tracing::error!(reason = ?m.reason, "self-update probation failed; requesting rollback");
            if let Err(e) = jobs::start_rollback_unit().await {
                tracing::error!(error = %format!("{e:#}"), "could not start the rollback unit");
            }
        }
    }

    /// Persist a result, then try to deliver it.
    async fn set_result(&mut self, result: JobResult) {
        if let Err(e) = jobs::pending::save(&self.state.dir, &result) {
            tracing::warn!(error = %e, "could not persist job result");
        }
        self.pending_result = Some(result);
        self.deliver_result().await;
    }

    async fn deliver_result(&mut self) {
        let Some(result) = self.pending_result.clone() else {
            return;
        };
        match self
            .client
            .post_json::<_, serde_json::Value>(paths::JOB_RESULT, &result)
            .await
        {
            Ok(_) => {
                jobs::pending::clear(&self.state.dir);
                self.pending_result = None;
            }
            Err(SendError::Refused { status, message }) => {
                // The server will never take it (unknown or already reported job).
                tracing::warn!(status, %message, "job result refused; dropping it");
                jobs::pending::clear(&self.state.dir);
                self.pending_result = None;
            }
            Err(e) => {
                tracing::warn!(error = %e, "delivering job result failed; will retry");
            }
        }
    }

    /// Reboot flag for heartbeats without re-reading the package database:
    /// the last collected value, or the Debian flag file if it appeared since.
    fn reboot_required_cheap(&self) -> bool {
        self.reboot_required || std::path::Path::new("/var/run/reboot-required").exists()
    }

    /// Send the inventory at once when the host was renamed or got another
    /// machine-id, instead of at the next interval.
    fn report_new_name(&mut self) {
        if let Some(sent) = &self.reported_name
            && self.inv_failures == 0
            && *sent != names()
        {
            tracing::info!("host name or machine-id changed; sending the inventory now");
            self.next_inventory = Instant::now();
        }
    }

    /// Send the inventory early when a service failed or recovered since the
    /// last report, so an alert does not wait for the inventory interval, and
    /// when a service that needed a restart got one.
    async fn report_service_changes(&mut self) {
        let Some((reported, at)) = &self.reported_failures else {
            return;
        };
        // A patch job restarts services and is followed by a report anyway.
        if at.elapsed() < SERVICE_REPORT_SPACING || self.running.is_some() || self.inv_failures > 0
        {
            return;
        }
        let Some(mut list) = collect::services::services(SERVICE_CHECK_TIMEOUT).await else {
            return;
        };
        if collect::services::failed_names(&list) != *reported {
            tracing::info!("failed services changed; sending the inventory now");
            self.next_inventory = Instant::now();
        } else if !self.reported_outdated.is_empty() && Instant::now() >= self.next_outdated_check {
            self.next_outdated_check = Instant::now() + SERVICE_REPORT_SPACING;
            collect::stale::mark(&mut list, SERVICE_CHECK_TIMEOUT).await;
            let checked = list.iter().any(|s| s.outdated_files.is_some());
            if checked && collect::stale::names(&list) != self.reported_outdated {
                tracing::info!("services were restarted; sending the inventory now");
                self.next_inventory = Instant::now();
            }
        }
        if let Some(d) = collect::docker::report(SERVICE_CHECK_TIMEOUT).await
            && d.error.is_none()
            && collect::docker::problems(&d) != self.reported_containers
        {
            tracing::info!("container problems changed; sending the inventory now");
            self.next_inventory = Instant::now();
        }
    }

    async fn inventory(&mut self) {
        let path = self.state.spool_path();
        let mut failures = None;
        let mut outdated = BTreeSet::new();
        let mut containers = BTreeSet::new();
        let mut name = None;
        // A spooled report is delivered only if a fresh collection fails;
        // otherwise the fresh one supersedes it.
        let body = match collect::inventory_report(self.cfg.command_timeout()).await {
            Ok(report) => {
                self.reboot_required = report.facts.reboot_required;
                name = Some((
                    report.facts.hostname.clone(),
                    report.facts.machine_id.clone(),
                ));
                failures = report
                    .services
                    .as_deref()
                    .map(collect::services::failed_names);
                containers = report
                    .docker
                    .as_ref()
                    .map(collect::docker::problems)
                    .unwrap_or_default();
                outdated = collect::stale::names(report.services.as_deref().unwrap_or_default());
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
                self.reported_failures = failures.map(|f| (f, Instant::now()));
                self.reported_outdated = outdated;
                self.reported_name = name;
                self.reported_containers = containers;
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
            // Collected again once a heartbeat is accepted.
            SendError::Copied => self.inv_interval(),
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
                let proxy = self.cfg.server_proxy();
                match proxy.and_then(|p| AgentClient::new(&self.state, p)) {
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
