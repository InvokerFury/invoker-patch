//! Writes times the way that the dashboard is set to, and compares the
//! clock of this machine with time servers. It never sets the clock: that is
//! the work of chrony or systemd-timesyncd, and needs root.

use std::path::Path;
use std::time::{Duration, Instant};

use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::time_settings::{self, TimeSettings};
use invoker_external_checks::ntp;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;

const TICK: Duration = Duration::from_secs(5);
const KIND: &str = "server.clock_off";
/// Codes for logging in live for 30 seconds, and hosts are refused at 5 minutes.
const ALERT_MS: f64 = 10_000.0;

/// The name of this machine.
fn machine() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().chars().take(255).collect::<String>())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "server".into())
}

/// Time servers refuse questions that follow each other too fast.
const AGAIN: Duration = Duration::from_secs(8);

/// Compare once, and raise or end the alert of this machine. `again` is the
/// wait before a second look at a clock that seems wrong.
pub async fn compare(
    pool: &PgPool,
    s: &TimeSettings,
    machine: &str,
    root: &Path,
    again: Duration,
) -> anyhow::Result<Option<f64>> {
    let servers = if s.ntp_source == "custom" {
        s.ntp_servers.clone()
    } else {
        ntp::of_system(root)
    };
    let mut answers = ntp::ask(&servers).await;
    let mut offset = ntp::offset(&answers);
    // One late packet is no reason to wake somebody.
    if offset.is_some_and(|o| o.abs() >= ALERT_MS) {
        tokio::time::sleep(again).await;
        let second = ntp::ask(&servers).await;
        // Without an answer now, the first one counts.
        if let Some(o) = ntp::offset(&second) {
            (answers, offset) = (second, Some(o));
        }
    }
    let mut tx = pool.begin().await?;
    time_settings::record(&mut *tx, machine, offset, &serde_json::to_value(&answers)?).await?;
    let key = format!("{KIND}:{machine}");
    match offset {
        Some(o) if o.abs() >= ALERT_MS => {
            let way = if o > 0.0 { "ahead" } else { "behind" };
            let event = NewEvent {
                kind: KIND.into(),
                severity: "high".into(),
                dedup_key: key,
                title: format!("The clock of the Invoker server {machine} is wrong"),
                summary: format!(
                    "It is {:.0} seconds {way} of the time servers. Times of alerts are wrong, hosts can be \
                     refused, and codes for logging in can fail.",
                    o.abs() / 1000.0
                ),
                details: serde_json::json!({ "machine": machine }),
                ..NewEvent::default()
            };
            alerts::emit(&mut tx, &event).await?;
        }
        Some(o) if o.abs() < ALERT_MS / 2.0 => {
            over(&mut tx, &key, machine, "It agrees with the time servers.").await?;
        }
        _ => {}
    }
    tx.commit().await?;
    Ok(offset)
}

async fn over(
    conn: &mut sqlx::PgConnection,
    key: &str,
    machine: &str,
    summary: &str,
) -> anyhow::Result<()> {
    let event = NewEvent {
        kind: KIND.into(),
        title: format!("The clock of the Invoker server {machine} is no longer wrong"),
        summary: summary.into(),
        details: serde_json::json!({ "machine": machine }),
        ..NewEvent::default()
    };
    alerts::resolve(conn, key, &event).await?;
    Ok(())
}

/// Forget machines without a worker, and end their alerts.
pub async fn tidy(pool: &PgPool, s: &TimeSettings) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    time_settings::forget(&mut *tx, s).await?;
    let known = time_settings::checks(&mut *tx).await?;
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        let name = ev.details.0["machine"].as_str().unwrap_or_default();
        if !known.iter().any(|c| c.machine == name) {
            let why = "Its clock is no longer compared.";
            over(&mut tx, &ev.dedup_key, name, why).await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    let machine = machine();
    let mut last: Option<(Instant, OffsetDateTime)> = None;
    loop {
        match time_settings::apply(&pool).await {
            Err(e) => tracing::warn!(error = %e, "could not read the time settings"),
            Ok(s) => {
                let every = Duration::from_secs(60 * u64::from(s.poll_minutes.unsigned_abs()));
                let due = last
                    .is_none_or(|(at, asked)| at.elapsed() >= every || asked != s.check_asked_at);
                if due {
                    last = Some((Instant::now(), s.check_asked_at));
                    if s.ntp_source != "off" {
                        match compare(&pool, &s, &machine, Path::new("/"), AGAIN).await {
                            Ok(offset_ms) => tracing::debug!(?offset_ms, "clock compared"),
                            Err(e) => {
                                tracing::warn!(error = %format!("{e:#}"), "comparing the clock failed");
                            }
                        }
                    }
                    if let Err(e) = tidy(&pool, &s).await {
                        tracing::warn!(error = %format!("{e:#}"), "clearing old clock checks failed");
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}
