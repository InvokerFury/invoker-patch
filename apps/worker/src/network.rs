//! Reads network devices over SNMP when they are due, and raises alerts for
//! those that do not answer and for watched ports with a problem.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use invoker_database::repo::alerts::{self, Emitted, NewEvent};
use invoker_database::repo::network_devices::{
    self as repo, Answer, Due, FAILURES, KnownPort, NewPort, NewTraffic, Problem,
};
use invoker_database::scope;
use invoker_secrets::SecretBox;
use invoker_snmp::{Access, Counters, Port, Reading, Secret, Traffic, read, secret_context};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::alerting::ScanStats;

/// How often the worker looks for due devices.
const TICK: Duration = Duration::from_secs(5);
/// Devices at the same time.
const PARALLEL: usize = 16;
/// For all of a device. A dead one is given up much earlier.
const LIMIT: Duration = Duration::from_secs(120);
/// Errors in one interval that count as a problem, both.
const ERROR_PERCENT: f64 = 1.0;
const ERRORS: u64 = 100;

pub async fn run_loop(
    pool: PgPool,
    secrets: Arc<SecretBox>,
    private_destinations: bool,
    mut stop: watch::Receiver<bool>,
) {
    let mut running = JoinSet::new();
    loop {
        while running.try_join_next().is_some() {}
        let free = PARALLEL - running.len();
        let due = if free == 0 {
            Ok(vec![])
        } else {
            repo::claim_due(&pool, free as i64).await
        };
        let more = match due {
            Ok(due) => {
                let more = due.len() == free;
                for d in due {
                    let (pool, secrets) = (pool.clone(), secrets.clone());
                    running.spawn(async move {
                        one(&pool, &secrets, private_destinations, &d).await;
                    });
                }
                more
            }
            Err(e) => {
                tracing::warn!(error = %e, "claiming network devices failed");
                false
            }
        };
        tokio::select! {
            // Every place is taken, and there may be more to do.
            _ = running.join_next(), if more => {}
            _ = tokio::time::sleep(TICK) => {}
            // What was claimed and not finished is read again by another worker.
            _ = stop.changed() => break,
        }
    }
}

/// Read one claimed device and store what it said.
pub async fn one(pool: &PgPool, secrets: &SecretBox, private_destinations: bool, due: &Due) {
    let reach = scope::reach(due.tenant_id, private_destinations);
    scope::tenant(due.tenant_id, async {
        let (result, stored) = match login(secrets, due) {
            Err(why) => ("unknown", repo::failed(pool, due, "unknown", why).await),
            Ok((access, secret)) => {
                let made = tokio::time::timeout(LIMIT, read(&access, &secret, reach)).await;
                match made.unwrap_or_else(|_| Err("the device answers too slowly".into())) {
                    Err(why) => ("failing", repo::failed(pool, due, "failing", &why).await),
                    Ok(r) => ("ok", store(pool, due, r).await),
                }
            }
        };
        metrics::counter!("invoker_snmp_readings_total", "result" => result).increment(1);
        if let Err(e) = stored {
            tracing::warn!(device = %due.id, error = %e, "storing a network device failed");
        }
    })
    .await;
}

fn login(secrets: &SecretBox, due: &Due) -> Result<(Access, Secret), &'static str> {
    let access = serde_json::from_value(due.access.0.clone())
        .map_err(|_| "the settings of the device cannot be read")?;
    let secret = secrets
        .open(&secret_context(due.id), &due.secret)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .ok_or("the stored login cannot be opened: enter it again")?;
    Ok((access, secret))
}

/// Seconds between the last answer and this one, by the clock of the device.
/// `None` when it started again or the last answer is too long ago.
fn elapsed(due: &Due, uptime: Option<u32>, now: OffsetDateTime) -> Option<f64> {
    let ours = (now - due.answered_at?).as_seconds_f64();
    let secs = match (due.uptime, uptime) {
        // It has not run as long as the last answer is ago.
        (Some(_), Some(now)) if f64::from(now) / 100.0 < ours => return None,
        (Some(then), Some(now)) => (i64::from(now) - then) as f64 / 100.0,
        _ => ours,
    };
    // A mean over a long gap would say little about any time in it.
    (secs > 0.0 && ours < f64::from(due.interval_secs) * 3.0).then_some(secs)
}

async fn store(pool: &PgPool, due: &Due, r: Reading) -> invoker_database::DbResult<bool> {
    let secs = elapsed(due, r.uptime, OffsetDateTime::now_utc());
    let known: HashMap<String, KnownPort> = repo::known_ports(pool, due.id)
        .await?
        .into_iter()
        .map(|p| (p.name.clone(), p))
        .collect();
    let answer = Answer {
        read_to: r.ports.last().map(|p| i64::from(p.index)),
        sys_name: r.name,
        description: r.description,
        location: r.location,
        uptime: r.uptime.map(i64::from),
        more_ports: r.more_ports,
        ports: r
            .ports
            .into_iter()
            .map(|p| {
                let before = known.get(&p.name);
                port(p, before, secs)
            })
            .collect(),
    };
    repo::answered(pool, due, &answer).await
}

fn port(p: Port, before: Option<&KnownPort>, secs: Option<f64>) -> NewPort {
    let traffic = secs.and_then(|secs| {
        let then: Counters = serde_json::from_value(before?.counters.as_ref()?.0.clone()).ok()?;
        Some((secs, p.counters.since(&then, secs, p.speed_mbps)))
    });
    let errors = traffic.and_then(|(_, t)| t.error_percent.zip(t.errors));
    let had = before.and_then(|b| b.problem.as_deref());
    let (problem, again) = if !p.enabled {
        (None, false)
    } else if matches!(p.state, "down" | "lower_down" | "absent") {
        (Some("down"), had == Some("down"))
    } else {
        match errors {
            Some((percent, n)) if percent >= ERROR_PERCENT && n >= ERRORS => {
                (Some("errors"), had == Some("errors"))
            }
            Some(_) => (None, false),
            // Nothing new is known about its errors.
            None if had == Some("errors") => (Some("errors"), false),
            None => (None, false),
        }
    };
    let count = before.map_or(0, |b| b.bad);
    let bad = match problem {
        None => 0,
        Some("errors") if errors.is_none() => count,
        Some(_) if again => (count + 1).min(FAILURES),
        Some(_) => 1,
    };
    NewPort {
        name: p.name,
        if_index: i64::from(p.index),
        alias: p.alias,
        speed_mbps: p.speed_mbps.map(i64::from),
        enabled: p.enabled,
        state: p.state,
        problem,
        bad,
        counters: serde_json::to_value(p.counters).unwrap_or_default(),
        error_percent: errors.map(|(percent, _)| percent),
        traffic: traffic.and_then(|(secs, t)| new_traffic(secs, &t)),
    }
}

fn new_traffic(secs: f64, t: &Traffic) -> Option<NewTraffic> {
    let (received, sent) = t.bytes?;
    let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    // More than any port carries, so that sums of it stay in range.
    let bytes = |v: u64| n(v).min(1 << 53);
    let bps = |v: u64| ((bytes(v) as f64) * 8.0 / secs) as i64;
    Some(NewTraffic {
        secs,
        in_bytes: bytes(received),
        out_bytes: bytes(sent),
        in_bps: bps(received),
        out_bps: bps(sent),
        errors: bytes(t.errors.unwrap_or(0)),
        discards: bytes(t.discards.unwrap_or(0)),
    })
}

const KINDS: [&str; 3] = [
    "network.device_down",
    "network.port_down",
    "network.port_errors",
];

fn alert_kind(problem: &str) -> &'static str {
    match problem {
        "down" => KINDS[1],
        "errors" => KINDS[2],
        _ => KINDS[0],
    }
}

/// What an alert is about: the device, or one port of it.
fn subject(p: &Problem) -> String {
    p.port_id
        .map_or_else(|| p.device_id.to_string(), |id| id.to_string())
}

/// One problem per device that did not answer twice in a row, and per
/// watched port. It ends when all is well, or nobody asks for it any more.
pub async fn scan(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KINDS[0])
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let mut now: HashMap<(&str, String), Problem> = repo::problems(&mut tx)
        .await?
        .into_iter()
        .map(|p| ((alert_kind(&p.problem), subject(&p)), p))
        .collect();
    let down: HashSet<String> = now
        .values()
        .filter(|p| p.problem == "down")
        .map(subject)
        .collect();
    for kind in KINDS {
        for ev in alerts::open_problems(&mut tx, kind).await? {
            let of = ev.details.0["subject"].as_str().unwrap_or_default();
            if let Some(p) = now.remove(&(kind, of.to_owned())) {
                if !p.certain {
                    continue;
                }
                let e = event(kind, &p);
                if e.severity != ev.severity {
                    // Another severity can concern other rules, so it is sent.
                    if let Emitted::New(id) = alerts::emit(&mut tx, &e).await? {
                        alerts::supersede(&mut tx, ev.id, id).await?;
                        stats.raised += 1;
                    }
                } else if alerts::stored_title(&e.title) != ev.title || e.summary != ev.summary {
                    alerts::refresh(
                        &mut tx,
                        ev.id,
                        &e.severity,
                        &e.title,
                        &e.summary,
                        &e.details,
                    )
                    .await?;
                    stats.updated += 1;
                }
                continue;
            }
            // Down is not better than errors.
            if kind == KINDS[2] && down.contains(of) {
                continue;
            }
            let label = ev.details.0["label"].as_str().unwrap_or("network device");
            alerts::resolve(
                &mut tx,
                &ev.dedup_key,
                &NewEvent {
                    kind: kind.into(),
                    title: format!("{label}: works again"),
                    summary: "The problem is gone, or the device or port is no longer watched."
                        .into(),
                    details: serde_json::json!({ "label": label }),
                    ..NewEvent::default()
                },
            )
            .await?;
            stats.resolved += 1;
        }
    }
    for ((kind, _), p) in now.into_iter().filter(|(_, p)| p.certain) {
        alerts::emit(&mut tx, &event(kind, &p)).await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

fn event(kind: &str, p: &Problem) -> NewEvent {
    let since = p.since.to_offset(time::UtcOffset::UTC);
    let since = format!(
        "Since {} {:02}:{:02} UTC.",
        since.date(),
        since.hour(),
        since.minute()
    );
    let found = p.detail.as_deref().unwrap_or("no reason given");
    let port = p.port.as_deref().unwrap_or_default();
    let label = match &p.port {
        Some(port) => format!("{}, port {port}", p.device),
        None => p.device.clone(),
    };
    let noted = p
        .alias
        .as_ref()
        .map(|a| format!(" It is described as \"{a}\"."))
        .unwrap_or_default();
    let (title, summary) = match kind {
        "network.device_down" => (
            format!("{label}: does not answer"),
            format!("Reading {} over SNMP failed: {found}. {since}", p.host),
        ),
        "network.port_down" => (
            format!("{label}: down"),
            format!(
                "Port {port} of {} is {}, although it is turned on.{noted} {since}",
                p.device,
                match found {
                    "absent" => "missing",
                    "lower_down" => "down because of a port below it",
                    _ => "down",
                }
            ),
        ),
        _ => (
            format!("{label}: many errors"),
            format!(
                "At least {ERROR_PERCENT:.0}% of the packets on port {port} of {} had errors, twice in a row. \
                 A cable, plug or module is often the cause.{noted} {since}",
                p.device
            ),
        ),
    };
    NewEvent {
        kind: kind.into(),
        severity: p.severity.clone(),
        dedup_key: format!("{kind}:{}:{}", subject(p), p.severity),
        title,
        summary,
        details: serde_json::json!({
            "label": label, "subject": subject(p), "device": p.device, "device_id": p.device_id,
            "port": p.port, "found": p.detail, "error_percent": p.error_percent,
        }),
        tenant_id: Some(p.tenant_id),
        ..NewEvent::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::types::Json;

    fn at(errors: u64) -> Port {
        Port {
            name: "ge1".into(),
            enabled: true,
            state: "up",
            counters: Counters {
                in_bytes: Some(1000),
                out_bytes: Some(1000),
                in_packets: Some(1000),
                out_packets: Some(0),
                in_errors: Some(errors),
                ..Counters::default()
            },
            ..Port::default()
        }
    }

    fn known(p: &NewPort) -> KnownPort {
        KnownPort {
            name: p.name.clone(),
            counters: Some(Json(p.counters.clone())),
            problem: p.problem.map(Into::into),
            bad: p.bad,
        }
    }

    #[test]
    fn a_problem_of_a_port_is_counted() {
        let of = |p: &NewPort| (p.problem, p.bad);
        let first = port(at(0), None, None);
        assert_eq!(of(&first), (None, 0));
        let few = port(at(99), Some(&known(&first)), Some(300.0));
        assert_eq!(of(&few), (None, 0), "too few to say");
        let one = port(at(100), Some(&known(&first)), Some(300.0));
        assert_eq!(of(&one), (Some("errors"), 1));
        // After a restart nothing is known, so it stays as it was.
        let same = port(at(0), Some(&known(&one)), None);
        assert_eq!(of(&same), (Some("errors"), 1));
        let two = port(at(300), Some(&known(&one)), Some(300.0));
        assert_eq!(of(&two), (Some("errors"), 2));
        let down = Port {
            state: "lower_down",
            ..at(300)
        };
        let down = port(down, Some(&known(&two)), Some(300.0));
        assert_eq!(of(&down), (Some("down"), 1), "another problem");
        let off = Port {
            state: "down",
            enabled: false,
            ..at(300)
        };
        assert_eq!(of(&port(off, Some(&known(&down)), Some(300.0))), (None, 0));
    }
}
