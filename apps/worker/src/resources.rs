//! Alerts on hosts that are silent, and on the resources of the others:
//! processor, load and memory over their limit for 15 minutes, a filesystem that is almost full, and one that will be.
//!
//! Each is one open problem per host (and filesystem). It ends when the
//! figure is clearly below the limit again, so a value that moves around the
//! limit does not alert over and over. Until then its figures are kept up to
//! date without a new message. A host that is silent, or has not
//! measured for long enough, gives no news: its open problems stay.

use std::collections::{HashMap, HashSet};

use invoker_config::{ALERT_LIMITS, AppConfig};
use invoker_database::repo::alerts::{self, Emitted, NewEvent};
use invoker_database::repo::availability;
use invoker_database::repo::forecast::{self, Expected, FilesystemUse, HostUse};
use invoker_database::repo::{alert_limits, alert_trace};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::alerting::{Parts, ScanStats, TICK};
use crate::hostwatch::WatchLimits;

/// Percent points below the limit at which a problem ends.
const RELEASE: f64 = 5.0;
/// A forecast ends its problem when the date is this much further away than
/// the days that raise one.
const RELEASE_DAYS: f64 = 1.5;
/// Open alerts of one kind for a host. The agent chooses the mount points,
/// so without a limit a hostile one could fill every channel.
const MAX_PER_HOST: usize = 10;
/// A filesystem that is missing from the samples ends its problem only after
/// this time, for the same reason.
const MISSING_SECS: i64 = 1800;

const OFFLINE: &str = "host.offline";
const LOAD: &str = "host.load_high";
const CPU: &str = "host.cpu_high";
const MEMORY: &str = "host.memory_high";
const SWAP: &str = "host.swap_high";
const FULL: &str = "host.disk_full";
const FILLING: &str = "host.disk_filling";

/// Limits; `None` turns an alert off and ends its open problems.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub disk: Option<f64>,
    pub swap: Option<f64>,
    /// Alert when a filesystem is expected to be full within these days.
    pub disk_full_days: Option<f64>,
    /// Tasks for each processor core.
    pub load: Option<f64>,
    /// Seconds without a word from a host.
    pub offline_secs: Option<f64>,
    /// From here on a host counts as offline in the dashboard.
    pub offline_after_secs: i64,
    pub stale_secs: i64,
}

impl Limits {
    pub fn new(cfg: &AppConfig) -> Self {
        let n = &cfg.notifications;
        let measured = cfg.agent.metrics_interval_secs > 0;
        let offline_after_secs = cfg.agent.silent_secs();
        let on = |v: u32| (measured && v > 0).then_some(f64::from(v));
        Self {
            cpu: on(n.cpu_alert_percent),
            memory: on(n.memory_alert_percent),
            disk: on(n.disk_alert_percent),
            swap: on(n.swap_alert_percent),
            disk_full_days: on(n.disk_full_alert_days),
            load: (measured && n.load_alert_per_core > 0.0).then_some(n.load_alert_per_core),
            offline_secs: (n.offline_alert_minutes > 0).then(|| {
                (offline_after_secs as f64).max(f64::from(n.offline_alert_minutes) * 60.0)
            }),
            offline_after_secs,
            stale_secs: cfg.agent.metrics_stale_secs(),
        }
    }
}

/// The limits of each host.
pub struct Book {
    /// The first ones are for hosts without their own.
    sets: Vec<(Limits, WatchLimits)>,
    hosts: HashMap<Uuid, usize>,
}

impl Book {
    pub fn same(limits: Limits, watch: WatchLimits) -> Self {
        Self {
            sets: vec![(limits, watch)],
            hosts: HashMap::new(),
        }
    }

    /// Those of the configuration, with what was set in the dashboard.
    pub async fn load(pool: &PgPool, cfg: &AppConfig) -> anyhow::Result<Self> {
        let mut book = Self::same(Limits::new(cfg), WatchLimits::new(cfg));
        // Most hosts share the same few sets.
        let mut known: Vec<alert_limits::Limits> = Vec::new();
        for (host, set) in alert_limits::by_host(pool).await? {
            let at = match known.iter().position(|k| *k == set) {
                Some(i) => i,
                None => {
                    let mut own = cfg.clone();
                    for l in &ALERT_LIMITS {
                        if let Some(v) = set.get(l.name).filter(|v| l.allows(**v)) {
                            own.notifications.set_limit(l, *v);
                        }
                    }
                    book.sets.push((Limits::new(&own), WatchLimits::new(&own)));
                    known.push(set);
                    known.len() - 1
                }
            };
            book.hosts.insert(host, at + 1);
        }
        Ok(book)
    }

    fn set(&self, host: Uuid) -> &(Limits, WatchLimits) {
        &self.sets[self.hosts.get(&host).copied().unwrap_or(0)]
    }

    pub(crate) fn of(&self, host: Uuid) -> &Limits {
        &self.set(host).0
    }

    pub(crate) fn watch(&self, host: Uuid) -> &WatchLimits {
        &self.set(host).1
    }
}

/// What the scan found for one possible problem.
pub(crate) enum Found {
    /// At the limit.
    Over(NewEvent),
    /// Not clearly below it: an open problem goes on, with these figures.
    Near(NewEvent),
    /// Nothing can be said: an open problem stays as it is.
    Unclear,
}

/// Everything found for one kind of alert.
#[derive(Default)]
pub(crate) struct Findings {
    pub(crate) found: HashMap<String, Found>,
    /// Keys that were measured. A filesystem that is not among them is no
    /// longer in the samples.
    pub(crate) measured: HashSet<String>,
    /// Hosts of which everything was measured: what was not found is over.
    pub(crate) complete: HashSet<Uuid>,
    /// Hosts without news.
    pub(crate) unknown: HashSet<Uuid>,
    /// Hosts that are watched; the problems of others end.
    pub(crate) watched: HashSet<Uuid>,
}

/// Compare the open problems of a kind with what was found.
pub(crate) async fn reconcile(
    pool: &PgPool,
    kind: &str,
    mut f: Findings,
    stats: &mut ScanStats,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(kind)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut open: HashMap<Uuid, usize> = HashMap::new();
    for ev in alerts::open_problems(&mut tx, kind).await? {
        let host = ev.details.0["hostname"].as_str().unwrap_or("host");
        let mount = ev.details.0["mount_point"]
            .as_str()
            .or(ev.details.0["item"].as_str());
        // What to say when it ends, for the kinds that bring it along.
        let recovered = ev.details.0["recovered"].as_str();
        let agent = ev.agent_id.filter(|id| f.watched.contains(id));
        let ended = match agent {
            None => Some((
                format!("{host}: no longer watched"),
                "The host was revoked, or the alert was turned off.",
            )),
            Some(id) => match f.found.remove(&ev.dedup_key) {
                Some(Found::Over(e) | Found::Near(e)) => {
                    // Keep the figures up to date, without a new message.
                    if alerts::stored_title(&e.title) != ev.title
                        || !ev.details.0["missing_since"].is_null()
                    {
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
                    None
                }
                Some(Found::Unclear) => None,
                None if f.unknown.contains(&id) => None,
                None if mount.is_some()
                    && !f.measured.contains(&ev.dedup_key)
                    && !f.complete.contains(&id) =>
                {
                    match ev.details.0["missing_since"].as_i64() {
                        Some(since) if now - since >= MISSING_SECS => Some((
                            format!(
                                "{host}: {} is no longer reported",
                                short(mount.unwrap_or_default())
                            ),
                            if ev.details.0["item"].is_null() {
                                "It was unmounted, or it is read-only, which can follow a disk error. \
                                 Check it if that was not planned."
                            } else {
                                "The host no longer has it, or it is no longer watched."
                            },
                        )),
                        Some(_) => None,
                        None => {
                            let mut details = ev.details.0.clone();
                            details["missing_since"] = now.into();
                            alerts::refresh(
                                &mut tx,
                                ev.id,
                                &ev.severity,
                                &ev.title,
                                &ev.summary,
                                &details,
                            )
                            .await?;
                            None
                        }
                    }
                }
                None if recovered.is_some() => Some((
                    format!("{host}: {}", recovered.unwrap_or_default()),
                    "The newest samples are fine again.",
                )),
                None => Some(match (kind, mount) {
                    (FULL, Some(m)) => (
                        format!("{host}: {} has room again", short(m)),
                        "The filesystem is clearly below the limit.",
                    ),
                    (_, Some(m)) => (
                        format!("{host}: {} is no longer about to be full", short(m)),
                        "It was cleaned or enlarged, or it grows more slowly.",
                    ),
                    (OFFLINE, _) => (format!("{host}: back online"), "The host reports again."),
                    (LOAD, None) => (
                        format!("{host}: the load is back to normal"),
                        "The mean is clearly below the limit.",
                    ),
                    (SWAP, None) => (
                        format!("{host}: swap use is back to normal"),
                        "The mean is clearly below the limit.",
                    ),
                    (MEMORY, None) => (
                        format!("{host}: memory use is back to normal"),
                        "The mean is clearly below the limit.",
                    ),
                    (_, None) => (
                        format!("{host}: processor use is back to normal"),
                        "The mean is clearly below the limit.",
                    ),
                }),
            },
        };
        let Some((title, summary)) = ended else {
            *open.entry(agent.unwrap_or_default()).or_default() += 1;
            continue;
        };
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: kind.into(),
                title,
                summary: summary.into(),
                details: serde_json::json!({ "hostname": host, "mount_point": ev.details.0["mount_point"], "item": ev.details.0["item"],
                }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    for (key, found) in f.found {
        let Found::Over(event) = found else { continue };
        let n = open.entry(event.agent_id.unwrap_or_default()).or_default();
        if *n >= MAX_PER_HOST {
            continue;
        }
        *n += 1;
        let event = NewEvent {
            kind: kind.into(),
            dedup_key: key,
            ..event
        };
        if let Emitted::New(_) = alerts::emit(&mut tx, &event).await? {
            stats.raised += 1;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Mount points can be longer than a key may be.
pub(crate) fn mount_key(kind: &str, agent: Uuid, mount: &str) -> String {
    if mount.len() <= 128 {
        format!("{kind}:{agent}:{mount}")
    } else {
        let hash = hex::encode(Sha256::digest(mount.as_bytes()));
        format!("{kind}:{agent}:#{}", &hash[..32])
    }
}

/// A mount point for a title: the figure after it must stay readable.
pub(crate) fn short(mount: &str) -> String {
    if mount.chars().count() <= 80 {
        return mount.to_owned();
    }
    let start: String = mount.chars().take(79).collect();
    format!("{start}…")
}

fn size(bytes: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut v, mut unit) = (bytes, 0);
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    let digits = usize::from(unit > 0);
    format!("{v:.digits$} {}", UNITS[unit])
}

fn day(t: Option<OffsetDateTime>) -> String {
    t.map_or("more than a year from now".into(), |t| t.date().to_string())
}

/// One scan of the newest samples and forecasts.
pub async fn scan(
    pool: &PgPool,
    limits: &Limits,
    watch: &WatchLimits,
) -> anyhow::Result<ScanStats> {
    scan_with(pool, &Book::same(*limits, watch.clone())).await
}

pub async fn scan_with(pool: &PgPool, book: &Book) -> anyhow::Result<ScanStats> {
    // The times are the same in all sets.
    let times = &book.sets[0].0;
    let (mut stats, mut parts) = (ScanStats::default(), Parts::default());
    // First, and whatever becomes of the others: a host that is away matters
    // more than figures about it.
    parts.note("silent hosts", silence(pool, book, &mut stats).await);
    let counted = availability::record(pool, times.offline_after_secs).await;
    parts.note("availability", counted.map_err(Into::into));
    parts.note("resources", usage(pool, book, &mut stats).await);
    let watched = crate::hostwatch::scan(pool, book, times.stale_secs, &mut stats).await;
    parts.note("host watch", watched);
    parts.finish(pool, alert_trace::HOST_SCAN).await?;
    Ok(stats)
}

/// Processors, memory, load, swap and filesystems.
async fn usage(pool: &PgPool, book: &Book, stats: &mut ScanStats) -> anyhow::Result<()> {
    let times = &book.sets[0].0;
    let days = book
        .sets
        .iter()
        .filter_map(|(l, _)| l.disk_full_days)
        .fold(0.0, f64::max)
        * RELEASE_DAYS;
    let s = forecast::snapshot(pool, times.stale_secs, days, FILLING).await?;
    let names: HashMap<Uuid, &str> = s
        .hosts
        .iter()
        .map(|h| (h.agent_id, h.hostname.as_str()))
        .collect();
    // A host is not watched by an alert that is turned off for it.
    let all = |limit: fn(&Limits) -> Option<f64>| Findings {
        unknown: s.silent.iter().copied().collect(),
        watched: names
            .keys()
            .chain(&s.silent)
            .copied()
            .filter(|id| limit(book.of(*id)).is_some())
            .collect(),
        ..Findings::default()
    };

    let mut cpu = all(|l| l.cpu);
    let mut memory = all(|l| l.memory);
    let mut tasks = all(|l| l.load);
    let mut swap = all(|l| l.swap);
    for h in &s.hosts {
        let limits = book.of(h.agent_id);
        if let Some(limit) = limits.cpu {
            load(&mut cpu, h, CPU, h.cpu, limit);
        }
        if let Some(limit) = limits.memory {
            load(&mut memory, h, MEMORY, h.memory, limit);
        }
        if let Some(limit) = limits.load {
            waiting(&mut tasks, h, limit);
        }
        if let Some(limit) = limits.swap
            && h.has_swap
        {
            load(&mut swap, h, SWAP, h.swap, limit);
        }
    }
    reconcile(pool, CPU, cpu, stats).await?;
    reconcile(pool, MEMORY, memory, stats).await?;
    reconcile(pool, LOAD, tasks, stats).await?;
    reconcile(pool, SWAP, swap, stats).await?;

    let mut full = all(|l| l.disk);
    let mut filling = all(|l| l.disk_full_days);
    for f in &s.filesystems {
        let Some(host) = names.get(&f.agent_id) else {
            continue;
        };
        filling
            .measured
            .insert(mount_key(FILLING, f.agent_id, &f.mount_point));
        let key = mount_key(FULL, f.agent_id, &f.mount_point);
        if let Some(limit) = book.of(f.agent_id).disk
            && let Some(found) = fullness(host, f, limit)
        {
            full.found.insert(key.clone(), found);
        }
        full.measured.insert(key);
    }
    reconcile(pool, FULL, full, stats).await?;

    for x in &s.expected {
        let limits = book.of(x.agent_id);
        let (Some(host), Some(days)) = (names.get(&x.agent_id), limits.disk_full_days) else {
            continue;
        };
        if !x.current {
            filling.unknown.insert(x.agent_id);
        } else if let Some(found) = outlook(host, x, days, limits.disk) {
            let key = mount_key(FILLING, x.agent_id, &x.forecast.mount_point);
            filling.found.insert(key, found);
        }
    }
    reconcile(pool, FILLING, filling, stats).await
}

fn load(out: &mut Findings, h: &HostUse, kind: &str, value: Option<f64>, limit: f64) {
    let Some(v) = value else {
        out.unknown.insert(h.agent_id);
        return;
    };
    if v < limit - RELEASE {
        return;
    }
    let (what, severity, hint) = match kind {
        MEMORY => (
            "memory",
            "high",
            "When it runs out, the kernel ends processes. The page cache is not counted as used.",
        ),
        SWAP => (
            "swap space",
            "medium",
            "The host needed more memory than it has. When swap runs out too, the kernel ends processes.",
        ),
        _ => (
            "processor time",
            "medium",
            "The charts on the Metrics tab show since when.",
        ),
    };
    let event = NewEvent {
        severity: severity.into(),
        title: format!("{}: {:.0}% of the {what} in use", h.hostname, v.floor()),
        summary: format!(
            "Mean of the last {} minutes; the limit is {limit:.0}%. {hint}",
            h.minutes
        ),
        details: serde_json::json!({ "hostname": h.hostname, "percent": v, "limit": limit }),
        agent_id: Some(h.agent_id),
        ..NewEvent::default()
    };
    let found = if v >= limit {
        Found::Over(event)
    } else {
        Found::Near(event)
    };
    out.found.insert(format!("{kind}:{}", h.agent_id), found);
}

/// Load over the limit. It ends a tenth below it.
fn waiting(out: &mut Findings, h: &HostUse, limit: f64) {
    let Some(v) = h.load_per_core else {
        out.unknown.insert(h.agent_id);
        return;
    };
    if v < limit * 0.9 {
        return;
    }
    let event = NewEvent {
        severity: "medium".into(),
        title: format!("{}: load of {v:.1} for each processor core", h.hostname),
        summary: format!(
            "Mean of the last {} minutes; the limit is {limit}. From 1 on, tasks wait for a processor \
             or for a disk. The Metrics tab shows which of the two.",
            h.minutes
        ),
        details: serde_json::json!({ "hostname": h.hostname, "load_per_core": v, "limit": limit }),
        agent_id: Some(h.agent_id),
        ..NewEvent::default()
    };
    let found = if v >= limit {
        Found::Over(event)
    } else {
        Found::Near(event)
    };
    out.found.insert(format!("{LOAD}:{}", h.agent_id), found);
}

/// Hosts that are not heard of. While no server can be reached by them, all
/// open problems stay as they are and none begins.
async fn silence(pool: &PgPool, book: &Book, stats: &mut ScanStats) -> anyhow::Result<()> {
    let mut f = Findings::default();
    if book.sets.iter().any(|(l, _)| l.offline_secs.is_some()) {
        let Some(hosts) = alerts::contacts(pool, book.sets[0].0.offline_after_secs).await? else {
            return Ok(());
        };
        for h in hosts {
            let Some(limit) = book.of(h.agent_id).offline_secs else {
                continue;
            };
            f.watched.insert(h.agent_id);
            if h.online {
                continue;
            }
            let found = if h.silent_secs >= limit {
                Found::Over(NewEvent {
                    severity: "high".into(),
                    title: format!("{} is offline", h.hostname),
                    summary: format!(
                        "Last heard of on {} at {:02}:{:02} UTC. The host is off, cannot reach this \
                         server, or its agent does not run.",
                        h.last_seen.date(),
                        h.last_seen.hour(),
                        h.last_seen.minute()
                    ),
                    details: serde_json::json!({
                        "hostname": h.hostname, "last_seen": h.last_seen.unix_timestamp(),
                    }),
                    agent_id: Some(h.agent_id),
                    ..NewEvent::default()
                })
            } else {
                Found::Unclear
            };
            f.found.insert(format!("{OFFLINE}:{}", h.agent_id), found);
        }
    }
    reconcile(pool, OFFLINE, f, stats).await
}

fn fullness(host: &str, f: &FilesystemUse, limit: f64) -> Option<Found> {
    let percent = f.percent();
    if percent < limit - RELEASE {
        return None;
    }
    let event = NewEvent {
        severity: "high".into(),
        title: format!(
            "{host}: {} is {:.0}% full",
            short(&f.mount_point),
            percent.floor()
        ),
        summary: format!(
            "{} left. The limit is {limit:.0}%.",
            size(f.available_bytes as f64)
        ),
        details: serde_json::json!({
            "hostname": host, "mount_point": f.mount_point, "percent": percent,
            "available_bytes": f.available_bytes, "limit": limit,
        }),
        agent_id: Some(f.agent_id),
        ..NewEvent::default()
    };
    Some(if percent >= limit {
        Found::Over(event)
    } else {
        Found::Near(event)
    })
}

/// `disk`: the limit of `host.disk_full`, if that alert is on.
fn outlook(host: &str, x: &Expected, days: f64, disk: Option<f64>) -> Option<Found> {
    let f = &x.forecast;
    let Some(at) = f.full_at else {
        // A date that became uncertain is no recovery, unless there is
        // plenty of room by now.
        let growth = f.growth_per_day.unwrap_or(0.0);
        let near = growth > 0.0 && x.available_bytes as f64 / growth <= days * RELEASE_DAYS;
        let open = match f.status.as_str() {
            "full" | "short_history" => true,
            "unclear" => near,
            _ => false,
        };
        return open.then_some(Found::Unclear);
    };
    let left = (at - OffsetDateTime::now_utc()).as_seconds_f64() / 86_400.0;
    if left > days * RELEASE_DAYS {
        return None;
    }
    let used = x.used_bytes as f64;
    let percent = used * 100.0 / (used + x.available_bytes as f64);
    let when = match left.round() as i64 {
        ..=0 => "within a day".to_owned(),
        1 => "in about 1 day".to_owned(),
        n => format!("in about {n} days"),
    };
    let event = NewEvent {
        severity: "medium".into(),
        title: format!("{host}: {} will be full {when}", short(&f.mount_point)),
        summary: format!(
            "{} left, and {} more used each day over the last {:.0} days. Expected on {}, \
             with 80% certainty between {} and {}.",
            size(x.available_bytes as f64),
            size(f.growth_per_day.unwrap_or(0.0)),
            f.history_days,
            at.date(),
            day(f.full_earliest),
            day(f.full_latest),
        ),
        details: serde_json::json!({
            "hostname": host, "mount_point": f.mount_point, "percent": percent,
            "available_bytes": x.available_bytes, "growth_per_day": f.growth_per_day,
            "full_at": at.unix_timestamp(),
        }),
        agent_id: Some(x.agent_id),
        ..NewEvent::default()
    };
    // A filesystem over its limit has its own alert already.
    let full = disk.is_some_and(|limit| percent >= limit);
    Some(if left <= days && !full {
        Found::Over(event)
    } else {
        Found::Near(event)
    })
}

pub async fn run_loop(
    pool: PgPool,
    cfg: std::sync::Arc<AppConfig>,
    mut stop: watch::Receiver<bool>,
) {
    Parts::not_yet(alert_trace::HOST_SCAN);
    loop {
        let done = match Book::load(&pool, &cfg).await {
            Ok(book) => scan_with(&pool, &book).await,
            Err(e) => Err(e),
        };
        match done {
            Ok(s) if s != ScanStats::default() => tracing::info!(?s, "resource alert scan"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %format!("{e:#}"), "resource alert scan failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}
