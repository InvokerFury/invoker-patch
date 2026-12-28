//! Alerts from the newest sample of each host: kernel limits, inodes, slow
//! disks, filesystems that became read-only, network cards and the clock.
//! Also what changed since the sample before: a new start, the accounts, the
//! name and the operating system.
//!
//! Only the newest sample has every disk and interface, so the worker
//! remembers since when a figure is over its limit ([`Memory`]). A figure
//! must stay there for some time, and must stay clearly below for some time
//! before its problem ends.

use std::collections::{BTreeMap, HashSet};

use invoker_agent_protocol::telemetry::MAX_DEVICES;
use invoker_config::AppConfig;
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::host_watch::{self, Memory, Pending, Watched};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::alerting::{ScanStats, is_ignored};
use crate::resources::{Book, Findings, Found, mount_key, reconcile, short};

const LIMIT: &str = "host.limit_near";
const INODES: &str = "host.inodes_low";
const SLOW: &str = "host.disk_slow";
const READ_ONLY: &str = "host.disk_read_only";
const DOWN: &str = "host.interface_down";
const BUSY: &str = "host.interface_busy";
const ERRORS: &str = "host.interface_errors";
const CLOCK: &str = "host.clock_off";

/// Seconds for which a figure must be over its limit.
const LONG: i64 = 900;
const SHORT: i64 = 300;
/// A link that is down in one sample can be a restart of the network.
const LINK: i64 = 60;
/// An interface that was not up for this long is no longer expected to be.
const LINK_FORGOTTEN: i64 = 7 * 86_400;

/// `None` turns an alert off and ends its open problems.
#[derive(Debug, Clone, Default)]
pub struct WatchLimits {
    /// Percent.
    pub inodes: Option<f64>,
    pub disk_latency_ms: Option<f64>,
    /// Percent of the speed.
    pub interface: Option<f64>,
    /// Per second.
    pub interface_errors: Option<f64>,
    pub ignored_interfaces: Vec<String>,
    /// Percent of the processes and open files that the kernel allows.
    pub kernel: Option<f64>,
    pub clock_secs: Option<f64>,
    /// More seconds than this between two samples are a gap.
    pub gap_secs: i64,
    /// Metrics are on.
    pub measured: bool,
}

impl WatchLimits {
    pub fn new(cfg: &AppConfig) -> Self {
        let n = &cfg.notifications;
        let measured = cfg.agent.metrics_interval_secs > 0;
        let on = |v: f64| (measured && v > 0.0).then_some(v);
        Self {
            inodes: on(n.disk_alert_percent.into()),
            disk_latency_ms: on(n.disk_latency_alert_ms.into()),
            interface: on(n.interface_alert_percent.into()),
            interface_errors: on(n.interface_errors_alert),
            ignored_interfaces: n.ignored_interfaces.clone(),
            kernel: on(n.kernel_limit_alert_percent.into()),
            clock_secs: on(n.clock_alert_secs.into()),
            gap_secs: cfg.agent.metrics_stale_secs().max(600),
            measured,
        }
    }
}

/// The agent chooses the names of interfaces, and says when its host was
/// started: a hostile one must neither fill the table nor every channel.
const MAX_LINKS: usize = 256;
const TOLD_AGAIN: i64 = 600;

#[derive(Debug, PartialEq)]
enum Verdict {
    Over,
    /// Not clearly below the limit.
    Near,
    /// Not for long enough to say anything.
    Unclear,
    Fine,
}

/// A limit, and how long a figure must be over it.
struct Rule {
    limit: f64,
    /// Below this it is clearly fine again.
    release: f64,
    hold: i64,
}

impl Rule {
    fn new(limit: f64, release: f64, hold: i64) -> Self {
        Self {
            limit,
            release,
            hold,
        }
    }
}

/// Judge a figure at the time `at`, and note since when it is what it is.
fn steady(
    before: &BTreeMap<String, Pending>,
    after: &mut BTreeMap<String, Pending>,
    key: &str,
    value: f64,
    rule: &Rule,
    at: i64,
) -> Verdict {
    let calm = rule.hold.min(SHORT);
    let old = before.get(key);
    let held = |p: &Pending| at - p.since >= rule.hold;
    if value >= rule.limit {
        let p = match old {
            // It was fine in between, and never over for long enough.
            Some(p) if p.fine_since.is_some_and(|f| f - p.since < rule.hold) => Pending {
                since: at,
                fine_since: None,
            },
            Some(p) => Pending {
                since: p.since,
                fine_since: None,
            },
            None => Pending {
                since: at,
                fine_since: None,
            },
        };
        let verdict = if held(&p) {
            Verdict::Over
        } else {
            Verdict::Unclear
        };
        after.insert(key.to_owned(), p);
        return verdict;
    }
    let Some(p) = old else {
        return if value < rule.release {
            Verdict::Fine
        } else {
            Verdict::Near
        };
    };
    if value >= rule.release {
        // It does not count as over the limit before there is a problem.
        if held(p) {
            let p = Pending {
                since: p.since,
                fine_since: None,
            };
            after.insert(key.to_owned(), p);
        }
        return Verdict::Near;
    }
    let since = p.fine_since.unwrap_or(at);
    if at - since >= calm {
        return Verdict::Fine;
    }
    after.insert(
        key.to_owned(),
        Pending {
            since: p.since,
            fine_since: Some(since),
        },
    );
    Verdict::Unclear
}

/// The findings of each kind.
struct Scan {
    kinds: BTreeMap<&'static str, Findings>,
}

/// One figure of a host, or of a thing on it.
struct Figure<'a> {
    kind: &'static str,
    /// What it is about: a mount point, a disk or an interface.
    item: Option<&'a str>,
    value: f64,
    rule: Rule,
    severity: &'static str,
    title: String,
    summary: String,
    /// The end of the title once it is over.
    recovered: String,
}

impl Scan {
    fn note(&mut self, h: &Watched, before: &Memory, after: &mut Memory, at: i64, x: Figure<'_>) {
        let Some(f) = self.kinds.get_mut(x.kind) else {
            return;
        };
        let key = match x.item {
            Some(item) => mount_key(x.kind, h.agent_id, item),
            None => format!("{}:{}", x.kind, h.agent_id),
        };
        let verdict = steady(
            &before.pending,
            &mut after.pending,
            &key,
            x.value,
            &x.rule,
            at,
        );
        let item = if matches!(x.kind, INODES | READ_ONLY) {
            "mount_point"
        } else {
            "item"
        };
        let mut details = serde_json::json!({
            "hostname": h.hostname, "value": x.value, "limit": x.rule.limit, "recovered": x.recovered,
        });
        if let Some(name) = x.item {
            details[item] = name.into();
        }
        let event = NewEvent {
            severity: x.severity.into(),
            title: format!("{}: {}", h.hostname, x.title),
            summary: x.summary,
            details,
            agent_id: Some(h.agent_id),
            ..NewEvent::default()
        };
        let found = match verdict {
            Verdict::Over => Some(Found::Over(event)),
            Verdict::Near => Some(Found::Near(event)),
            Verdict::Unclear => Some(Found::Unclear),
            Verdict::Fine => None,
        };
        f.measured.insert(key.clone());
        if let Some(found) = found {
            f.found.insert(key, found);
        }
    }
}

/// Everything about one host that can be over a limit.
fn figures<'a>(
    h: &'a Watched,
    limits: &WatchLimits,
    links: &'a BTreeMap<String, i64>,
) -> Vec<Figure<'a>> {
    let s = &h.signs.0;
    let mut out = Vec::new();
    if let (Some(limit), Some(y)) = (limits.kernel, &s.system) {
        for (what, used, max, percent) in [
            (
                "processes and threads",
                u64::from(y.tasks),
                u64::from(y.tasks_max),
                y.tasks_percent(),
            ),
            (
                "open files",
                y.open_files,
                y.open_files_max,
                y.open_files_percent(),
            ),
        ] {
            let Some(value) = percent else { continue };
            out.push(Figure {
                kind: LIMIT,
                item: Some(what),
                value,
                rule: Rule::new(limit, limit - 5.0, SHORT),
                severity: "high",
                title: format!("{:.0}% of the {what} that the kernel allows", value.floor()),
                summary: format!(
                    "{used} of {max}. At the limit, no program can start a process or open a file."
                ),
                recovered: format!("clearly below the limit of {what} again"),
            });
        }
    }
    for f in &s.filesystems {
        // Some filesystems have no fixed number of inodes.
        if let Some(limit) = limits.inodes
            && f.inodes_total > 0
        {
            let value = f.inodes_used as f64 * 100.0 / f.inodes_total as f64;
            let mount = short(&f.mount_point);
            out.push(Figure {
                kind: INODES,
                item: Some(&f.mount_point),
                value,
                rule: Rule::new(limit, limit - 5.0, 0),
                severity: "high",
                title: format!("{mount} has used {:.0}% of its inodes", value.floor()),
                summary: format!(
                    "{} left. Without inodes no new file can be made, even with free space. \
                     Look for directories with very many small files.",
                    f.inodes_total - f.inodes_used
                ),
                recovered: format!("{mount} has inodes again"),
            });
        }
    }
    for mount in s.system.iter().flat_map(|y| &y.read_only) {
        out.push(read_only(mount));
    }
    for d in &s.disks {
        let Some(limit) = limits.disk_latency_ms else {
            break;
        };
        let (value, what) = match d.latency_ms {
            Some(ms) => (
                f64::from(ms),
                format!("requests to {} take {ms:.0} ms", d.name),
            ),
            // Busy all the time, and not one request came to an end.
            None if d.busy >= 99.0 => (
                f64::from(s.period_secs) * 1000.0,
                format!("{} does not answer", d.name),
            ),
            // Only waiting ones: no news, neither good nor bad.
            None if d.busy > 0.0 || d.queue > 0.0 => (limit * 0.9, format!("{} is slow", d.name)),
            None => (0.0, String::new()),
        };
        out.push(Figure {
            kind: SLOW,
            item: Some(&d.name),
            value,
            rule: Rule::new(limit, limit * 0.8, LONG),
            severity: "medium",
            title: what,
            summary: format!(
                "For at least 15 minutes; the limit is {limit:.0} ms. The disk was busy {:.0}% of the time, \
                 with {:.1} requests waiting. It has too much to do, or it fails.",
                d.busy, d.queue
            ),
            recovered: format!("{} answers quickly again", d.name),
        });
    }
    for i in &s.interfaces {
        if !i.physical || is_ignored(&i.name, &limits.ignored_interfaces) {
            continue;
        }
        if limits.measured && links.contains_key(&i.name) {
            out.push(Figure {
                kind: DOWN,
                item: Some(&i.name),
                value: if i.up { 0.0 } else { 1.0 },
                rule: Rule::new(1.0, 1.0, LINK),
                severity: "medium",
                title: format!("{} lost its link", i.name),
                summary: "This network card was up before. Check the cable, the switch port and the settings.".into(),
                recovered: format!("{} has a link again", i.name),
            });
        }
        if let (Some(limit), Some(value)) = (limits.interface, i.used_percent()) {
            out.push(Figure {
                kind: BUSY,
                item: Some(&i.name),
                value,
                rule: Rule::new(limit, limit - 5.0, LONG),
                severity: "medium",
                title: format!("{} uses {:.0}% of its speed", i.name, value.floor()),
                summary: format!(
                    "For at least 15 minutes, on a link of {} Mbit/s; the limit is {limit:.0}%.",
                    i.speed_mbps.unwrap_or(0)
                ),
                recovered: format!("{} has room again", i.name),
            });
        }
        if let Some(limit) = limits.interface_errors {
            let value = f64::from(i.errors);
            out.push(Figure {
                kind: ERRORS,
                item: Some(&i.name),
                value,
                rule: Rule::new(limit, limit * 0.8, LONG),
                severity: "medium",
                title: format!("{value:.1} network errors a second on {}", i.name),
                summary: format!(
                    "For at least 15 minutes; the limit is {limit}. The usual causes are a bad cable or \
                     plug, or a duplex mode that differs from the switch."
                ),
                recovered: format!("no more errors on {}", i.name),
            });
        }
    }
    // A card that failed can be gone altogether.
    if limits.measured && s.interfaces.len() < MAX_DEVICES {
        for name in links.keys() {
            if s.interfaces.iter().any(|i| i.name == *name)
                || is_ignored(name, &limits.ignored_interfaces)
            {
                continue;
            }
            out.push(Figure {
                kind: DOWN,
                item: Some(name),
                value: 1.0,
                rule: Rule::new(1.0, 1.0, LINK),
                severity: "medium",
                title: format!("the network card {name} is gone"),
                summary: "It was up in the last 7 days. It was removed or renamed, or it failed: look at the \
                          messages of the kernel (journalctl -k)."
                    .into(),
                recovered: format!("{name} has a link again"),
            });
        }
    }
    if let (Some(limit), Some(offset)) = (limits.clock_secs, h.clock_offset) {
        out.push(Figure {
            kind: CLOCK,
            item: None,
            value: f64::from(offset.unsigned_abs()),
            rule: Rule::new(limit, limit / 2.0, SHORT),
            severity: "medium",
            title: format!(
                "the clock is {} seconds {}",
                offset.unsigned_abs(),
                if offset < 0 { "behind" } else { "ahead" }
            ),
            summary: "Compared with the Invoker server. Logs get wrong times and logins can fail; from 5 minutes \
                      on, the server refuses the agent. Check chronyd or systemd-timesyncd on both."
                .into(),
            recovered: "the clock is right again".into(),
        });
    }
    out
}

fn read_only(mount: &str) -> Figure<'_> {
    Figure {
        kind: READ_ONLY,
        item: Some(mount),
        value: 1.0,
        rule: Rule::new(1.0, 1.0, 0),
        severity: "high",
        title: format!("{} is read-only", short(mount)),
        summary: "/etc/fstab asks for a writable one. The kernel does this after a disk error: look at its \
                  messages (journalctl -k), and make sure there is a backup."
            .into(),
        recovered: format!("{} is no longer read-only", short(mount)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Boot,
    Accounts,
    Name,
    System,
}

impl Change {
    /// Go on comparing with what was known before.
    fn postpone(self, before: &Memory, after: &mut Memory) {
        match self {
            Self::Boot => after.boot_id.clone_from(&before.boot_id),
            Self::Accounts => after.accounts_sha256.clone_from(&before.accounts_sha256),
            Self::Name => after.hostname.clone_from(&before.hostname),
            Self::System => after.os.clone_from(&before.os),
        }
    }
}

/// What is different from the sample before.
fn changes(h: &Watched, before: &Memory) -> Vec<(Change, NewEvent)> {
    let mut out = Vec::new();
    let mut add = |change: Change, kind: &str, severity: &str, title: String, summary: String| {
        let event = NewEvent {
            kind: kind.into(),
            severity: severity.into(),
            dedup_key: format!("{kind}:{}", h.agent_id),
            title,
            summary,
            details: serde_json::json!({ "hostname": h.hostname }),
            agent_id: Some(h.agent_id),
            informational: true,
            ..NewEvent::default()
        };
        out.push((change, event));
    };
    let name = &h.hostname;
    if let Some(y) = &h.signs.system {
        if before.boot_id.as_ref().is_some_and(|b| *b != y.boot_id) {
            let at = OffsetDateTime::from_unix_timestamp(y.booted_at)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);
            let when = format!(
                "It started on {} at {:02}:{:02} UTC.",
                at.date(),
                at.hour(),
                at.minute()
            );
            if h.patched {
                add(
                    Change::Boot,
                    "host.rebooted",
                    "info",
                    format!("{name} was rebooted during patching"),
                    when,
                );
            } else {
                add(
                    Change::Boot,
                    "host.rebooted",
                    "medium",
                    format!("{name} was rebooted"),
                    format!(
                        "{when} Invoker did not patch it. If nobody did this, look for a crash or a power cut."
                    ),
                );
            }
        }
        if let (Some(old), Some(new)) = (&before.accounts_sha256, &y.accounts_sha256)
            && old != new
        {
            let (severity, hint) = if h.patched {
                ("info", "Packages often bring accounts for their services.")
            } else {
                ("medium", "If nobody did this, find out who or what did.")
            };
            add(
                Change::Accounts,
                "host.accounts_changed",
                severity,
                format!("{name}: the list of accounts changed"),
                format!("/etc/passwd is no longer the same. {hint}"),
            );
        }
    }
    for (change, what, old, new) in [
        (Change::Name, "name", &before.hostname, Some(&h.hostname)),
        (
            Change::System,
            "operating system",
            &before.os,
            h.os.as_ref(),
        ),
    ] {
        if let (Some(old), Some(new)) = (old, new)
            && old != new
        {
            add(
                change,
                "host.system_changed",
                "info",
                format!("{name}: the {what} changed"),
                format!("It was {old} and is now {new}."),
            );
        }
    }
    out
}

/// Compare the newest sample of every host with its limits and with what is
/// remembered of it.
pub(crate) async fn scan(
    pool: &PgPool,
    book: &Book,
    stale_secs: i64,
    stats: &mut ScanStats,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('host_watch'))")
            .fetch_one(&mut *tx)
            .await?;
    if !locked {
        return Ok(());
    }
    let hosts = host_watch::hosts(&mut tx, stale_secs).await?;
    let silent = host_watch::silent(&mut tx, stale_secs).await?;
    let all: HashSet<_> = hosts.iter().map(|h| h.agent_id).collect();
    let on = |active: fn(&WatchLimits) -> bool| Findings {
        unknown: silent.iter().copied().collect(),
        watched: all
            .iter()
            .chain(&silent)
            .copied()
            .filter(|id| active(book.watch(*id)))
            .collect(),
        ..Findings::default()
    };
    let mut scan = Scan {
        kinds: BTreeMap::from([
            (LIMIT, on(|l| l.kernel.is_some())),
            (INODES, on(|l| l.inodes.is_some())),
            (SLOW, on(|l| l.disk_latency_ms.is_some())),
            (READ_ONLY, on(|l| l.measured)),
            (DOWN, on(|l| l.measured)),
            (BUSY, on(|l| l.interface.is_some())),
            (ERRORS, on(|l| l.interface_errors.is_some())),
            (CLOCK, on(|l| l.clock_secs.is_some())),
        ]),
    };
    let mut memories = Vec::new();
    for h in &hosts {
        let limits = book.watch(h.agent_id);
        let mut before = h.memory.as_ref().map(|m| m.0.clone()).unwrap_or_default();
        let at = h.sampled_at.unix_timestamp();
        // Nobody knows how it was in a gap, so the time over a limit starts
        // again.
        if h.seen_at
            .is_none_or(|t| at - t.unix_timestamp() > limits.gap_secs)
        {
            before.pending.clear();
        }
        let system = h.signs.system.as_ref();
        if system.is_some()
            && let Some(f) = scan.kinds.get_mut(READ_ONLY)
        {
            f.complete.insert(h.agent_id);
        }
        let mut links = before.links.clone();
        for i in h.signs.interfaces.iter().filter(|i| i.physical && i.up) {
            links.insert(i.name.clone(), at);
        }
        links.retain(|_, up| at - *up < LINK_FORGOTTEN);
        if links.len() > MAX_LINKS {
            links.retain(|_, up| *up == at);
        }
        // Kept when this sample does not say.
        let keep = |new: Option<String>, old: &Option<String>| new.or_else(|| old.clone());
        let mut after = Memory {
            boot_id: keep(system.map(|y| y.boot_id.clone()), &before.boot_id),
            accounts_sha256: keep(
                system.and_then(|y| y.accounts_sha256.clone()),
                &before.accounts_sha256,
            ),
            hostname: Some(h.hostname.clone()),
            os: keep(h.os.clone(), &before.os),
            links,
            pending: BTreeMap::new(),
            told: before.told.clone(),
        };
        let links = after.links.clone();
        for x in figures(h, limits, &links) {
            scan.note(h, &before, &mut after, at, x);
        }
        for (change, e) in changes(h, &before) {
            let key = format!("{change:?}");
            if after.told.get(&key).is_some_and(|t| at - t < TOLD_AGAIN) {
                change.postpone(&before, &mut after);
                continue;
            }
            after.told.insert(key, at);
            alerts::emit(&mut tx, &e).await?;
            stats.raised += 1;
        }
        if h.seen_at != Some(h.sampled_at) || h.memory.as_ref().is_none_or(|m| m.0 != after) {
            memories.push((h.agent_id, h.sampled_at, after));
        }
    }
    host_watch::remember(&mut tx, &memories).await?;
    tx.commit().await?;
    for (kind, found) in scan.kinds {
        reconcile(pool, kind, found, stats).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One sample a minute.
    fn run(values: &[f64]) -> Vec<Verdict> {
        let rule = Rule::new(10.0, 8.0, LONG);
        let mut before = BTreeMap::new();
        values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let mut after = BTreeMap::new();
                let out = steady(&before, &mut after, "x", *v, &rule, i as i64 * 60);
                before = after;
                out
            })
            .collect()
    }

    #[test]
    fn a_figure_must_stay_over_its_limit() {
        let mut v = vec![12.0; 16];
        let out = run(&v);
        assert_eq!(out[14], Verdict::Unclear);
        assert_eq!(out[15], Verdict::Over);
        // A little below: it goes on. Fine for five minutes: it ends.
        v.extend([9.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]);
        let out = run(&v);
        assert_eq!(out[16], Verdict::Near);
        assert_eq!(out[21], Verdict::Unclear);
        assert_eq!(out[22], Verdict::Fine);
        assert_eq!(out[23], Verdict::Fine);
    }

    #[test]
    fn short_peaks_never_add_up() {
        let v: Vec<f64> = (0..200)
            .map(|i| if i % 4 == 0 { 12.0 } else { 1.0 })
            .collect();
        assert!(run(&v).iter().all(|v| !matches!(v, Verdict::Over)));
    }

    #[test]
    fn time_a_little_below_the_limit_does_not_count_before_there_is_a_problem() {
        let mut v = vec![12.0];
        v.extend([9.0; 20]);
        v.push(12.0);
        assert_eq!(run(&v).last(), Some(&Verdict::Unclear));
    }

    #[test]
    fn a_short_pause_does_not_end_a_problem() {
        let mut v = vec![12.0; 16];
        v.extend([1.0, 1.0, 12.0]);
        assert_eq!(run(&v).last(), Some(&Verdict::Over));
    }
}
