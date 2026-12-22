//! Rules for patch jobs that do not need a database: what a selection
//! means, when a maintenance window is open, how hosts are split into a
//! canary and batches, and when a rollout must stop.

use invoker_agent_protocol::jobs::{AdvisoryId, PackageName, PackageSelection};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, Time, UtcOffset, Weekday};

/// What an operator asked to update. CVEs and (on APT hosts) advisories are
/// resolved per host into package names before anything is sent to agents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Selection {
    /// Every available update (may install or remove dependencies).
    All,
    /// Security updates only.
    Security,
    /// Named packages.
    Packages { names: Vec<PackageName> },
    /// Vendor advisories (RHSA, ALSA, RLSA, ELSA, USN, DSA, DLA).
    Advisories { ids: Vec<AdvisoryId> },
    /// The fixes for these CVEs, from each host's open findings.
    Cves { ids: Vec<String> },
    /// Kernel packages only.
    Kernel,
    /// Install packages that may not be present yet.
    Install { names: Vec<PackageName> },
    /// Remove packages; the job must also allow removals.
    Remove { names: Vec<PackageName> },
}

pub const MAX_SELECTION_ITEMS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionError(pub String);

impl std::fmt::Display for SelectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A CVE id: `CVE-YYYY-NNNN…`.
pub fn valid_cve(id: &str) -> bool {
    let mut parts = id.splitn(3, '-');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("CVE"), Some(y), Some(n))
            if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit())
                && (4..=10).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())
    )
}

impl Selection {
    pub fn validate(&self) -> Result<(), SelectionError> {
        let n = match self {
            Selection::All | Selection::Security | Selection::Kernel => return Ok(()),
            Selection::Packages { names }
            | Selection::Install { names }
            | Selection::Remove { names } => names.len(),
            Selection::Advisories { ids } => ids.len(),
            Selection::Cves { ids } => {
                if let Some(bad) = ids.iter().find(|c| !valid_cve(c)) {
                    return Err(SelectionError(format!("{bad:?} is not a CVE id")));
                }
                ids.len()
            }
        };
        if n == 0 {
            return Err(SelectionError("select at least one item".into()));
        }
        if n > MAX_SELECTION_ITEMS {
            return Err(SelectionError(format!(
                "at most {MAX_SELECTION_ITEMS} items per job"
            )));
        }
        Ok(())
    }

    /// The agent-level selection when no per-host resolution is needed.
    pub fn direct(&self) -> Option<PackageSelection> {
        match self {
            Selection::All => Some(PackageSelection::All),
            Selection::Security => Some(PackageSelection::SecurityOnly),
            Selection::Packages { names } => Some(PackageSelection::Packages {
                names: names.clone(),
            }),
            Selection::Kernel => Some(PackageSelection::Kernel),
            Selection::Install { names } => Some(PackageSelection::Install {
                names: names.clone(),
            }),
            Selection::Remove { names } => Some(PackageSelection::Remove {
                names: names.clone(),
            }),
            Selection::Advisories { .. } | Selection::Cves { .. } => None,
        }
    }
}

/// Packages resolved for one host, or `None` when nothing applies.
pub fn packages_selection(mut names: Vec<String>) -> Option<PackageSelection> {
    names.sort();
    names.dedup();
    let names: Vec<PackageName> = names
        .into_iter()
        .filter_map(|n| PackageName::try_from(n).ok())
        .collect();
    (!names.is_empty()).then_some(PackageSelection::Packages { names })
}

// ---------------------------------------------------------------- windows

/// A weekly maintenance window in a fixed UTC offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// ISO weekdays, 1 = Monday … 7 = Sunday, of the window's start.
    pub days: Vec<u8>,
    pub start: Time,
    pub duration_minutes: i64,
    pub utc_offset_minutes: i32,
}

impl Window {
    fn offset(&self) -> UtcOffset {
        UtcOffset::from_whole_seconds(self.utc_offset_minutes * 60).unwrap_or(UtcOffset::UTC)
    }

    /// Starts of the window that could cover `now`, newest first: today's
    /// and the previous days' (a window may run past midnight).
    fn recent_starts(&self, now: OffsetDateTime) -> impl Iterator<Item = OffsetDateTime> + '_ {
        let local = now.to_offset(self.offset());
        (0..=1).filter_map(move |back| {
            let day = local.date() - Duration::days(back);
            self.days
                .contains(&day.weekday().number_from_monday())
                .then(|| day.with_time(self.start).assume_offset(self.offset()))
        })
    }

    /// End of the occurrence open at `now`, if one is.
    pub fn open_until(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        self.recent_starts(now)
            .map(|s| (s, s + Duration::minutes(self.duration_minutes)))
            .find(|(s, e)| *s <= now && now < *e)
            .map(|(_, e)| e)
    }

    pub fn is_open(&self, now: OffsetDateTime) -> bool {
        self.open_until(now).is_some()
    }

    /// Start of the next occurrence after `now` (within two weeks).
    pub fn next_start(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        let local = now.to_offset(self.offset());
        (0..=14).find_map(|ahead| {
            let day = local.date() + Duration::days(ahead);
            let start = day.with_time(self.start).assume_offset(self.offset());
            (self.days.contains(&day.weekday().number_from_monday()) && start > now)
                .then_some(start)
        })
    }
}

pub fn weekday_name(n: u8) -> &'static str {
    match Weekday::Monday.nth_next(n.saturating_sub(1)) {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    }
}

// ---------------------------------------------------------------- rollout

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollout {
    pub canary_count: u32,
    pub batch_size: u32,
    pub max_parallel: u32,
    pub max_failures: u32,
}

/// Batch numbers for `n` hosts in order: 0 for canaries, then 1, 2, … of
/// `batch_size` each. With canaries, nothing past batch 0 starts until the
/// canaries are done and healthy.
pub fn assign_batches(n: usize, r: Rollout) -> Vec<u32> {
    let canary = (r.canary_count as usize).min(n);
    let size = r.batch_size.max(1) as usize;
    (0..n)
        .map(|i| {
            if i < canary {
                0
            } else {
                1 + ((i - canary) / size) as u32
            }
        })
        .collect()
}

/// State of a running rollout, from its targets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// Targets dispatched and not finished (queued, running, verifying).
    pub in_flight: u32,
    /// Failed in any way (failed, timed out, rejected, plan changed,
    /// verification failed).
    pub failed: u32,
    /// Lowest batch that still has targets waiting to be dispatched.
    pub next_waiting_batch: Option<u32>,
    /// Lowest batch with targets in flight.
    pub lowest_in_flight_batch: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Dispatch up to this many targets of this batch.
    Dispatch { batch: u32, count: u32 },
    /// Wait for in-flight targets (or the maintenance window).
    Wait,
    /// Stop: too many failures. In-flight targets finish; nothing new starts.
    Halt,
    /// Nothing left to dispatch or wait for.
    Done,
}

/// What the scheduler should do next. A batch starts only after the
/// previous batch has finished, and canaries (batch 0) must finish first.
pub fn next_step(r: Rollout, p: Progress, window_open: bool) -> Decision {
    if p.failed > r.max_failures {
        return if p.in_flight == 0 {
            Decision::Done
        } else {
            Decision::Halt
        };
    }
    let Some(batch) = p.next_waiting_batch else {
        return if p.in_flight == 0 {
            Decision::Done
        } else {
            Decision::Wait
        };
    };
    if !window_open {
        return Decision::Wait;
    }
    if p.lowest_in_flight_batch.is_some_and(|b| b < batch) {
        return Decision::Wait;
    }
    let free = r.max_parallel.saturating_sub(p.in_flight);
    if free == 0 {
        Decision::Wait
    } else {
        Decision::Dispatch { batch, count: free }
    }
}

// ---------------------------------------------------------------- verification

/// One installed build of a package, as reported in the host's inventory.
#[derive(Clone, Debug)]
pub struct Installed {
    pub name: String,
    pub arch: String,
    /// Full version (`epoch:version-release`), as [`invoker_package_inventory::Package::evr`].
    pub evr: String,
}

/// A planned change the inventory does not show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mismatch {
    pub action: String,
    pub name: String,
    pub arch: String,
    /// What the plan promised (`None` for removals).
    pub expected: Option<String>,
    /// Builds of this package the inventory shows.
    pub found: Vec<String>,
}

/// Outcome of comparing an approved plan with the inventory collected after
/// the transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub checked: usize,
    pub confirmed: usize,
    pub mismatches: Vec<Mismatch>,
}

impl Verification {
    pub fn passed(&self) -> bool {
        self.mismatches.is_empty()
    }
}

/// Check every planned change against the installed packages: installs,
/// upgrades, downgrades and reinstalls must show the planned build (several
/// builds may be installed, e.g. kernels); removals must be gone. Versions
/// are compared with the distribution's rules, never as plain strings.
pub fn verify_plan(
    format: invoker_package_inventory::PackageFormat,
    plan: &[invoker_agent_protocol::jobs::PackageChange],
    installed: &[Installed],
) -> Verification {
    use invoker_agent_protocol::jobs::ChangeAction;
    let same = |a: &str, b: &str| {
        invoker_package_inventory::compare(format, a, b)
            .map(|o| o.is_eq())
            .unwrap_or(a == b)
    };
    let mut mismatches = Vec::new();
    for change in plan {
        let builds: Vec<&Installed> = installed
            .iter()
            .filter(|p| p.name == change.name && p.arch == change.arch)
            .collect();
        let ok = match change.action {
            ChangeAction::Remove => match change.from.as_deref() {
                // Only the planned build must be gone; other builds may stay.
                Some(from) => !builds.iter().any(|p| same(&p.evr, from)),
                None => builds.is_empty(),
            },
            _ => change
                .to
                .as_deref()
                .is_some_and(|to| builds.iter().any(|p| same(&p.evr, to))),
        };
        if !ok {
            mismatches.push(Mismatch {
                action: change.action.as_str().to_owned(),
                name: change.name.clone(),
                arch: change.arch.clone(),
                expected: change.to.clone(),
                found: builds.iter().map(|p| p.evr.clone()).collect(),
            });
        }
    }
    Verification {
        checked: plan.len(),
        confirmed: plan.len() - mismatches.len(),
        mismatches,
    }
}

// ---------------------------------------------------------------- rollback

/// What can be undone after a job, shown before it is approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollback {
    /// `partial` when some undo path exists, `none` otherwise. Never `full`:
    /// package scripts and configuration changes are not reversible.
    pub feasibility: String,
    pub notes: Vec<String>,
}

/// Rollback feasibility for hosts of these package families (`rpm`,
/// `deb`), given whether the plans touch kernels or remove packages.
pub fn rollback(families: &[&str], kernel: bool, removals: bool) -> Rollback {
    let rpm = families.contains(&"rpm");
    let deb = families.contains(&"deb");
    let mut notes = Vec::new();
    if rpm {
        notes.push(
            "RHEL family: `dnf history undo` can revert the transaction only if the previous builds are \
             still in the enabled repositories or the local cache."
                .to_owned(),
        );
    }
    if deb {
        notes.push(
            "Debian/Ubuntu: APT has no transaction undo; downgrading needs the old versions in the archive \
             or /var/cache/apt/archives."
                .to_owned(),
        );
    }
    if kernel {
        notes.push(
            "Kernels are installed side by side: the previous kernel stays bootable until it is removed."
                .to_owned(),
        );
    }
    if removals {
        notes.push(
            "Removed packages must be reinstalled by hand, and their configuration may be lost."
                .to_owned(),
        );
    }
    notes.push(
        "Not reversible on any distribution: configuration changes and data migrations made by package \
         scripts, and services restarted during the update. Snapshot critical hosts first."
            .to_owned(),
    );
    Rollback {
        feasibility: if rpm || deb { "partial" } else { "none" }.to_owned(),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{datetime, time};

    fn rollout() -> Rollout {
        Rollout {
            canary_count: 1,
            batch_size: 2,
            max_parallel: 2,
            max_failures: 0,
        }
    }

    #[test]
    fn selections_are_validated() {
        assert!(Selection::Security.validate().is_ok());
        assert!(Selection::Cves { ids: vec![] }.validate().is_err());
        assert!(
            Selection::Cves {
                ids: vec!["CVE-2024-3094".into()]
            }
            .validate()
            .is_ok()
        );
        assert!(
            Selection::Cves {
                ids: vec!["CVE-24-1; rm".into()]
            }
            .validate()
            .is_err()
        );
        let json = r#"{"kind":"packages","names":["openssl","-y"]}"#;
        assert!(serde_json::from_str::<Selection>(json).is_err());
        let json = r#"{"kind":"shell","command":"id"}"#;
        assert!(serde_json::from_str::<Selection>(json).is_err());
    }

    #[test]
    fn resolved_packages_are_deduplicated() {
        let s = packages_selection(vec!["b".into(), "a".into(), "b".into()]);
        assert_eq!(
            serde_json::to_value(&s).expect("json"),
            serde_json::json!({"kind": "packages", "names": ["a", "b"]})
        );
        assert_eq!(packages_selection(vec![]), None);
    }

    #[test]
    fn window_in_local_time_across_midnight() {
        // Saturdays 23:00–01:00 at UTC+7.
        let w = Window {
            days: vec![6],
            start: time!(23:00),
            duration_minutes: 120,
            utc_offset_minutes: 420,
        };
        // Sat 2026-12-26 23:30 +07 = 16:30 UTC.
        assert!(w.is_open(datetime!(2026-12-26 16:30 UTC)));
        // Sun 00:30 +07, still inside.
        assert!(w.is_open(datetime!(2026-12-26 17:30 UTC)));
        assert_eq!(
            w.open_until(datetime!(2026-12-26 17:30 UTC)),
            Some(datetime!(2026-12-26 18:00 UTC))
        );
        // Sun 01:00 +07, closed.
        assert!(!w.is_open(datetime!(2026-12-26 18:00 UTC)));
        // Fri 23:30 +07, wrong day.
        assert!(!w.is_open(datetime!(2026-12-25 16:30 UTC)));
        assert_eq!(
            w.next_start(datetime!(2026-12-21 06:00 UTC)),
            Some(datetime!(2026-12-26 16:00 UTC))
        );
    }

    #[test]
    fn canary_then_batches() {
        assert_eq!(assign_batches(6, rollout()), vec![0, 1, 1, 2, 2, 3]);
        let no_canary = Rollout {
            canary_count: 0,
            ..rollout()
        };
        assert_eq!(assign_batches(3, no_canary), vec![1, 1, 2]);
        assert_eq!(assign_batches(0, rollout()), Vec::<u32>::new());
    }

    #[test]
    fn rollout_waits_for_canary_and_halts_on_failure() {
        let r = rollout();
        let start = Progress {
            next_waiting_batch: Some(0),
            ..Default::default()
        };
        assert_eq!(
            next_step(r, start, true),
            Decision::Dispatch { batch: 0, count: 2 }
        );
        assert_eq!(next_step(r, start, false), Decision::Wait);
        // Canary running: batch 1 waits.
        let canary_running = Progress {
            in_flight: 1,
            next_waiting_batch: Some(1),
            lowest_in_flight_batch: Some(0),
            ..Default::default()
        };
        assert_eq!(next_step(r, canary_running, true), Decision::Wait);
        // Canary done.
        let after = Progress {
            next_waiting_batch: Some(1),
            ..Default::default()
        };
        assert_eq!(
            next_step(r, after, true),
            Decision::Dispatch { batch: 1, count: 2 }
        );
        // Canary failed: halt.
        let failed = Progress {
            failed: 1,
            next_waiting_batch: Some(1),
            ..Default::default()
        };
        assert_eq!(next_step(r, failed, true), Decision::Done);
        let failed_busy = Progress {
            in_flight: 1,
            ..failed
        };
        assert_eq!(next_step(r, failed_busy, true), Decision::Halt);
        // Parallel limit.
        let full = Progress {
            in_flight: 2,
            next_waiting_batch: Some(1),
            lowest_in_flight_batch: Some(1),
            ..Default::default()
        };
        assert_eq!(next_step(r, full, true), Decision::Wait);
        assert_eq!(next_step(r, Progress::default(), true), Decision::Done);
    }
    #[test]
    fn plans_are_verified_against_inventory() {
        use invoker_agent_protocol::jobs::{ChangeAction, PackageChange};
        use invoker_package_inventory::PackageFormat;
        let change = |action, name: &str, from: Option<&str>, to: Option<&str>| PackageChange {
            action,
            name: name.into(),
            arch: "x86_64".into(),
            from: from.map(Into::into),
            to: to.map(Into::into),
        };
        let inst = |name: &str, evr: &str| Installed {
            name: name.into(),
            arch: "x86_64".into(),
            evr: evr.into(),
        };
        let plan = vec![
            change(
                ChangeAction::Upgrade,
                "openssl",
                Some("1:3.0.7-24.el9"),
                Some("1:3.0.7-27.el9"),
            ),
            change(
                ChangeAction::Install,
                "kernel",
                None,
                Some("5.14.0-503.el9"),
            ),
            change(ChangeAction::Remove, "kernel", Some("5.14.0-1.el9"), None),
            change(
                ChangeAction::Upgrade,
                "curl",
                Some("7.76.1-29.el9"),
                Some("7.76.1-31.el9"),
            ),
        ];
        let installed = vec![
            inst("openssl", "1:3.0.7-27.el9"),
            inst("kernel", "5.14.0-427.el9"),
            inst("kernel", "5.14.0-503.el9"),
            // curl did not move.
            inst("curl", "7.76.1-29.el9"),
        ];
        let v = verify_plan(PackageFormat::Rpm, &plan, &installed);
        assert_eq!(v.checked, 4);
        assert_eq!(v.confirmed, 3);
        assert!(!v.passed());
        assert_eq!(v.mismatches[0].name, "curl");
        assert_eq!(v.mismatches[0].found, vec!["7.76.1-29.el9".to_owned()]);

        // Debian: a zero epoch written out is the same version.
        let plan = vec![change(
            ChangeAction::Upgrade,
            "jq",
            Some("1.7.1-3"),
            Some("1.7.1-3ubuntu0.24.04.1"),
        )];
        let v = verify_plan(
            PackageFormat::Deb,
            &plan,
            &[inst("jq", "0:1.7.1-3ubuntu0.24.04.1")],
        );
        assert!(v.passed(), "{v:?}");
    }
    #[test]
    fn rollback_is_never_full() {
        let r = rollback(&["rpm", "deb"], true, true);
        assert_eq!(r.feasibility, "partial");
        assert_eq!(r.notes.len(), 5);
        assert_eq!(rollback(&[], false, false).feasibility, "none");
    }
}
