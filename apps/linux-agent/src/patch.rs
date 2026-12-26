//! Patch operations: simulate a package transaction (dry-run) and apply it.
//!
//! Commands are built from literals and validated package or advisory ids
//! only ([`exec::Arg`]). An apply always simulates first and refuses when the
//! transaction differs from the approved plan, when it would remove packages
//! the approval did not allow, or when disk space is short. What actually
//! changed is taken from the package database before and after, not from the
//! package manager's own report.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, bail};
use invoker_agent_protocol::PackageManager;
use invoker_agent_protocol::benchmark::ScanReport;
use invoker_agent_protocol::jobs::{
    ChangeAction, JobOutcome, PackageChange, PackageName, PackageSelection, Plan, output_tail,
};
use invoker_agent_protocol::services::ServiceRestart;
use invoker_package_inventory::diff::{InventoryChange, diff};
use invoker_package_inventory::{Package, PackageFormat, compare};

use crate::collect::{self, os, updates};
use crate::exec::{self, Arg, last_line};

/// Free space required on `/` and `/var` before an apply.
pub const MIN_FREE_BYTES: u64 = 500 * 1024 * 1024;
/// Simulations and metadata refreshes are bounded; applies are not.
const SIMULATE_TIMEOUT: Duration = Duration::from_secs(900);

/// Package manager of this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    pub pm: PackageManager,
}

impl Host {
    pub fn detect() -> anyhow::Result<Self> {
        let info = os::read_os_release();
        let pm = os::detect_package_manager(&info)
            .context("no supported package manager (DNF, YUM or APT) found")?;
        Ok(Self { pm })
    }

    pub fn format(self) -> PackageFormat {
        self.pm.format()
    }

    fn rpm_program(self) -> &'static str {
        if self.pm == PackageManager::Yum {
            "yum"
        } else {
            "dnf"
        }
    }
}

/// Result of an operation, before it is wrapped in a `JobResult`.
#[derive(Debug, Default)]
pub struct Outcome {
    pub outcome: Option<JobOutcome>,
    pub exit_code: Option<i32>,
    pub plan: Option<Plan>,
    pub transaction: Vec<PackageChange>,
    pub output: String,
    pub error: Option<String>,
    pub scan: Option<ScanReport>,
    pub restarts: Vec<ServiceRestart>,
    pub health: Vec<invoker_agent_protocol::health::HealthResult>,
    pub steps: Vec<invoker_agent_protocol::runbook::StepResult>,
}

impl Outcome {
    fn rejected(msg: impl Into<String>) -> Self {
        Self {
            outcome: Some(JobOutcome::Rejected),
            error: Some(msg.into()),
            ..Default::default()
        }
    }
}

const APT_ENV: &[(&str, &str)] = &[
    ("DEBIAN_FRONTEND", "noninteractive"),
    // needrestart would otherwise restart services on its own.
    ("NEEDRESTART_SUSPEND", "1"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
];

/// Arguments that select what to update, shared by simulation and apply so
/// both act on the same request.
async fn selection_args(
    host: Host,
    sel: &PackageSelection,
    installed: &[Package],
) -> anyhow::Result<Option<Vec<Arg>>> {
    let kernels;
    let sel = match sel {
        PackageSelection::Kernel => {
            kernels = PackageSelection::Packages {
                names: installed_kernels(host.format(), installed),
            };
            &kernels
        }
        PackageSelection::Install { names } | PackageSelection::Remove { names } => {
            if names.is_empty() {
                return Ok(None);
            }
            let remove = matches!(sel, PackageSelection::Remove { .. });
            let mut a = vec![Arg::Lit(if remove { "remove" } else { "install" })];
            if remove {
                // APT falls back to regular expressions for unknown names, so
                // only names that are installed reach it.
                if let Some(n) = names.iter().find(|n| !is_installed(n.as_str(), installed)) {
                    bail!("{} is not installed", n.as_str());
                }
                if host.pm != PackageManager::Apt {
                    // Remove what was asked for and its dependents, not
                    // dependencies that are no longer needed.
                    a.insert(0, Arg::Lit("--setopt=clean_requirements_on_remove=False"));
                }
            }
            a.extend(names.iter().cloned().map(Arg::Package));
            return Ok(Some(a));
        }
        other => other,
    };
    Ok(Some(match host.pm {
        PackageManager::Dnf | PackageManager::Yum => {
            let mut a = vec![Arg::Lit("upgrade")];
            match sel {
                PackageSelection::All => {}
                PackageSelection::SecurityOnly => a.push(Arg::Lit("--security")),
                PackageSelection::Packages { names } => {
                    if names.is_empty() {
                        return Ok(None);
                    }
                    a.extend(names.iter().cloned().map(Arg::Package));
                }
                PackageSelection::Advisories { ids } => {
                    if ids.is_empty() {
                        return Ok(None);
                    }
                    a.push(Arg::Advisories(ids.clone()));
                }
                PackageSelection::Kernel
                | PackageSelection::Install { .. }
                | PackageSelection::Remove { .. } => bail!("selection was not resolved"),
            }
            a
        }
        PackageManager::Apt => match sel {
            PackageSelection::All => vec![Arg::Lit("dist-upgrade")],
            PackageSelection::Packages { names } => {
                if names.is_empty() {
                    return Ok(None);
                }
                let mut a = vec![Arg::Lit("install"), Arg::Lit("--only-upgrade")];
                a.extend(names.iter().cloned().map(Arg::Package));
                a
            }
            PackageSelection::SecurityOnly => {
                // APT has no security filter: upgrade exactly the packages
                // that the security pocket offers.
                let out = exec::run_typed(
                    "apt-get",
                    &[
                        Arg::Lit("-s"),
                        Arg::Lit("-q"),
                        Arg::Lit("-o"),
                        Arg::Lit("Debug::NoLocking=true"),
                        Arg::Lit("dist-upgrade"),
                    ],
                    APT_ENV,
                    Some(SIMULATE_TIMEOUT),
                )
                .await?;
                if out.status != 0 {
                    bail!("apt-get -s dist-upgrade exited with {}", out.status);
                }
                let mut names: Vec<PackageName> = updates::parse_apt_simulation(&out.stdout)
                    .into_iter()
                    .filter(|u| u.security && u.installed.is_some())
                    .filter_map(|u| PackageName::try_from(u.name).ok())
                    .collect();
                names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                names.dedup();
                if names.is_empty() {
                    return Ok(None);
                }
                let mut a = vec![Arg::Lit("install"), Arg::Lit("--only-upgrade")];
                a.extend(names.into_iter().map(Arg::Package));
                a
            }
            PackageSelection::Advisories { .. } => bail!(
                "APT cannot select by advisory; the server sends the advisory's packages instead"
            ),
            PackageSelection::Kernel
            | PackageSelection::Install { .. }
            | PackageSelection::Remove { .. } => bail!("selection was not resolved"),
        },
    }))
}

/// Whether `name` (optionally `name:arch` or `name.arch`) is installed.
fn is_installed(name: &str, installed: &[Package]) -> bool {
    installed.iter().any(|p| {
        p.name == name
            || name
                .strip_prefix(p.name.as_str())
                .and_then(|r| r.strip_prefix([':', '.']))
                .is_some_and(|arch| arch == p.arch)
    })
}

/// Kernel packages whose upgrade brings the next kernel. On Debian and
/// Ubuntu these are the metapackages (`linux-image-generic`); a versioned
/// `linux-image-6.8.0-51-generic` never gets a newer kernel itself.
fn installed_kernels(format: PackageFormat, installed: &[Package]) -> Vec<PackageName> {
    let mut names: Vec<&str> = installed
        .iter()
        .map(|p| p.name.as_str())
        .filter(|n| match format {
            PackageFormat::Rpm => {
                *n == "kernel"
                    || [
                        "kernel-core",
                        "kernel-modules",
                        "kernel-64k",
                        "kernel-uek",
                        "kernel-rt",
                    ]
                    .iter()
                    .any(|k| n.starts_with(k))
            }
            PackageFormat::Deb => is_deb_kernel_metapackage(n),
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .filter_map(|n| PackageName::try_from(n.to_owned()).ok())
        .collect()
}

/// RPM packages that hold a bootable kernel, or depend on exactly one, in any
/// flavour (`kernel-core`, `kernel-64k-core`, `kernel-uek`).
fn is_rpm_kernel_image(name: &str) -> bool {
    matches!(name, "kernel" | "kernel-64k" | "kernel-rt" | "kernel-uek")
        || (name.starts_with("kernel-") && name.ends_with("-core"))
}

fn is_deb_kernel_metapackage(name: &str) -> bool {
    const FLAVOURS: &[&str] = &[
        "generic",
        "virtual",
        "lowlatency",
        "aws",
        "azure",
        "gcp",
        "gke",
        "oracle",
        "kvm",
        "oem",
        "raspi",
        "ibm",
        "amd64",
        "arm64",
        "cloud",
        "rt",
        "realtime",
    ];
    let Some(rest) = name.strip_prefix("linux-") else {
        return false;
    };
    let rest = rest
        .strip_prefix("image-")
        .or_else(|| rest.strip_prefix("headers-"))
        .unwrap_or(rest);
    rest.split('-')
        .next()
        .is_some_and(|f| FLAVOURS.contains(&f))
}

/// Packages without which a host cannot boot, be reached or be managed.
const PROTECTED: &[&str] = &[
    "apt",
    "base-files",
    "base-passwd",
    "bash",
    "ca-certificates",
    "coreutils",
    "dbus",
    "dnf",
    "dnf5",
    "dpkg",
    "filesystem",
    "glibc",
    "grub-common",
    "grub2-common",
    "grub2-pc",
    "grub-pc",
    "grub-efi-amd64",
    "grub-efi-amd64-signed",
    "grub-efi-arm64",
    "grub-efi-arm64-signed",
    "grub2-efi-aa64",
    "grub2-efi-x64",
    "init",
    "iproute",
    "iproute2",
    "libc6",
    "login",
    "mount",
    "openssh-server",
    "passwd",
    "rpm",
    "setup",
    "shadow-utils",
    "shim-aa64",
    "shim-signed",
    "shim-x64",
    "sudo",
    "systemd",
    "systemd-sysv",
    "util-linux",
    "yum",
];

/// Problems with a simulated transaction that no approval can allow.
fn check_plan(
    sel: &PackageSelection,
    plan: &Plan,
    installed: &[Package],
    format: PackageFormat,
) -> anyhow::Result<()> {
    // Updates may drop old kernels (DNF keeps the last three); a request to
    // install or remove software must not.
    let guard_kernels = matches!(
        sel,
        PackageSelection::Install { .. } | PackageSelection::Remove { .. }
    );
    for c in plan
        .changes
        .iter()
        .filter(|c| c.action == ChangeAction::Remove)
    {
        let replaced = plan
            .changes
            .iter()
            .any(|o| o.name == c.name && o.action != ChangeAction::Remove);
        let kernel = match format {
            PackageFormat::Rpm => is_rpm_kernel_image(&c.name),
            PackageFormat::Deb => {
                c.name.starts_with("linux-image-") || is_deb_kernel_metapackage(&c.name)
            }
        };
        if (PROTECTED.contains(&c.name.as_str()) && !replaced) || (guard_kernels && kernel) {
            bail!(
                "the transaction would remove {}, which is protected because the host needs it to boot, be reached or be managed",
                c.name
            );
        }
    }
    if let PackageSelection::Install { names } = sel {
        for n in names {
            let planned = plan.changes.iter().any(|c| {
                c.action != ChangeAction::Remove
                    && (c.name == n.as_str()
                        || n.as_str() == format!("{}:{}", c.name, c.arch)
                        || n.as_str() == format!("{}.{}", c.name, c.arch))
            });
            if !planned && !is_installed(n.as_str(), installed) {
                bail!("no package named exactly {} would be installed", n.as_str());
            }
        }
    }
    Ok(())
}

async fn refresh_apt() -> anyhow::Result<String> {
    let out = exec::run_typed(
        "apt-get",
        &[Arg::Lit("-q"), Arg::Lit("update")],
        APT_ENV,
        Some(SIMULATE_TIMEOUT),
    )
    .await?;
    if out.status != 0 {
        bail!(
            "apt-get update exited with {}: {}",
            out.status,
            last_line(&out.stderr)
        );
    }
    Ok(out.stdout)
}

/// Commands that download current metadata. A plain `makecache` keeps a cache
/// that has not expired yet, and would hide a fix published since.
fn rpm_refresh_commands(pm: PackageManager) -> &'static [&'static [&'static str]] {
    match pm {
        PackageManager::Yum => &[&["-q", "clean", "expire-cache"], &["-q", "makecache"]],
        _ => &[&["-q", "--refresh", "makecache"]],
    }
}

async fn refresh_rpm(host: Host) -> anyhow::Result<String> {
    let mut log = String::new();
    for command in rpm_refresh_commands(host.pm) {
        let args: Vec<Arg> = command.iter().map(|a| Arg::Lit(a)).collect();
        let out = exec::run_typed(host.rpm_program(), &args, &[], Some(SIMULATE_TIMEOUT)).await?;
        if out.status != 0 {
            bail!(
                "refreshing repository metadata: {} exited with {}: {}",
                host.rpm_program(),
                out.status,
                last_line(&out.stderr)
            );
        }
        log.push_str(&out.stdout);
    }
    Ok(log)
}

async fn refresh(host: Host) -> anyhow::Result<String> {
    match host.pm {
        PackageManager::Apt => refresh_apt().await,
        PackageManager::Dnf | PackageManager::Yum => refresh_rpm(host).await,
    }
}

fn installed_index(
    installed: &[Package],
    format: PackageFormat,
) -> HashMap<(String, String), String> {
    installed
        .iter()
        .map(|p| ((p.name.clone(), p.arch.clone()), p.evr(format)))
        .collect()
}

/// Simulate the selection. Returns the plan and the simulation output.
pub async fn simulate(
    host: Host,
    sel: &PackageSelection,
    installed: &[Package],
) -> anyhow::Result<(Plan, String)> {
    // The plan must show what the repositories offer now.
    let log = refresh(host).await?;
    let Some(args) = selection_args(host, sel, installed).await? else {
        return Ok((Plan::new(vec![]), "Nothing selected to update.\n".into()));
    };
    let (plan, log) = simulate_args(host, &args, installed, log).await?;
    check_plan(sel, &plan, installed, host.format())?;
    Ok((plan, log))
}

async fn simulate_args(
    host: Host,
    args: &[Arg],
    installed: &[Package],
    mut log: String,
) -> anyhow::Result<(Plan, String)> {
    let index = installed_index(installed, host.format());
    match host.pm {
        PackageManager::Apt => {
            let mut full = vec![
                Arg::Lit("-s"),
                Arg::Lit("-q"),
                Arg::Lit("-o"),
                Arg::Lit("Debug::NoLocking=true"),
            ];
            full.extend_from_slice(args);
            let out = exec::run_typed("apt-get", &full, APT_ENV, Some(SIMULATE_TIMEOUT)).await?;
            log.push_str(&out.stdout);
            log.push_str(&out.stderr);
            if out.status != 0 {
                bail!(
                    "apt-get simulation exited with {}: {}",
                    out.status,
                    last_line(&out.stderr)
                );
            }
            Ok((Plan::new(parse_apt_transaction(&out.stdout, &index)), log))
        }
        PackageManager::Dnf | PackageManager::Yum => {
            let mut full = vec![Arg::Lit("--assumeno")];
            full.extend_from_slice(args);
            let out =
                exec::run_typed(host.rpm_program(), &full, &[], Some(SIMULATE_TIMEOUT)).await?;
            log.push_str(&out.stdout);
            log.push_str(&out.stderr);
            let changes = parse_dnf_transaction(&out.stdout, &index);
            let nothing =
                out.stdout.contains("Nothing to do") || out.stderr.contains("Nothing to do");
            // --assumeno makes DNF exit 1 after printing the transaction.
            if changes.is_empty() && !nothing && out.status != 0 {
                bail!(
                    "{} simulation exited with {}: {}",
                    host.rpm_program(),
                    out.status,
                    last_line(&out.stderr)
                );
            }
            Ok((Plan::new(changes), log))
        }
    }
}

/// Free bytes available on the filesystem holding `path`.
fn free_bytes(path: &str) -> Option<u64> {
    let st = rustix::fs::statvfs(path).ok()?;
    Some(st.f_bavail.saturating_mul(st.f_frsize))
}

/// Simulate, check, apply, and report what changed.
pub async fn apply(
    host: Host,
    sel: &PackageSelection,
    expected_plan: &str,
    allow_removals: bool,
    timeout: Duration,
) -> Outcome {
    for path in ["/", "/var"] {
        if let Some(free) = free_bytes(path)
            && free < MIN_FREE_BYTES
        {
            return Outcome::rejected(format!(
                "only {} MiB free on {path}; at least {} MiB required",
                free / 1024 / 1024,
                MIN_FREE_BYTES / 1024 / 1024
            ));
        }
    }
    let format = host.format();
    let before = match collect::installed_packages(format, timeout).await {
        Ok(p) => p,
        Err(e) => return Outcome::rejected(format!("reading installed packages: {e:#}")),
    };
    let mut log = String::new();
    if host.pm == PackageManager::Apt {
        match refresh_apt().await {
            Ok(o) => log.push_str(&o),
            Err(e) => return Outcome::rejected(format!("{e:#}")),
        }
    }
    let args = match selection_args(host, sel, &before).await {
        Ok(Some(a)) => a,
        Ok(None) => vec![],
        Err(e) => return Outcome::rejected(format!("{e:#}")),
    };
    let plan = if args.is_empty() {
        Plan::new(vec![])
    } else {
        match simulate_args(host, &args, &before, String::new()).await {
            Ok((p, sim_log)) => {
                log.push_str(&sim_log);
                p
            }
            Err(e) => return Outcome::rejected(format!("simulation before apply failed: {e:#}")),
        }
    };
    if plan.digest != expected_plan {
        return Outcome {
            outcome: Some(JobOutcome::PlanChanged),
            error: Some(
                "the transaction differs from the approved plan; review and approve the new plan"
                    .into(),
            ),
            plan: Some(plan),
            output: output_tail(&log),
            ..Default::default()
        };
    }
    if plan.removals() > 0 && !allow_removals {
        return Outcome {
            outcome: Some(JobOutcome::Rejected),
            error: Some(format!(
                "the transaction removes {} package(s) and removals were not approved",
                plan.removals()
            )),
            plan: Some(plan),
            output: output_tail(&log),
            ..Default::default()
        };
    }
    if let Err(e) = check_plan(sel, &plan, &before, format) {
        return Outcome {
            outcome: Some(JobOutcome::Rejected),
            error: Some(format!("{e:#}")),
            plan: Some(plan),
            output: output_tail(&log),
            ..Default::default()
        };
    }
    if plan.changes.is_empty() {
        return Outcome {
            outcome: Some(JobOutcome::Succeeded),
            exit_code: Some(0),
            plan: Some(plan),
            output: output_tail(&(log + "Nothing to do.\n")),
            ..Default::default()
        };
    }

    let run = match host.pm {
        PackageManager::Apt => {
            let mut full = vec![
                Arg::Lit("-y"),
                Arg::Lit("-q"),
                Arg::Lit("-o"),
                Arg::Lit("Dpkg::Options::=--force-confdef"),
                Arg::Lit("-o"),
                Arg::Lit("Dpkg::Options::=--force-confold"),
            ];
            full.extend(args);
            exec::run_typed("apt-get", &full, APT_ENV, None).await
        }
        PackageManager::Dnf | PackageManager::Yum => {
            let mut full = vec![Arg::Lit("-y")];
            full.extend(args);
            exec::run_typed(host.rpm_program(), &full, &[], None).await
        }
    };
    let (exit_code, err) = match run {
        Ok(o) => {
            log.push_str(&o.stdout);
            log.push_str(&o.stderr);
            let err = (o.status != 0).then(|| {
                format!(
                    "package manager exited with {}: {}",
                    o.status,
                    last_line(&o.stderr)
                )
            });
            (Some(o.status), err)
        }
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    // Record what changed even after a failure: a transaction can be partial.
    let transaction = match collect::installed_packages(format, timeout).await {
        Ok(after) => transaction_from_diff(format, &before, &after),
        Err(e) => {
            log.push_str(&format!(
                "\nreading installed packages after apply failed: {e:#}\n"
            ));
            vec![]
        }
    };
    Outcome {
        outcome: Some(if err.is_none() {
            JobOutcome::Succeeded
        } else {
            JobOutcome::Failed
        }),
        exit_code,
        plan: Some(plan),
        transaction,
        output: output_tail(&log),
        error: err,
        scan: None,
        restarts: vec![],
        health: vec![],
        steps: vec![],
    }
}

/// Refresh package-manager metadata.
pub async fn refresh_metadata(host: Host) -> Outcome {
    match refresh(host).await {
        Ok(out) => Outcome {
            outcome: Some(JobOutcome::Succeeded),
            exit_code: Some(0),
            output: output_tail(&out),
            ..Default::default()
        },
        Err(e) => Outcome {
            outcome: Some(JobOutcome::Failed),
            error: Some(format!("{e:#}")),
            ..Default::default()
        },
    }
}

/// Schedule a reboot `delay_secs` from now (rounded up to whole minutes, at
/// least one, so the result can be reported first).
pub async fn schedule_reboot(delay_secs: u32) -> Outcome {
    let minutes = delay_secs.div_ceil(60).clamp(1, 24 * 60);
    match exec::run_typed(
        "shutdown",
        &[
            Arg::Lit("-r"),
            Arg::PlusMinutes(minutes),
            Arg::Lit("Invoker Patch: authorized reboot"),
        ],
        &[],
        Some(Duration::from_secs(30)),
    )
    .await
    {
        Ok(o) if o.status == 0 => Outcome {
            outcome: Some(JobOutcome::Succeeded),
            exit_code: Some(0),
            output: output_tail(&format!(
                "Reboot scheduled in {minutes} minute(s).\n{}",
                o.stderr
            )),
            ..Default::default()
        },
        Ok(o) => Outcome {
            outcome: Some(JobOutcome::Failed),
            exit_code: Some(o.status),
            error: Some(format!("shutdown exited with {}", o.status)),
            output: output_tail(&o.stderr),
            ..Default::default()
        },
        Err(e) => Outcome {
            outcome: Some(JobOutcome::Failed),
            error: Some(format!("{e:#}")),
            ..Default::default()
        },
    }
}

// ---------------------------------------------------------------- parsing

/// The package database diff as changes.
pub fn transaction_from_diff(
    format: PackageFormat,
    before: &[Package],
    after: &[Package],
) -> Vec<PackageChange> {
    diff(format, before, after)
        .into_iter()
        .map(|c| match c {
            InventoryChange::Added { package } => PackageChange {
                action: ChangeAction::Install,
                to: Some(package.evr(format)),
                name: package.name,
                arch: package.arch,
                from: None,
            },
            InventoryChange::Removed { package } => PackageChange {
                action: ChangeAction::Remove,
                from: Some(package.evr(format)),
                name: package.name,
                arch: package.arch,
                to: None,
            },
            InventoryChange::Upgraded { from, to } => PackageChange {
                action: ChangeAction::Upgrade,
                from: Some(from.evr(format)),
                to: Some(to.evr(format)),
                name: to.name,
                arch: to.arch,
            },
            InventoryChange::Downgraded { from, to } => PackageChange {
                action: ChangeAction::Downgrade,
                from: Some(from.evr(format)),
                to: Some(to.evr(format)),
                name: to.name,
                arch: to.arch,
            },
            InventoryChange::Reinstalled { from, to } => PackageChange {
                action: ChangeAction::Reinstall,
                from: Some(from.evr(format)),
                to: Some(to.evr(format)),
                name: to.name,
                arch: to.arch,
            },
        })
        .collect()
}

/// `apt-get -s` lines: `Inst name [old] (new origins [arch])` and
/// `Remv name [old]`. A lower new version is a downgrade.
pub fn parse_apt_transaction(
    text: &str,
    installed: &HashMap<(String, String), String>,
) -> Vec<PackageChange> {
    let mut out = Vec::new();
    for u in updates::parse_apt_simulation(text) {
        let action = match &u.installed {
            None => ChangeAction::Install,
            Some(old) => match compare(PackageFormat::Deb, &u.version, old) {
                Ok(std::cmp::Ordering::Less) => ChangeAction::Downgrade,
                Ok(std::cmp::Ordering::Equal) => ChangeAction::Reinstall,
                _ => ChangeAction::Upgrade,
            },
        };
        out.push(PackageChange {
            action,
            name: u.name,
            arch: u.arch,
            from: u.installed,
            to: Some(u.version),
        });
    }
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Remv ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let old = parts
            .next()
            .and_then(|v| v.strip_prefix('['))
            .and_then(|v| v.strip_suffix(']'))
            .map(str::to_owned);
        // `Remv` lines carry no architecture: take it from the installed list.
        let (name, arch) = match name.split_once(':') {
            Some((n, a)) => (n.to_owned(), a.to_owned()),
            None => {
                let arch = installed
                    .keys()
                    .find(|(n, _)| n == name)
                    .map(|(_, a)| a.clone())
                    .unwrap_or_default();
                (name.to_owned(), arch)
            }
        };
        out.push(PackageChange {
            action: ChangeAction::Remove,
            from: old.or_else(|| installed.get(&(name.clone(), arch.clone())).cloned()),
            name,
            arch,
            to: None,
        });
    }
    out
}

fn section_action(header: &str) -> Option<ChangeAction> {
    let h = header.trim_end_matches(':').to_ascii_lowercase();
    if ["module", "group", "environment", "profile", "stream"]
        .iter()
        .any(|w| h.contains(w))
    {
        return None;
    }
    if h.starts_with("installing") {
        Some(ChangeAction::Install)
    } else if h.starts_with("upgrading") || h.starts_with("upgrade") {
        Some(ChangeAction::Upgrade)
    } else if h.starts_with("downgrading") {
        Some(ChangeAction::Downgrade)
    } else if h.starts_with("reinstalling") {
        Some(ChangeAction::Reinstall)
    } else if h.starts_with("removing") || h.starts_with("erasing") {
        Some(ChangeAction::Remove)
    } else {
        None
    }
}

/// The transaction table that DNF 4 and DNF 5 print before asking for
/// confirmation. Section headers start in column 0 and end with `:`;
/// package rows are indented: `name arch version repository size`. DNF 4
/// moves long names onto a line of their own; DNF 5 adds `replacing` lines.
pub fn parse_dnf_transaction(
    text: &str,
    installed: &HashMap<(String, String), String>,
) -> Vec<PackageChange> {
    let mut out = Vec::new();
    let mut section: Option<ChangeAction> = None;
    let mut in_table = false;
    let mut pending_name: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("Transaction Summary") || line.starts_with("Transaction summary") {
            break;
        }
        if !line.starts_with(char::is_whitespace) {
            pending_name = None;
            if line.trim_end().ends_with(':') {
                section = section_action(line.trim());
                in_table = true;
            } else if in_table && !line.starts_with('=') && !line.starts_with("Package") {
                section = None;
            }
            continue;
        }
        let Some(action) = section else { continue };
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&"replacing") {
            continue;
        }
        let (name, arch, version) = match (pending_name.take(), tokens.as_slice()) {
            (Some(n), [arch, version, ..]) => (n, *arch, *version),
            (None, [name]) => {
                pending_name = Some((*name).to_owned());
                continue;
            }
            (None, [name, arch, version, _repo, ..]) => ((*name).to_owned(), *arch, *version),
            _ => continue,
        };
        let key = (name.clone(), arch.to_owned());
        let from = installed.get(&key).cloned();
        let (from, to) = match action {
            ChangeAction::Remove => (Some(version.to_owned()), None),
            ChangeAction::Install => (None, Some(version.to_owned())),
            _ => (from, Some(version.to_owned())),
        };
        out.push(PackageChange {
            action,
            name,
            arch: arch.to_owned(),
            from,
            to,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idx(items: &[(&str, &str, &str)]) -> HashMap<(String, String), String> {
        items
            .iter()
            .map(|(n, a, v)| (((*n).to_owned(), (*a).to_owned()), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn metadata_refresh_ignores_an_unexpired_cache() {
        let dnf = rpm_refresh_commands(PackageManager::Dnf);
        assert_eq!(dnf, [["-q", "--refresh", "makecache"]]);
        // yum 3 has no --refresh.
        let yum = rpm_refresh_commands(PackageManager::Yum);
        assert_eq!(yum[0], ["-q", "clean", "expire-cache"]);
        assert_eq!(yum[1], ["-q", "makecache"]);
    }

    #[test]
    fn dnf4_transaction_table() {
        let text = "\
Last metadata expiration check: 0:01:02 ago on Mon Dec 21 06:00:00 2026.
Dependencies resolved.
================================================================================
 Package                     Arch    Version                Repository     Size
================================================================================
Installing:
 kernel-core                 x86_64  5.14.0-503.15.1.el9_5  baseos         17 M
Upgrading:
 openssl                     x86_64  1:3.0.7-28.el9_4       baseos        1.2 M
 python3-some-really-long-package-name-that-wraps
                             noarch  1.2-3.el9              appstream      10 k
Installing dependencies:
 libfoo                      x86_64  2.0-1.el9              appstream      50 k
Removing:
 kernel-core                 x86_64  5.14.0-362.8.1.el9_3   @baseos        60 M
Installing weak dependencies:
 bar                         noarch  1-1.el9                appstream      5 k
Enabling module streams:
 nodejs                              18

Transaction Summary
================================================================================
Install  3 Packages
Upgrade  2 Packages

Total download size: 22 M
Operation aborted.
";
        let installed = idx(&[
            ("openssl", "x86_64", "1:3.0.7-27.el9"),
            (
                "python3-some-really-long-package-name-that-wraps",
                "noarch",
                "1.2-2.el9",
            ),
        ]);
        let c = parse_dnf_transaction(text, &installed);
        let summary: Vec<(ChangeAction, &str, Option<&str>, Option<&str>)> = c
            .iter()
            .map(|c| {
                (
                    c.action,
                    c.name.as_str(),
                    c.from.as_deref(),
                    c.to.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    ChangeAction::Install,
                    "kernel-core",
                    None,
                    Some("5.14.0-503.15.1.el9_5")
                ),
                (
                    ChangeAction::Upgrade,
                    "openssl",
                    Some("1:3.0.7-27.el9"),
                    Some("1:3.0.7-28.el9_4")
                ),
                (
                    ChangeAction::Upgrade,
                    "python3-some-really-long-package-name-that-wraps",
                    Some("1.2-2.el9"),
                    Some("1.2-3.el9")
                ),
                (ChangeAction::Install, "libfoo", None, Some("2.0-1.el9")),
                (
                    ChangeAction::Remove,
                    "kernel-core",
                    Some("5.14.0-362.8.1.el9_3"),
                    None
                ),
                (ChangeAction::Install, "bar", None, Some("1-1.el9")),
            ]
        );
    }

    #[test]
    fn dnf5_transaction_table() {
        let text = "\
Updating and loading repositories:
Repositories loaded.
Package                     Arch   Version                 Repository      Size
Upgrading:
 openssl-libs               x86_64 1:3.2.2-6.el10_0.1      baseos       5.9 MiB
   replacing openssl-libs   x86_64 1:3.2.2-6.el10          <unknown>    5.9 MiB
Installing dependencies:
 libbar                     x86_64 1.0-1.el10              appstream   10.0 KiB
Removing dependent packages:
 oldthing                   noarch 0.1-1.el10              <unknown>    1.0 KiB

Transaction Summary:
 Installing:         1 package
 Upgrading:          1 package
 Replacing:          1 package
Total size of inbound packages is 2 MiB. Need to download 2 MiB.
Operation aborted by the user.
";
        let installed = idx(&[("openssl-libs", "x86_64", "1:3.2.2-6.el10")]);
        let c = parse_dnf_transaction(text, &installed);
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!(c[0].action, ChangeAction::Upgrade);
        assert_eq!(c[0].from.as_deref(), Some("1:3.2.2-6.el10"));
        assert_eq!(c[1].action, ChangeAction::Install);
        assert_eq!(c[2].action, ChangeAction::Remove);
        assert_eq!(c[2].name, "oldthing");
    }

    fn pkg(name: &str, arch: &str) -> Package {
        serde_json::from_value(serde_json::json!({
            "name": name, "arch": arch, "epoch": 0, "version": "1", "release": "1",
        }))
        .expect("package")
    }

    fn change(action: ChangeAction, name: &str) -> PackageChange {
        PackageChange {
            action,
            name: name.into(),
            arch: "amd64".into(),
            from: None,
            to: (action != ChangeAction::Remove).then(|| "2".into()),
        }
    }

    fn names(n: &[&str]) -> Vec<PackageName> {
        n.iter()
            .map(|s| PackageName::try_from((*s).to_owned()).expect("name"))
            .collect()
    }

    #[test]
    fn kernel_selection_picks_what_brings_the_next_kernel() {
        let deb: Vec<Package> = [
            "linux-image-generic",
            "linux-generic-hwe-24.04",
            "linux-image-6.8.0-51-generic",
            "linux-libc-dev",
            "linux-base",
            "linux-firmware",
            "linux-image-cloud-amd64",
        ]
        .iter()
        .map(|n| pkg(n, "amd64"))
        .collect();
        assert_eq!(
            installed_kernels(PackageFormat::Deb, &deb),
            names(&[
                "linux-generic-hwe-24.04",
                "linux-image-cloud-amd64",
                "linux-image-generic"
            ])
        );
        let rpm: Vec<Package> = [
            "kernel",
            "kernel-core",
            "kernel-core",
            "kernel-srpm-macros",
            "bash",
        ]
        .iter()
        .map(|n| pkg(n, "x86_64"))
        .collect();
        assert_eq!(
            installed_kernels(PackageFormat::Rpm, &rpm),
            names(&["kernel", "kernel-core"])
        );
        let arm = [pkg("kernel-64k-core", "aarch64")];
        assert_eq!(
            installed_kernels(PackageFormat::Rpm, &arm),
            names(&["kernel-64k-core"])
        );
    }

    #[test]
    fn every_rpm_kernel_flavour_is_protected() {
        let sel = PackageSelection::Remove {
            names: names(&["telnet"]),
        };
        let check = |p: &str| {
            check_plan(
                &sel,
                &Plan::new(vec![change(ChangeAction::Remove, p)]),
                &[],
                PackageFormat::Rpm,
            )
        };
        for p in [
            "kernel",
            "kernel-core",
            "kernel-64k-core",
            "kernel-rt-core",
            "kernel-uek",
            "kernel-uek-core",
            "grub2-efi-aa64",
            "shim-aa64",
        ] {
            check(p).expect_err(p);
        }
        for p in ["kernel-headers", "kernel-tools", "kernel-64k-devel"] {
            check(p).expect(p);
        }
    }

    #[test]
    fn protected_packages_and_kernels_cannot_be_removed() {
        let remove = PackageSelection::Remove {
            names: names(&["telnet"]),
        };
        let check = |sel: &PackageSelection, changes: Vec<PackageChange>| {
            check_plan(sel, &Plan::new(changes), &[], PackageFormat::Deb)
        };
        use ChangeAction::*;
        check(&remove, vec![change(Remove, "telnet")]).expect("ordinary package");
        for p in ["systemd", "openssh-server", "linux-image-6.8.0-51-generic"] {
            // Pulled in as a dependent of what was asked for.
            let e = check(&remove, vec![change(Remove, "telnet"), change(Remove, p)])
                .expect_err("protected");
            assert!(e.to_string().contains(p), "{e}");
        }
        // Updates may clean up old kernels, but never lose the init system.
        let all = PackageSelection::All;
        check(&all, vec![change(Remove, "linux-image-6.8.0-31-generic")]).expect("old kernel");
        check(&all, vec![change(Remove, "systemd")]).expect_err("protected");
    }

    #[test]
    fn install_must_match_the_exact_name() {
        let sel = PackageSelection::Install {
            names: names(&["htop"]),
        };
        let check = |changes: Vec<PackageChange>, installed: &[Package]| {
            check_plan(&sel, &Plan::new(changes), installed, PackageFormat::Deb)
        };
        check(vec![change(ChangeAction::Install, "htop")], &[]).expect("installed by the plan");
        check(vec![], &[pkg("htop", "amd64")]).expect("already there");
        check(vec![change(ChangeAction::Install, "htop-dev")], &[]).expect_err("other package");
        assert!(is_installed("htop:amd64", &[pkg("htop", "amd64")]));
        assert!(!is_installed("htop:i386", &[pkg("htop", "amd64")]));
    }

    #[tokio::test]
    async fn removal_refuses_names_that_are_not_installed() {
        let host = Host {
            pm: PackageManager::Apt,
        };
        let sel = PackageSelection::Remove {
            names: names(&["lib."]),
        };
        let e = selection_args(host, &sel, &[pkg("libc6", "amd64")])
            .await
            .expect_err("would be a regular expression to APT");
        assert!(e.to_string().contains("not installed"), "{e}");
    }

    #[test]
    fn dnf_nothing_to_do_is_empty() {
        let text = "Dependencies resolved.\nNothing to do.\nComplete!\n";
        assert!(parse_dnf_transaction(text, &HashMap::new()).is_empty());
    }

    #[test]
    fn apt_transaction_with_install_removal_and_downgrade() {
        let text = "\
Reading package lists...
Building dependency tree...
The following packages will be upgraded:
  openssl
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-50-generic (6.8.0-50.51 Ubuntu:24.04/noble-security [amd64])
Inst foo [2.0-1] (1.9-1 Ubuntu:24.04/noble [amd64])
Remv oldpkg [1.0-1]
Remv libx:i386 [2.0]
Conf openssl (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
";
        let installed = idx(&[
            ("oldpkg", "amd64", "1.0-1"),
            ("openssl", "amd64", "3.0.13-0ubuntu3.4"),
        ]);
        let c = parse_apt_transaction(text, &installed);
        let summary: Vec<(ChangeAction, &str, &str)> = c
            .iter()
            .map(|c| (c.action, c.name.as_str(), c.arch.as_str()))
            .collect();
        assert_eq!(
            summary,
            vec![
                (ChangeAction::Upgrade, "openssl", "amd64"),
                (
                    ChangeAction::Install,
                    "linux-image-6.8.0-50-generic",
                    "amd64"
                ),
                (ChangeAction::Downgrade, "foo", "amd64"),
                (ChangeAction::Remove, "oldpkg", "amd64"),
                (ChangeAction::Remove, "libx", "i386"),
            ]
        );
        assert_eq!(Plan::new(c).removals(), 2);
    }

    #[test]
    fn database_diff_becomes_the_transaction() {
        let p = |name: &str, v: &str, r: &str| Package {
            name: name.into(),
            epoch: None,
            version: v.into(),
            release: r.into(),
            arch: "x86_64".into(),
            repository: None,
            installed_at: None,
            source_name: None,
            source_version: None,
            module: None,
        };
        let before = [p("bash", "5.1", "1.el9"), p("gone", "1", "1")];
        let after = [p("bash", "5.1", "2.el9"), p("new", "1", "1")];
        let mut t = transaction_from_diff(PackageFormat::Rpm, &before, &after);
        t.sort();
        let actions: Vec<_> = t.iter().map(|c| (c.action, c.name.as_str())).collect();
        assert_eq!(
            actions,
            vec![
                (ChangeAction::Install, "new"),
                (ChangeAction::Upgrade, "bash"),
                (ChangeAction::Remove, "gone"),
            ]
        );
    }
}
