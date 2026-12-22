//! Available-update detection.
//!
//! Only cached repository metadata is read. The agent never refreshes
//! metadata or changes package state here: DNF runs with `-C`
//! (cache only) and APT runs `apt-get -s` (simulation, no locking). The
//! operating system's own timers (`dnf-makecache.timer`, `apt-daily.timer`)
//! keep metadata fresh, and its age is reported so stale data is visible.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use invoker_agent_protocol::{AdvisoryRef, AvailableUpdate, PackageManager, UpdateStatus};
use invoker_package_inventory::{Package, PackageFormat};

use crate::exec;

pub struct Detected {
    pub updates: Vec<AvailableUpdate>,
    pub status: UpdateStatus,
}

pub async fn detect(pm: PackageManager, installed: &[Package], timeout: Duration) -> Detected {
    match pm {
        PackageManager::Apt => apt(installed, timeout).await,
        PackageManager::Dnf | PackageManager::Yum => dnf(pm, installed, timeout).await,
    }
}

fn status(state: &str, refreshed: Option<i64>, error: Option<String>) -> UpdateStatus {
    UpdateStatus {
        state: state.into(),
        metadata_refreshed_at: refreshed,
        error: error.map(|e| e.chars().filter(|c| !c.is_control()).take(1000).collect()),
    }
}

fn installed_map(installed: &[Package], format: PackageFormat) -> HashMap<(&str, &str), String> {
    let mut m: HashMap<(&str, &str), &Package> = HashMap::new();
    for p in installed {
        m.entry((p.name.as_str(), p.arch.as_str()))
            .and_modify(|cur| {
                if p.compare_version(cur, format).is_gt() {
                    *cur = p;
                }
            })
            .or_insert(p);
    }
    m.into_iter().map(|(k, p)| (k, p.evr(format))).collect()
}

// ---------------------------------------------------------------- APT

async fn apt(installed: &[Package], timeout: Duration) -> Detected {
    let refreshed = newest_mtime(
        Path::new("/var/lib/apt/lists"),
        &|n| n.ends_with("Release"),
        1,
    );
    if refreshed.is_none() {
        return Detected {
            updates: vec![],
            status: status(
                "unavailable",
                None,
                Some("no APT metadata in /var/lib/apt/lists; run apt-get update".into()),
            ),
        };
    }
    let out = exec::run(
        "apt-get",
        &[
            "-s",
            "-q",
            "-o",
            "Debug::NoLocking=true",
            "-o",
            "APT::Get::Show-User-Simulation-Note=false",
            "dist-upgrade",
        ],
        timeout,
    )
    .await;
    match out {
        Ok(o) if o.status == 0 => {
            let mut updates = parse_apt_simulation(&o.stdout);
            let inst = installed_map(installed, PackageFormat::Deb);
            for u in &mut updates {
                if u.installed.is_none() {
                    u.installed = inst.get(&(u.name.as_str(), u.arch.as_str())).cloned();
                }
            }
            Detected {
                updates,
                status: status("ok", refreshed, None),
            }
        }
        Ok(o) => Detected {
            updates: vec![],
            status: status(
                "error",
                refreshed,
                Some(format!("apt-get -s exited with {}", o.status)),
            ),
        },
        Err(e) => Detected {
            updates: vec![],
            status: status("error", refreshed, Some(format!("{e:#}"))),
        },
    }
}

/// Parse `apt-get -s dist-upgrade` output:
/// `Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])`
pub fn parse_apt_simulation(text: &str) -> Vec<AvailableUpdate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Inst ") else {
            continue;
        };
        let Some((name, rest)) = rest.split_once(' ') else {
            continue;
        };
        let (installed, rest) = match rest.strip_prefix('[') {
            Some(r) => match r.split_once(']') {
                Some((old, r)) => (Some(old.to_owned()), r.trim_start()),
                None => continue,
            },
            None => (None, rest),
        };
        let Some(inner) = rest
            .strip_prefix('(')
            .and_then(|r| r.rsplit_once(')'))
            .map(|(i, _)| i)
        else {
            continue;
        };
        let (body, arch) = match inner.rsplit_once(" [") {
            Some((b, a)) => (b, a.trim_end_matches(']')),
            None => (inner, ""),
        };
        let Some((version, origins)) = body.split_once(' ') else {
            continue;
        };
        let origins: Vec<&str> = origins
            .split(", ")
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .collect();
        let security = origins.iter().any(|o| {
            let l = o.to_ascii_lowercase();
            l.ends_with("-security") || l.contains("-security:") || l.starts_with("debian-security")
        });
        out.push(AvailableUpdate {
            name: name.to_owned(),
            arch: arch.to_owned(),
            version: version.to_owned(),
            installed,
            repository: origins.first().map(|s| (*s).to_owned()),
            security,
            advisories: vec![],
        });
    }
    out
}

// ---------------------------------------------------------------- DNF

/// Logs and the transaction history of read-only queries go to the agent's
/// private /tmp. DNF writes to its history database even when it only looks
/// for updates, and the agent service may not change `/var/lib/dnf`.
pub const DNF_PRIVATE_LOG: &str = "--setopt=logdir=/tmp";
pub const DNF_PRIVATE_STATE: &str = "--setopt=persistdir=/tmp";

async fn dnf(pm: PackageManager, installed: &[Package], timeout: Duration) -> Detected {
    let prog: &'static str = if pm == PackageManager::Yum {
        "yum"
    } else {
        "dnf"
    };
    let refreshed = ["/var/cache/dnf", "/var/cache/libdnf5", "/var/cache/yum"]
        .iter()
        .filter_map(|d| newest_mtime(Path::new(d), &|n| n == "repomd.xml", 4))
        .max();
    if refreshed.is_none() {
        return Detected {
            updates: vec![],
            status: status(
                "unavailable",
                None,
                Some("no DNF metadata cache; run dnf makecache".into()),
            ),
        };
    }
    let base = ["-q", "-C", DNF_PRIVATE_LOG, DNF_PRIVATE_STATE];
    let check = exec::run(
        prog,
        &[base[0], base[1], base[2], base[3], "check-update"],
        timeout,
    )
    .await;
    let mut updates = match check {
        // 100 = updates available, 0 = none.
        Ok(o) if o.status == 100 || o.status == 0 => parse_dnf_check_update(&o.stdout),
        Ok(o) => {
            return Detected {
                updates: vec![],
                status: status(
                    "error",
                    refreshed,
                    Some(format!("{prog} check-update {}", o.failure())),
                ),
            };
        }
        Err(e) => {
            return Detected {
                updates: vec![],
                status: status("error", refreshed, Some(format!("{e:#}"))),
            };
        }
    };
    let inst = installed_map(installed, PackageFormat::Rpm);
    for u in &mut updates {
        u.installed = inst.get(&(u.name.as_str(), u.arch.as_str())).cloned();
    }
    let mut note = None;
    if !updates.is_empty() {
        match exec::run(
            prog,
            &[
                base[0],
                base[1],
                base[2],
                base[3],
                "updateinfo",
                "list",
                "--updates",
            ],
            timeout,
        )
        .await
        {
            Ok(o) if o.status == 0 => {
                apply_updateinfo(&mut updates, &parse_dnf_updateinfo(&o.stdout))
            }
            Ok(o) => {
                note = Some(format!(
                    "{prog} updateinfo {}; security classification unavailable",
                    o.failure()
                ))
            }
            Err(e) => note = Some(format!("updateinfo: {e:#}")),
        }
    }
    Detected {
        updates,
        status: status("ok", refreshed, note),
    }
}

/// Parse `dnf check-update` (DNF 4 and 5): `name.arch  [epoch:]version-release  repo`.
/// DNF 4 wraps long package names onto their own line.
pub fn parse_dnf_check_update(text: &str) -> Vec<AvailableUpdate> {
    let mut out = Vec::new();
    let mut pending: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Obsoleting") || line.starts_with("Security:") {
            if line.starts_with("Obsoleting") {
                break;
            }
            continue;
        }
        let joined = match pending.take() {
            Some(p) => format!("{p} {line}"),
            None => line.to_owned(),
        };
        let tokens: Vec<&str> = joined.split_whitespace().collect();
        match tokens.len() {
            1 => {
                pending = Some(joined);
                continue;
            }
            3 => {}
            _ => continue,
        }
        let Some((name, arch)) = tokens[0].rsplit_once('.') else {
            continue;
        };
        if name.is_empty() || arch.is_empty() || !tokens[1].contains('-') {
            continue;
        }
        out.push(AvailableUpdate {
            name: name.to_owned(),
            arch: arch.to_owned(),
            version: tokens[1].to_owned(),
            installed: None,
            repository: Some(tokens[2].to_owned()),
            security: false,
            advisories: vec![],
        });
    }
    out
}

/// One row of `dnf updateinfo list --updates`, keyed by (name, arch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateinfoRow {
    pub name: String,
    pub arch: String,
    pub advisory: AdvisoryRef,
}

/// Parse `dnf updateinfo list` output from DNF 4
/// (`RLSA-2024:1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64`) and DNF 5
/// (`RLSA-2024:1234 security Important openssl-1:3.0.7-27.el9.x86_64 2024-03-01 ...`).
pub fn parse_dnf_updateinfo(text: &str) -> Vec<UpdateinfoRow> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 || tokens[0].eq_ignore_ascii_case("name") {
            continue;
        }
        let Some((nevra_idx, (name, arch))) = tokens
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(i, t)| split_nevra(t).map(|v| (i, v)))
        else {
            continue;
        };
        let mut kind = "unknown";
        let mut severity = None;
        for t in &tokens[1..nevra_idx] {
            let l = t.to_ascii_lowercase();
            if l.contains("sec") {
                kind = "security";
            } else if l == "bugfix" {
                kind = "bugfix";
            } else if l == "enhancement" || l == "newpackage" {
                kind = "enhancement";
            }
            for part in l.split('/') {
                if matches!(part, "critical" | "important" | "moderate" | "low") {
                    severity = Some(part.to_owned());
                }
            }
        }
        out.push(UpdateinfoRow {
            name: name.to_owned(),
            arch: arch.to_owned(),
            advisory: AdvisoryRef {
                id: tokens[0].to_owned(),
                kind: kind.into(),
                severity,
            },
        });
    }
    out
}

/// `openssl-1:3.0.7-27.el9.x86_64` → (`openssl`, `x86_64`).
fn split_nevra(t: &str) -> Option<(&str, &str)> {
    let (nvr, arch) = t.rsplit_once('.')?;
    if !matches!(
        arch,
        "x86_64" | "noarch" | "aarch64" | "i686" | "ppc64le" | "s390x" | "src"
    ) {
        return None;
    }
    let mut parts = nvr.rsplitn(3, '-');
    let (_release, _version, name) = (parts.next()?, parts.next()?, parts.next()?);
    (!name.is_empty()).then_some((name, arch))
}

fn apply_updateinfo(updates: &mut [AvailableUpdate], rows: &[UpdateinfoRow]) {
    let mut by_key: HashMap<(&str, &str), Vec<&AdvisoryRef>> = HashMap::new();
    for r in rows {
        by_key
            .entry((r.name.as_str(), r.arch.as_str()))
            .or_default()
            .push(&r.advisory);
    }
    for u in updates {
        if let Some(advs) = by_key.get(&(u.name.as_str(), u.arch.as_str())) {
            for a in advs {
                if !u.advisories.iter().any(|x| x.id == a.id) {
                    u.advisories.push((*a).clone());
                }
            }
            u.advisories
                .truncate(invoker_agent_protocol::MAX_ADVISORIES_PER_UPDATE);
            u.security = u.advisories.iter().any(|a| a.kind == "security");
        }
    }
}

/// Newest modification time (Unix seconds) of files under `dir` whose name
/// matches, searching at most `depth` directory levels.
fn newest_mtime(dir: &Path, matches: &dyn Fn(&str) -> bool, depth: u32) -> Option<i64> {
    let mut best = None;
    let rd = std::fs::read_dir(dir).ok()?;
    for e in rd.filter_map(Result::ok) {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() && depth > 0 {
            if let Some(t) = newest_mtime(&e.path(), matches, depth - 1) {
                best = best.max(Some(t));
            }
        } else if ft.is_file() && e.file_name().to_str().is_some_and(matches) {
            let t = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            best = best.max(t);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_simulation() {
        let text = "NOTE: This is only a simulation!\n\
Reading package lists...\n\
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
Inst tzdata [2024a-3ubuntu1.1] (2025b-0ubuntu0.24.04 Ubuntu:24.04/noble-updates [all]) []\n\
Inst linux-image-6.8.0-60-generic (6.8.0-60.63 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
Inst openssl [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])\n\
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])\n\
Remv oldpkg [1.0]\n";
        let u = parse_apt_simulation(text);
        assert_eq!(u.len(), 4);
        assert_eq!(u[0].name, "libssl3t64");
        assert_eq!(u[0].installed.as_deref(), Some("3.0.13-0ubuntu3.4"));
        assert_eq!(u[0].version, "3.0.13-0ubuntu3.5");
        assert_eq!(u[0].arch, "amd64");
        assert_eq!(
            u[0].repository.as_deref(),
            Some("Ubuntu:24.04/noble-updates")
        );
        assert!(u[0].security);
        assert!(!u[1].security);
        assert_eq!(u[1].arch, "all");
        assert_eq!(u[2].installed, None);
        assert!(u[2].security);
        assert!(u[3].security);
    }

    #[test]
    fn dnf_check_update_with_wrapping_and_obsoletes() {
        let text = "\n\
bash.x86_64                         5.1.8-10.el9                     baseos\n\
openssl-libs.x86_64                 1:3.0.7-28.el9_4                 baseos\n\
python3-very-long-package-name-that-wraps.noarch\n\
                                    1.2.3-4.el9                      appstream\n\
Security: kernel-core-5.14.0-427.el9.x86_64 is an installed security update\n\
Obsoleting Packages\n\
grub2-tools.x86_64                  1:2.06-80.el9                    baseos\n";
        let u = parse_dnf_check_update(text);
        assert_eq!(u.len(), 3);
        assert_eq!(
            (u[1].name.as_str(), u[1].version.as_str()),
            ("openssl-libs", "1:3.0.7-28.el9_4")
        );
        assert_eq!(u[2].name, "python3-very-long-package-name-that-wraps");
        assert_eq!(u[2].repository.as_deref(), Some("appstream"));
    }

    #[test]
    fn dnf4_and_dnf5_updateinfo() {
        let dnf4 = "RLSA-2024:1234 Important/Sec. openssl-libs-1:3.0.7-28.el9_4.x86_64\n\
RLBA-2024:2000 bugfix         bash-5.1.8-10.el9.x86_64\n\
RLSA-2024:1300 Moderate/Sec.  bash-5.1.8-10.el9.x86_64\n";
        let rows = parse_dnf_updateinfo(dnf4);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "openssl-libs");
        assert_eq!(rows[0].advisory.kind, "security");
        assert_eq!(rows[0].advisory.severity.as_deref(), Some("important"));
        assert_eq!(rows[1].advisory.kind, "bugfix");

        let dnf5 = "Name           Type     Severity  Package                                Issued\n\
ALSA-2025:0001 security Critical  kernel-core-6.12.0-55.el10.x86_64      2025-01-02 00:00:00\n\
ALBA-2025:0002 bugfix   None      tzdata-2025a-1.el10.noarch             2025-01-03 00:00:00\n";
        let rows = parse_dnf_updateinfo(dnf5);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "kernel-core");
        assert_eq!(rows[0].advisory.severity.as_deref(), Some("critical"));
        assert_eq!(rows[1].advisory.kind, "bugfix");
        assert_eq!(rows[1].advisory.severity, None);

        let mut updates = parse_dnf_check_update(
            "bash.x86_64 5.1.8-10.el9 baseos\nopenssl-libs.x86_64 1:3.0.7-28.el9_4 baseos\nzlib.x86_64 1.2.11-41.el9 baseos\n",
        );
        apply_updateinfo(&mut updates, &parse_dnf_updateinfo(dnf4));
        assert!(
            updates[0].security,
            "bash has a security advisory as well as a bugfix"
        );
        assert_eq!(updates[0].advisories.len(), 2);
        assert!(updates[1].security);
        assert!(!updates[2].security && updates[2].advisories.is_empty());
    }

    #[test]
    fn nevra_split() {
        assert_eq!(
            split_nevra("openssl-libs-1:3.0.7-28.el9_4.x86_64"),
            Some(("openssl-libs", "x86_64"))
        );
        assert_eq!(split_nevra("2025-01-02"), None);
        assert_eq!(split_nevra("Important/Sec."), None);
    }
}
