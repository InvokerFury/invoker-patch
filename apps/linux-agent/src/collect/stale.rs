//! Services that still run code from files an update has replaced.
//!
//! The kernel marks a mapped file that is no longer on disk as `(deleted)` in
//! `/proc/<pid>/maps`. A service with such a mapping keeps running the old,
//! possibly vulnerable code until it is restarted.
//!
//! Reading the maps of other root processes needs `CAP_SYS_PTRACE`, which
//! would also allow changing them. The long-running, networked agent service
//! does not get it: the scan runs in a short-lived transient unit without
//! network access and input.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use invoker_agent_protocol::{MAX_OUTDATED_FILES, Service, ServiceState};

use crate::exec;

/// Unit name without `.service` to the replaced files it still uses.
pub type Outdated = BTreeMap<String, BTreeSet<String>>;

const FILE_CHARS: usize = 512;
const CAP_SYS_PTRACE: u32 = 19;

/// The unit writes its result here. It is not read through a pipe: with
/// SELinux enforcing, systemd may refuse the agent's file handles and then
/// closes the connection.
const RESULT: &str = "/var/lib/invoker-agent/outdated-services.json";

const TRANSIENT_UNIT: &[&str] = &[
    "--quiet",
    "--wait",
    "--collect",
    "--description=Invoker Patch: find services that need a restart",
    "--property=CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
    "--property=NoNewPrivileges=yes",
    "--property=PrivateNetwork=yes",
    "--property=PrivateTmp=yes",
    "--property=PrivateDevices=yes",
    "--property=ProtectSystem=strict",
    "--property=ReadWritePaths=/var/lib/invoker-agent",
    "--property=ProtectHome=yes",
    "--property=ProtectKernelModules=yes",
    "--property=MemoryDenyWriteExecute=yes",
    "--property=SystemCallArchitectures=native",
    "--property=SystemCallFilter=~@debug process_vm_writev",
    "--property=MemoryMax=64M",
    "--property=Nice=10",
    "--property=RuntimeMaxSec=60",
    "/usr/local/bin/invoker-agent",
    "stale-services",
    "--out",
    RESULT,
];

/// Fill in `outdated_files` of the running services. Left at `None` when the
/// check is not possible on this host.
pub async fn mark(services: &mut [Service], timeout: Duration) {
    let found = match check(timeout).await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "checking services for replaced files failed");
            return;
        }
    };
    apply(services, found);
}

fn apply(services: &mut [Service], mut found: Outdated) {
    for s in services
        .iter_mut()
        .filter(|s| s.state == ServiceState::Running)
    {
        let files = found.remove(&s.name).unwrap_or_default();
        s.outdated_files = Some(files.into_iter().take(MAX_OUTDATED_FILES).collect());
    }
}

/// Names of the services that need a restart.
pub fn names(services: &[Service]) -> BTreeSet<String> {
    services
        .iter()
        .filter(|s| s.outdated_files.as_ref().is_some_and(|f| !f.is_empty()))
        .map(|s| s.name.clone())
        .collect()
}

/// The services of this host that use replaced files, looked up now.
pub async fn check(timeout: Duration) -> anyhow::Result<Outdated> {
    if can_read_all() {
        return scan(Path::new("/proc"));
    }
    // Never take the result of an earlier check for this one.
    match std::fs::remove_file(RESULT) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            return Err(e).context("removing the old result");
        }
        _ => {}
    }
    let out = exec::run("systemd-run", TRANSIENT_UNIT, timeout).await?;
    if out.status != 0 {
        bail!("the check {}", out.failure());
    }
    let result = std::fs::read(RESULT).context("reading the result of the check")?;
    let _ = std::fs::remove_file(RESULT);
    serde_json::from_slice(&result).context("reading the result of the check")
}

/// Whether this process may read the maps of any other process.
fn can_read_all() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_SYS_PTRACE) != 0)
}

/// Look at every process of a system service. Fails rather than reporting an
/// incomplete result as "nothing to restart".
pub fn scan(proc_dir: &Path) -> anyhow::Result<Outdated> {
    // Inside a container with its own systemd, cgroup paths may start with
    // the path of the container.
    let init = std::fs::read_to_string(proc_dir.join("1/cgroup")).context("reading /proc/1")?;
    let init = systemd_cgroup(&init).unwrap_or_default().to_owned();
    let prefix = init.strip_suffix("/init.scope").unwrap_or("");
    let root = file_id(&proc_dir.join("1/root")).context("reading /proc/1/root")?;

    let mut found = Outdated::new();
    for entry in std::fs::read_dir(proc_dir)? {
        let dir = entry?.path();
        let is_pid = dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
        if !is_pid {
            continue;
        }
        match process(&dir, prefix, root) {
            Ok(Some((unit, files))) => found.entry(unit).or_default().extend(files),
            Ok(None) => {}
            // The process ended while it was being read.
            Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(ESRCH) => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
        }
    }
    Ok(found)
}

const ESRCH: i32 = 3;

type FileId = (u64, u64);

fn file_id(p: &Path) -> std::io::Result<FileId> {
    std::fs::metadata(p).map(|m| (m.dev(), m.ino()))
}

fn process(
    dir: &Path,
    prefix: &str,
    root: FileId,
) -> std::io::Result<Option<(String, BTreeSet<String>)>> {
    let cgroup = std::fs::read_to_string(dir.join("cgroup"))?;
    let Some(unit) = systemd_cgroup(&cgroup).and_then(|p| service_of(p, prefix)) else {
        return Ok(None);
    };
    // Containers and chroots have their own files; updating the host does not
    // change them.
    if file_id(&dir.join("root"))? != root {
        return Ok(None);
    }
    let maps = std::fs::read(dir.join("maps"))?;
    let files = replaced_files(&String::from_utf8_lossy(&maps));
    Ok((!files.is_empty()).then(|| (unit.to_owned(), files)))
}

/// The path systemd manages: `0::` with cgroup v2, `name=systemd` with v1.
fn systemd_cgroup(content: &str) -> Option<&str> {
    let find = |controller: &str| {
        content.lines().find_map(|l| {
            let (_, rest) = l.split_once(':')?;
            let (c, path) = rest.split_once(':')?;
            (c == controller).then_some(path)
        })
    };
    find("name=systemd").or_else(|| find(""))
}

/// The system service a cgroup path belongs to. User sessions, scopes and
/// containers are not services of this host.
fn service_of<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let path = path.strip_prefix(prefix)?;
    let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
    if parts.peek() == Some(&"user.slice") {
        return None;
    }
    parts
        .find(|p| !p.ends_with(".slice"))?
        .strip_suffix(".service")
}

/// Program files in `/proc/<pid>/maps` that are mapped executable but were
/// deleted or replaced on disk.
fn replaced_files(maps: &str) -> BTreeSet<String> {
    maps.lines()
        .filter_map(|line| {
            // address perms offset dev inode path
            let line = line.strip_suffix(" (deleted)")?;
            let perms = line.split_ascii_whitespace().nth(1)?;
            let path = &line[line.find('/')?..];
            let system = ["/usr/", "/lib", "/bin/", "/sbin/", "/opt/"]
                .iter()
                .any(|p| path.starts_with(p));
            if !perms.contains('x') || !system || path.chars().any(char::is_control) {
                return None;
            }
            Some(original_name(path).chars().take(FILE_CHARS).collect())
        })
        .collect()
}

/// dpkg and rpm unpack to a temporary name next to the file (`.dpkg-new`,
/// `;5f3a01bc`) and rename it.
fn original_name(path: &str) -> &str {
    for suffix in [".dpkg-new", ".dpkg-tmp"] {
        if let Some(p) = path.strip_suffix(suffix) {
            return p;
        }
    }
    match path.rsplit_once(';') {
        Some((p, id)) if id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()) => p,
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_replaced_program_files_only() {
        let maps = "\
55d0c0000000-55d0c0001000 r-xp 00000000 fd:00 10                         /usr/sbin/httpd (deleted)
7f1000000000-7f1000001000 r--p 00000000 fd:00 11                         /usr/lib64/libssl.so.3.0.7 (deleted)
7f1000001000-7f1000002000 r-xp 00001000 fd:00 11                         /usr/lib64/libssl.so.3.0.7 (deleted)
7f1000003000-7f1000004000 r-xp 00001000 fd:00 12                         /usr/lib64/libz.so.1.2.11
7f1000005000-7f1000006000 r--p 00001000 fd:00 13                         /usr/lib/locale/locale-archive (deleted)
7f1000007000-7f1000008000 r-xp 00000000 fd:00 14                         /usr/lib64/libcrypto.so.3;6581a0ff (deleted)
7f1000009000-7f100000a000 r-xp 00000000 fd:00 15                         /usr/lib/x86_64-linux-gnu/libc.so.6.dpkg-new (deleted)
7f100000b000-7f100000c000 rwxp 00000000 00:05 16                         /tmp/jit-1234 (deleted)
7f100000d000-7f100000e000 rwxp 00000000 00:01 17                         /memfd:jit (deleted)
7f100000f000-7f1000010000 rw-s 00000000 00:01 18                         /dev/zero (deleted)
7ffc00000000-7ffc00001000 r-xp 00000000 00:00 0                          [vdso]
";
        assert_eq!(
            replaced_files(maps).into_iter().collect::<Vec<_>>(),
            [
                "/usr/lib/x86_64-linux-gnu/libc.so.6",
                "/usr/lib64/libcrypto.so.3",
                "/usr/lib64/libssl.so.3.0.7",
                "/usr/sbin/httpd",
            ]
        );
    }

    #[test]
    fn maps_cgroups_to_host_services() {
        let v1 =
            "12:pids:/system.slice/sshd.service\n1:name=systemd:/system.slice/sshd.service\n0::/\n";
        assert_eq!(systemd_cgroup(v1), Some("/system.slice/sshd.service"));
        assert_eq!(systemd_cgroup("0::/init.scope\n"), Some("/init.scope"));

        for (path, prefix, want) in [
            ("/system.slice/nginx.service", "", Some("nginx")),
            (
                "/system.slice/system-getty.slice/getty@tty1.service",
                "",
                Some("getty@tty1"),
            ),
            ("/system.slice/udevd.service/udev/worker", "", Some("udevd")),
            (
                "/system.slice/docker-1a.scope/system.slice/nginx.service",
                "",
                None,
            ),
            (
                "/system.slice/docker-1a.scope/system.slice/nginx.service",
                "/system.slice/docker-1a.scope",
                Some("nginx"),
            ),
            ("/user.slice/user-0.slice/user@0.service/x", "", None),
            ("/init.scope", "", None),
            ("/", "", None),
        ] {
            assert_eq!(service_of(path, prefix), want, "{path}");
        }
    }

    #[test]
    fn marks_running_services_and_leaves_the_rest() {
        let service = |name: &str, state| Service {
            name: name.into(),
            description: String::new(),
            state,
            outdated_files: None,
        };
        let mut list = vec![
            service("kdump", ServiceState::Failed),
            service("nginx", ServiceState::Running),
            service("sshd", ServiceState::Running),
        ];
        let files = BTreeSet::from(["/usr/lib64/libssl.so.3".to_owned()]);
        apply(&mut list, Outdated::from([("nginx".to_owned(), files)]));
        assert_eq!(list[0].outdated_files, None);
        assert_eq!(
            list[1].outdated_files.as_deref(),
            Some(&["/usr/lib64/libssl.so.3".to_owned()][..])
        );
        assert_eq!(list[2].outdated_files.as_deref(), Some(&[][..]));
        assert_eq!(names(&list), BTreeSet::from(["nginx".to_owned()]));
    }
}
