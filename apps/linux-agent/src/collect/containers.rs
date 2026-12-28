//! What running containers use, from their control groups. Only files of the
//! kernel are read, so this works without asking the container engine, which
//! is only needed for the names.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use invoker_agent_protocol::telemetry::{ContainerUse, MAX_CONTAINERS};

const ROOT: &str = "/sys/fs/cgroup";
/// Where Docker and Podman put containers, with systemd or without.
const PARENTS: &[&str] = &["system.slice", "docker", "machine.slice"];

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counters {
    cpu_usec: u64,
    memory_bytes: u64,
    memory_limit_bytes: Option<u64>,
}

/// The id in the name of a control group: `docker-ID.scope`, `libpod-ID.scope`
/// or, without systemd, only the id.
fn id_of(dir: &str) -> Option<&str> {
    let s = dir.strip_suffix(".scope").unwrap_or(dir);
    let id = s
        .strip_prefix("docker-")
        .or_else(|| s.strip_prefix("libpod-"))
        .unwrap_or(s);
    (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

fn number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// A `name value` line.
fn field(path: &Path, name: &str) -> Option<u64> {
    fs::read_to_string(path)
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
}

/// Control groups version 2: one directory has everything.
fn unified(dir: &Path) -> Option<Counters> {
    let cache = field(&dir.join("memory.stat"), "inactive_file").unwrap_or(0);
    Some(Counters {
        cpu_usec: field(&dir.join("cpu.stat"), "usage_usec")?,
        memory_bytes: number(&dir.join("memory.current"))?.saturating_sub(cache),
        // `max` is no number: no limit.
        memory_limit_bytes: number(&dir.join("memory.max")),
    })
}

/// Version 1, as on Enterprise Linux 7 and 8: one tree for each resource.
fn split(cpu: &Path, memory: &Path) -> Option<Counters> {
    let cache = field(&memory.join("memory.stat"), "total_inactive_file").unwrap_or(0);
    Some(Counters {
        cpu_usec: number(&cpu.join("cpuacct.usage"))? / 1000,
        memory_bytes: number(&memory.join("memory.usage_in_bytes"))?.saturating_sub(cache),
        memory_limit_bytes: number(&memory.join("memory.limit_in_bytes")),
    })
}

/// The running containers by id.
pub fn read() -> HashMap<String, Counters> {
    read_from(Path::new(ROOT))
}

fn read_from(root: &Path) -> HashMap<String, Counters> {
    let v2 = root.join("cgroup.controllers").exists();
    let cpu = if v2 {
        root.to_owned()
    } else {
        root.join("cpuacct")
    };
    let dirs = PARENTS
        .iter()
        .filter_map(|p| Some((*p, fs::read_dir(cpu.join(p)).ok()?)))
        .flat_map(|(p, entries)| entries.flatten().map(move |e| (p, e)));
    dirs.filter_map(|(parent, e)| {
        let name = e.file_name();
        let id = id_of(name.to_str()?)?.to_owned();
        let dir: PathBuf = e.path();
        // It may have ended since the directory was listed.
        let counters = if v2 {
            unified(&dir)
        } else {
            split(&dir, &root.join("memory").join(parent).join(&name))
        };
        Some((id, counters?))
    })
    .collect()
}

/// Use since `prev`. A container that has just started has no figure yet, and
/// one whose name is not known is left out.
pub fn usage(
    now: &HashMap<String, Counters>,
    prev: &HashMap<String, Counters>,
    names: &HashMap<String, String>,
    secs: f64,
    cores: usize,
    host_memory: u64,
) -> Vec<ContainerUse> {
    let mut out: Vec<ContainerUse> = now
        .iter()
        .filter_map(|(id, n)| {
            let before = prev.get(id)?.cpu_usec;
            // A container that was restarted counts from zero again.
            let used = n.cpu_usec.checked_sub(before).unwrap_or(n.cpu_usec) as f64;
            Some(ContainerUse {
                id: id.clone(),
                name: names.get(id)?.clone(),
                cpu: super::metrics::percent(used, secs * 1e6 * cores as f64),
                memory_bytes: n.memory_bytes,
                // Version 1 writes a huge number for no limit.
                memory_limit_bytes: n.memory_limit_bytes.filter(|l| *l < host_memory),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });
    out.truncate(MAX_CONTAINERS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(path, text).expect("write");
    }

    #[test]
    fn only_containers_are_found() {
        let id = "ab".repeat(32);
        for dir in [
            format!("docker-{id}.scope"),
            format!("libpod-{id}.scope"),
            id.clone(),
        ] {
            assert_eq!(id_of(&dir), Some(id.as_str()), "{dir}");
        }
        for dir in ["docker.service", "sshd.service", "docker-ab12.scope"] {
            assert_eq!(id_of(dir), None, "{dir}");
        }
        assert_eq!(id_of(&format!("libpod-conmon-{id}.scope")), None);
    }

    #[test]
    fn both_versions_of_control_groups_are_read() {
        let id = "0f".repeat(32);
        let want = Counters {
            cpu_usec: 5_000_000,
            memory_bytes: 700,
            memory_limit_bytes: Some(4096),
        };

        let v2 = tempfile::tempdir().expect("dir");
        let r = v2.path();
        write(r, "cgroup.controllers", "cpu memory\n");
        let c = format!("system.slice/docker-{id}.scope");
        write(
            r,
            &format!("{c}/cpu.stat"),
            "usage_usec 5000000\nuser_usec 1\n",
        );
        write(r, &format!("{c}/memory.current"), "1000\n");
        write(
            r,
            &format!("{c}/memory.stat"),
            "anon 9\ninactive_file 300\n",
        );
        write(r, &format!("{c}/memory.max"), "4096\n");
        write(r, "system.slice/sshd.service/cpu.stat", "usage_usec 9\n");
        assert_eq!(read_from(r), HashMap::from([(id.clone(), want)]));
        write(r, &format!("{c}/memory.max"), "max\n");
        assert_eq!(read_from(r)[&id].memory_limit_bytes, None);

        let v1 = tempfile::tempdir().expect("dir");
        let r = v1.path();
        write(
            r,
            &format!("cpuacct/docker/{id}/cpuacct.usage"),
            "5000000999\n",
        );
        let m = format!("memory/docker/{id}");
        write(r, &format!("{m}/memory.usage_in_bytes"), "1000\n");
        write(
            r,
            &format!("{m}/memory.stat"),
            "inactive_file 1\ntotal_inactive_file 300\n",
        );
        write(r, &format!("{m}/memory.limit_in_bytes"), "4096\n");
        assert_eq!(read_from(r), HashMap::from([(id, want)]));

        assert!(read_from(Path::new("/nonexistent")).is_empty());
    }

    /// Runs against real containers when asked to.
    #[tokio::test]
    #[ignore = "needs Docker with a running container"]
    async fn reads_real_containers() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut r = super::super::metrics::Recorder::default();
        // The names are there for the sample after the question.
        for at in 1..=3 {
            r.record(at);
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
        let s = r.waiting().pop().expect("a sample");
        assert_eq!(s.validate(), Ok(()));
        println!("{:#?}", s.containers);
        assert!(!s.containers.is_empty());
    }

    #[test]
    fn use_is_a_share_of_the_host() {
        let c = |cpu_usec, memory_bytes, limit| Counters {
            cpu_usec,
            memory_bytes,
            memory_limit_bytes: limit,
        };
        let map = |list: &[(&str, Counters)]| -> HashMap<String, Counters> {
            list.iter().map(|(id, c)| ((*id).to_owned(), *c)).collect()
        };
        let prev = map(&[
            ("a", c(0, 1, None)),
            ("b", c(90_000_000, 1, None)),
            ("x", c(0, 1, None)),
        ]);
        let now = map(&[
            ("a", c(60_000_000, 500, Some(1000))),
            // Started again: the counter is lower than before.
            ("b", c(24_000_000, 800, Some(u64::MAX))),
            ("x", c(1, 1, None)),
            ("new", c(1, 1, None)),
        ]);
        let names: HashMap<String, String> = [("a", "web"), ("b", "db"), ("new", "new")]
            .map(|(i, n)| (i.to_owned(), n.to_owned()))
            .into();
        let got: Vec<(String, f32, u64, Option<u64>)> = usage(&now, &prev, &names, 60.0, 4, 10_000)
            .into_iter()
            .map(|u| (u.name, u.cpu, u.memory_bytes, u.memory_limit_bytes))
            .collect();
        assert_eq!(
            got,
            [
                ("db".into(), 10.0, 800, None),
                ("web".into(), 25.0, 500, Some(1000)),
            ]
        );
    }
}
