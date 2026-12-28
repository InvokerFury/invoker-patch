//! Resource metrics of a host: CPU, memory, disks, filesystems and network.
//!
//! The agent turns kernel counters into rates itself, so a sample stands on
//! its own and a counter reset at a reboot never reaches the server. Values
//! the kernel does not offer are left out, never sent as zero.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::{ValidationError, check_text, invalid};

/// Most samples in one report. While the server cannot be reached the agent
/// keeps this many and drops the oldest.
pub const MAX_SAMPLES: usize = 120;
pub const MAX_CORES: usize = 1024;
pub const MAX_DEVICES: usize = 64;
pub const MAX_PROCESSES: usize = 20;
/// Most running containers in one sample.
pub const MAX_CONTAINERS: usize = 200;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsReport {
    pub samples: Vec<MetricSample>,
}

/// The time between two readings of the kernel counters.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    /// Unix time at the end of the period.
    pub at: i64,
    pub period_secs: u32,
    pub cpu: CpuUsage,
    pub load_average: [f32; 3],
    pub memory: MemoryUsage,
    /// Kernels without pressure stall information leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure: Option<Pressure>,
    pub disks: Vec<DiskRate>,
    pub filesystems: Vec<FilesystemUsage>,
    pub interfaces: Vec<InterfaceRate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<TcpUsage>,
    /// The processes with the highest use, only in the newest sample.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcessUse>,
    /// Agents before 0.8 leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemUsage>,
    /// Running containers. Agents before 0.8 leave it out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ContainerUse>,
}

/// What a running container used, from its control group.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ContainerUse {
    pub id: String,
    /// It outlives the id: a container that is created again keeps it.
    pub name: String,
    /// Percent of all processor time of the host in the period.
    pub cpu: f32,
    /// Without the file cache that can be given back at once, as
    /// `docker stats` shows it.
    pub memory_bytes: u64,
    /// Left out for a container without a limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
}

/// The kernel and the system as a whole.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemUsage {
    /// Processes and their threads. The kernel limits them together.
    pub tasks: u32,
    pub tasks_max: u32,
    pub tasks_running: u32,
    /// Waiting for a disk, and not to be interrupted.
    pub tasks_blocked: u32,
    pub processes: u32,
    /// Per second.
    pub processes_started: f32,
    pub context_switches: f32,
    pub interrupts: f32,
    /// Open files of all processes.
    pub open_files: u64,
    pub open_files_max: u64,
    /// Another one after each start of the kernel.
    pub boot_id: String,
    pub booted_at: i64,
    /// Sessions of users; left out without systemd-logind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<u32>,
    /// SHA-256 of `/etc/passwd`. Never its content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts_sha256: Option<String>,
    /// Mount points of filesystems that are read-only although `/etc/fstab`
    /// does not ask for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only: Vec<String>,
}

impl SystemUsage {
    /// Percent of the limit.
    pub fn tasks_percent(&self) -> Option<f64> {
        (self.tasks_max > 0).then(|| f64::from(self.tasks) * 100.0 / f64::from(self.tasks_max))
    }

    pub fn open_files_percent(&self) -> Option<f64> {
        (self.open_files_max > 0)
            .then(|| self.open_files as f64 * 100.0 / self.open_files_max as f64)
    }

    fn validate(&self) -> Result<(), ValidationError> {
        rate(
            "system",
            &[
                self.processes_started,
                self.context_switches,
                self.interrupts,
            ],
        )?;
        if self.boot_id.len() > 36
            || !self
                .boot_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Err(invalid("system.boot_id", "not an id"));
        }
        // Years up to 9999, which every date can hold.
        if !(0..=253_402_300_799).contains(&self.booted_at) {
            return Err(invalid("system.booted_at", "out of range"));
        }
        if let Some(h) = &self.accounts_sha256
            && (h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(invalid("system.accounts_sha256", "not a SHA-256"));
        }
        if self.read_only.len() > crate::MAX_DISKS {
            return Err(invalid("system.read_only", "too many entries"));
        }
        self.read_only
            .iter()
            .try_for_each(|m| check_text("system.read_only", m, 4096))
    }
}

/// A process. Never its arguments: they can hold passwords.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessUse {
    pub pid: u32,
    /// As the kernel keeps it, at most 15 bytes.
    pub name: String,
    /// Percent of all processor time in the period.
    pub cpu: f32,
    /// Resident memory.
    pub memory_bytes: u64,
}

/// Percent of all processor time.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuUsage {
    /// Everything but idle and waiting for disks.
    pub used: f32,
    pub user: f32,
    pub system: f32,
    pub iowait: f32,
    /// Taken by the hypervisor for other machines.
    pub steal: f32,
    /// `used` of each core.
    pub cores: Vec<f32>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryUsage {
    pub total_bytes: u64,
    pub available_bytes: u64,
    /// 0 on hosts without swap.
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    /// Processes killed for lack of memory in this period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_kills: Option<u32>,
}

/// Share of the last 60 seconds in which work waited for a resource, in
/// percent. `some`: at least one task waited. `full`: all of them did.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Pressure {
    pub cpu_some: f32,
    pub memory_some: f32,
    pub memory_full: f32,
    pub io_some: f32,
    pub io_full: f32,
}

/// A whole disk, per second.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskRate {
    pub name: String,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub reads: f32,
    pub writes: f32,
    /// Percent of the period with a request in progress.
    pub busy: f32,
    /// Mean time of one request; left out when there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f32>,
    /// Mean number of requests in progress.
    pub queue: f32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FilesystemUsage {
    pub mount_point: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    /// What an ordinary user can still write.
    pub available_bytes: u64,
    /// 0 where the filesystem has no fixed number of inodes.
    pub inodes_total: u64,
    pub inodes_used: u64,
}

impl FilesystemUsage {
    /// As `df` shows it: blocks reserved for root count as used.
    pub fn used_percent(&self) -> Option<f64> {
        let usable = self.used_bytes.saturating_add(self.available_bytes);
        (usable > 0).then(|| self.used_bytes as f64 * 100.0 / usable as f64)
    }
}

/// A network interface, per second. Loopback is left out.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct InterfaceRate {
    pub name: String,
    pub up: bool,
    /// Backed by a device. Bridges, bonds and container interfaces repeat
    /// the traffic of these.
    pub physical: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: f32,
    pub tx_packets: f32,
    /// Both directions.
    pub errors: f32,
    pub drops: f32,
    /// Megabits per second in each direction; left out where the driver
    /// does not say, as in most virtual machines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u32>,
}

impl InterfaceRate {
    /// Use of the busier direction, in percent of the speed.
    pub fn used_percent(&self) -> Option<f64> {
        let speed = f64::from(self.speed_mbps.filter(|s| *s > 0)?) * 1e6 / 8.0;
        Some(self.rx_bytes.max(self.tx_bytes) as f64 * 100.0 / speed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TcpUsage {
    pub established: u32,
    /// Percent of the segments sent; left out when none were sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmitted: Option<f32>,
}

fn percent(field: &'static str, values: &[f32]) -> Result<(), ValidationError> {
    if values.iter().all(|v| (0.0..=100.0).contains(v)) {
        Ok(())
    } else {
        Err(invalid(field, "must be between 0 and 100"))
    }
}

fn rate(field: &'static str, values: &[f32]) -> Result<(), ValidationError> {
    if values.iter().all(|v| v.is_finite() && *v >= 0.0) {
        Ok(())
    } else {
        Err(invalid(field, "must be finite and non-negative"))
    }
}

impl MetricSample {
    pub fn validate(&self) -> Result<(), ValidationError> {
        let c = &self.cpu;
        percent("cpu", &[c.used, c.user, c.system, c.iowait, c.steal])?;
        percent("cpu.cores", &c.cores)?;
        if c.cores.len() > MAX_CORES {
            return Err(invalid("cpu.cores", "too many entries"));
        }
        rate("load_average", &self.load_average)?;
        let m = &self.memory;
        if m.available_bytes > m.total_bytes || m.swap_used_bytes > m.swap_total_bytes {
            return Err(invalid("memory", "more than the total"));
        }
        if let Some(p) = &self.pressure {
            percent(
                "pressure",
                &[
                    p.cpu_some,
                    p.memory_some,
                    p.memory_full,
                    p.io_some,
                    p.io_full,
                ],
            )?;
        }
        if self.disks.len() > MAX_DEVICES
            || self.interfaces.len() > MAX_DEVICES
            || self.filesystems.len() > crate::MAX_DISKS
        {
            return Err(invalid("samples", "too many devices"));
        }
        for d in &self.disks {
            check_text("disks.name", &d.name, 128)?;
            percent("disks.busy", &[d.busy])?;
            rate(
                "disks",
                &[d.reads, d.writes, d.queue, d.latency_ms.unwrap_or(0.0)],
            )?;
        }
        for f in &self.filesystems {
            check_text("filesystems.mount_point", &f.mount_point, 4096)?;
            check_text("filesystems.filesystem", &f.filesystem, 64)?;
            if f.used_bytes > f.total_bytes || f.inodes_used > f.inodes_total {
                return Err(invalid("filesystems", "more than the total"));
            }
        }
        for i in &self.interfaces {
            check_text("interfaces.name", &i.name, 64)?;
            rate(
                "interfaces",
                &[i.rx_packets, i.tx_packets, i.errors, i.drops],
            )?;
        }
        if self.processes.len() > MAX_PROCESSES {
            return Err(invalid("processes", "too many entries"));
        }
        for p in &self.processes {
            check_text("processes.name", &p.name, 64)?;
            percent("processes.cpu", &[p.cpu])?;
        }
        if self.containers.len() > MAX_CONTAINERS {
            return Err(invalid("containers", "too many entries"));
        }
        for c in &self.containers {
            if c.id.is_empty() || c.name.is_empty() {
                return Err(invalid("containers", "empty id or name"));
            }
            check_text("containers.id", &c.id, 64)?;
            check_text("containers.name", &c.name, 256)?;
            percent("containers.cpu", &[c.cpu])?;
            // Databases count in signed numbers.
            if c.memory_bytes.max(c.memory_limit_bytes.unwrap_or(0)) > i64::MAX as u64 {
                return Err(invalid("containers.memory_bytes", "out of range"));
            }
        }
        let ids: HashSet<&str> = self.containers.iter().map(|c| c.id.as_str()).collect();
        if ids.len() != self.containers.len() {
            return Err(invalid("containers.id", "the same one twice"));
        }
        if let Some(t) = &self.tcp {
            percent("tcp.retransmitted", &[t.retransmitted.unwrap_or(0.0)])?;
        }
        if let Some(s) = &self.system {
            s.validate()?;
        }
        Ok(())
    }

    /// The fullest filesystem and its use in percent.
    pub fn fullest_filesystem(&self) -> Option<(&FilesystemUsage, f64)> {
        self.filesystems
            .iter()
            .filter_map(|f| Some((f, f.used_percent()?)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }

    /// The interfaces that count for the traffic of the host: physical ones,
    /// or all when there is none, as in a container.
    pub fn counted_interfaces(&self) -> impl Iterator<Item = &InterfaceRate> {
        let any = self.interfaces.iter().any(|i| i.physical);
        self.interfaces.iter().filter(move |i| i.physical || !any)
    }
}

impl MetricsReport {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.samples.len() > MAX_SAMPLES {
            return Err(invalid("samples", "too many"));
        }
        self.samples.iter().try_for_each(MetricSample::validate)
    }
}

/// How many samples the server took. The rest were already there, or too old
/// or too far in the future to store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsAck {
    pub stored: usize,
    pub skipped: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs(mount: &str, used: u64, available: u64) -> FilesystemUsage {
        FilesystemUsage {
            mount_point: mount.into(),
            filesystem: "xfs".into(),
            total_bytes: used + available + 5,
            used_bytes: used,
            available_bytes: available,
            ..Default::default()
        }
    }

    fn container(id: &str, name: &str) -> ContainerUse {
        ContainerUse {
            id: id.into(),
            name: name.into(),
            ..Default::default()
        }
    }

    fn system(s: &mut MetricSample) -> &mut SystemUsage {
        s.system.get_or_insert_default()
    }

    #[test]
    fn a_sample_of_an_older_agent_has_no_system_part() {
        let old = r#"{"at":1,"period_secs":60,"cpu":{"used":1,"user":1,"system":0,"iowait":0,"steal":0,"cores":[1]},
            "load_average":[0,0,0],"memory":{"total_bytes":2,"available_bytes":1,"swap_total_bytes":0,"swap_used_bytes":0},
            "disks":[],"filesystems":[],"interfaces":[{"name":"eth0","up":true,"physical":true,"rx_bytes":0,"tx_bytes":0,
            "rx_packets":0,"tx_packets":0,"errors":0,"drops":0}]}"#;
        let s: MetricSample = serde_json::from_str(old).expect("sample");
        assert_eq!(s.validate(), Ok(()));
        assert_eq!((s.system, s.containers.len()), (None, 0));
        assert_eq!(s.interfaces[0].used_percent(), None);
    }

    #[test]
    fn an_interface_is_as_busy_as_its_busier_direction() {
        let nic = |speed_mbps| InterfaceRate {
            rx_bytes: 1_000_000,
            tx_bytes: 6_250_000,
            speed_mbps,
            ..Default::default()
        };
        assert_eq!(nic(Some(100)).used_percent(), Some(50.0));
        assert_eq!(nic(Some(0)).used_percent(), None);
    }

    #[test]
    fn samples_are_validated() {
        let ok = MetricSample {
            at: 1,
            period_secs: 60,
            cpu: CpuUsage {
                used: 12.5,
                cores: vec![0.0, 100.0],
                ..Default::default()
            },
            filesystems: vec![fs("/", 50, 50)],
            ..Default::default()
        };
        assert_eq!(ok.validate(), Ok(()));
        for spoil in [
            (|s: &mut MetricSample| s.cpu.used = f32::NAN) as fn(&mut MetricSample),
            |s| s.cpu.steal = -1.0,
            |s| s.cpu.cores = vec![100.1],
            |s| s.cpu.cores = vec![0.0; MAX_CORES + 1],
            |s| s.load_average[1] = f32::INFINITY,
            |s| s.memory.available_bytes = 1,
            |s| s.memory.swap_used_bytes = 1,
            |s| {
                s.pressure = Some(Pressure {
                    io_full: 101.0,
                    ..Default::default()
                })
            },
            |s| s.filesystems[0].mount_point = "/a\nb".into(),
            |s| s.filesystems[0].used_bytes = u64::MAX,
            |s| s.disks = vec![DiskRate::default(); MAX_DEVICES + 1],
            |s| {
                s.disks = vec![DiskRate {
                    queue: f32::NAN,
                    ..Default::default()
                }]
            },
            |s| s.processes = vec![ProcessUse::default(); MAX_PROCESSES + 1],
            |s| {
                s.processes = vec![ProcessUse {
                    name: "a\nb".into(),
                    ..Default::default()
                }]
            },
            |s| {
                s.interfaces = vec![InterfaceRate {
                    name: "e\u{1b}".into(),
                    ..Default::default()
                }]
            },
            |s| s.containers = vec![container("a", "web"); MAX_CONTAINERS + 1],
            |s| s.containers = vec![container("a", "web"), container("a", "db")],
            |s| {
                s.containers = vec![ContainerUse {
                    memory_bytes: u64::MAX,
                    ..container("a", "web")
                }]
            },
            |s| s.containers = vec![container("", "web")],
            |s| s.containers = vec![container("a", "")],
            |s| s.containers = vec![container("a", "w\nb")],
            |s| {
                s.containers = vec![ContainerUse {
                    cpu: 100.5,
                    ..container("a", "web")
                }]
            },
            |s| system(s).boot_id = "a b".into(),
            |s| system(s).booted_at = i64::MAX,
            |s| system(s).interrupts = f32::INFINITY,
            |s| system(s).accounts_sha256 = Some("root:x:0:0".into()),
            |s| system(s).read_only = vec!["/a\nb".into()],
            |s| system(s).read_only = vec!["/a".into(); crate::MAX_DISKS + 1],
        ] {
            let mut bad = ok.clone();
            spoil(&mut bad);
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        let many = MetricsReport {
            samples: vec![ok; MAX_SAMPLES + 1],
        };
        assert!(many.validate().is_err());
    }

    #[test]
    fn the_fullest_filesystem_counts_reserved_blocks_like_df() {
        let s = MetricSample {
            filesystems: vec![fs("/", 50, 50), fs("/var", 90, 10), fs("/empty", 0, 0)],
            ..Default::default()
        };
        let (f, used) = s.fullest_filesystem().expect("one");
        assert_eq!((f.mount_point.as_str(), used), ("/var", 90.0));
    }

    #[test]
    fn virtual_interfaces_count_only_without_physical_ones() {
        let nic = |name: &str, physical| InterfaceRate {
            name: name.into(),
            physical,
            ..Default::default()
        };
        let mut s = MetricSample {
            interfaces: vec![nic("eth0", true), nic("docker0", false)],
            ..Default::default()
        };
        let names = |s: &MetricSample| -> Vec<String> {
            s.counted_interfaces().map(|i| i.name.clone()).collect()
        };
        assert_eq!(names(&s), ["eth0"]);
        s.interfaces.remove(0);
        assert_eq!(names(&s), ["docker0"]);
    }
}
