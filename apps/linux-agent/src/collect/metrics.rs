//! Resource metrics from procfs and sysfs. No commands are executed here.
//!
//! The kernel counts since boot, so a sample is the difference between two
//! readings. The first reading after a start gives no sample.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use invoker_agent_protocol::telemetry::{
    CpuUsage, DiskRate, FilesystemUsage, InterfaceRate, MAX_CORES, MAX_DEVICES, MAX_SAMPLES,
    MemoryUsage, MetricSample, Pressure, ProcessUse, SystemUsage, TcpUsage,
};

use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

use super::{containers, docker, system};

/// Two decimals are enough and keep the report small.
fn round(v: f64) -> f32 {
    ((v * 100.0).round() / 100.0) as f32
}

pub(super) fn percent(part: f64, whole: f64) -> f32 {
    if whole > 0.0 {
        round((part * 100.0 / whole).clamp(0.0, 100.0))
    } else {
        0.0
    }
}

/// Processor time of one line of `/proc/stat`, in clock ticks.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct CpuTicks {
    user: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    steal: u64,
}

impl CpuTicks {
    fn parse(fields: &str) -> Option<Self> {
        let v: Vec<u64> = fields
            .split_whitespace()
            .map_while(|f| f.parse().ok())
            .collect();
        // user nice system idle iowait irq softirq steal; guest time is
        // already part of user and nice.
        let [user, nice, system, idle, iowait, irq, softirq, steal, ..] = v[..] else {
            return None;
        };
        Some(Self {
            user: user + nice,
            system: system + irq + softirq,
            idle,
            iowait,
            steal,
        })
    }

    /// Time since `prev`. The kernel's idle and iowait counters can step
    /// back a little; that counts as no time.
    fn since(self, prev: Self) -> Self {
        Self {
            user: self.user.saturating_sub(prev.user),
            system: self.system.saturating_sub(prev.system),
            idle: self.idle.saturating_sub(prev.idle),
            iowait: self.iowait.saturating_sub(prev.iowait),
            steal: self.steal.saturating_sub(prev.steal),
        }
    }

    fn total(self) -> f64 {
        (self.user + self.system + self.idle + self.iowait + self.steal) as f64
    }

    fn used(self) -> f32 {
        percent((self.user + self.system + self.steal) as f64, self.total())
    }
}

/// All processors together, then each core by number (cores can be offline).
fn parse_stat(text: &str) -> Option<(CpuTicks, HashMap<u32, CpuTicks>)> {
    let mut all = None;
    let mut cores = HashMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("cpu") else {
            continue;
        };
        let (n, fields) = rest.split_once(' ')?;
        let ticks = CpuTicks::parse(fields)?;
        if n.is_empty() {
            all = Some(ticks);
        } else if let Ok(n) = n.parse() {
            cores.insert(n, ticks);
        }
    }
    Some((all?, cores))
}

/// Counters of a disk in `/proc/diskstats`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct DiskCounters {
    reads: u64,
    sectors_read: u64,
    writes: u64,
    sectors_written: u64,
    /// Milliseconds that requests took, all together.
    request_ms: u64,
    busy_ms: u64,
    weighted_ms: u64,
}

fn parse_diskstats(text: &str) -> HashMap<String, DiskCounters> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace().skip(2);
            let name = f.next()?.to_owned();
            let v: Vec<u64> = f.map_while(|x| x.parse().ok()).collect();
            let [
                reads,
                _,
                sectors_read,
                read_ms,
                writes,
                _,
                sectors_written,
                write_ms,
                _,
                busy_ms,
                weighted_ms,
                ..,
            ] = v[..]
            else {
                return None;
            };
            Some((
                name,
                DiskCounters {
                    reads,
                    sectors_read,
                    writes,
                    sectors_written,
                    request_ms: read_ms + write_ms,
                    busy_ms,
                    weighted_ms,
                },
            ))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct NetCounters {
    rx_bytes: u64,
    rx_packets: u64,
    tx_bytes: u64,
    tx_packets: u64,
    errors: u64,
    drops: u64,
}

fn parse_net_dev(text: &str) -> HashMap<String, NetCounters> {
    text.lines()
        .filter_map(|line| {
            // An address alias in old kernels has a colon in its name.
            let (name, rest) = line.rsplit_once(':')?;
            let v: Vec<u64> = rest
                .split_whitespace()
                .map_while(|x| x.parse().ok())
                .collect();
            if v.len() < 12 {
                return None;
            }
            Some((
                name.trim().to_owned(),
                NetCounters {
                    rx_bytes: v[0],
                    rx_packets: v[1],
                    tx_bytes: v[8],
                    tx_packets: v[9],
                    errors: v[2] + v[10],
                    drops: v[3] + v[11],
                },
            ))
        })
        .collect()
}

/// (established connections, segments sent, segments sent again)
fn parse_tcp(text: &str) -> Option<(u32, u64, u64)> {
    let mut lines = text.lines().filter_map(|l| l.strip_prefix("Tcp:"));
    let names = lines.next()?.split_whitespace();
    let values: HashMap<&str, &str> = names.zip(lines.next()?.split_whitespace()).collect();
    let get = |k| values.get(k)?.parse::<u64>().ok();
    Some((
        get("CurrEstab")?.try_into().ok()?,
        get("OutSegs")?,
        get("RetransSegs")?,
    ))
}

/// A `name value` line, as in `/proc/vmstat`.
fn counter(text: &str, name: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
}

/// `avg60` of the `some` and `full` lines of a `/proc/pressure` file.
fn parse_pressure(text: &str) -> (Option<f32>, Option<f32>) {
    let line = |kind: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(kind))?
            .split_whitespace()
            .find_map(|f| f.strip_prefix("avg60="))?
            .parse::<f32>()
            .ok()
            .filter(|v| (0.0..=100.0).contains(v))
    };
    (line("some"), line("full"))
}

fn pressure() -> Option<Pressure> {
    let read = |name: &str| {
        fs::read_to_string(format!("/proc/pressure/{name}"))
            .ok()
            .map(|t| parse_pressure(&t))
    };
    let (cpu, memory, io) = (read("cpu")?, read("memory")?, read("io")?);
    Some(Pressure {
        cpu_some: cpu.0?,
        memory_some: memory.0?,
        memory_full: memory.1?,
        io_some: io.0?,
        io_full: io.1?,
    })
}

fn memory(meminfo: &str) -> Option<MemoryUsage> {
    let (total_bytes, available) = system::parse_meminfo(meminfo);
    let swap = |name: &str| {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|r| r.split_whitespace().next()?.parse::<u64>().ok())
            .map_or(0, |kib| kib * 1024)
    };
    let swap_total_bytes = swap("SwapTotal:");
    (total_bytes > 0).then(|| MemoryUsage {
        total_bytes,
        available_bytes: available.min(total_bytes),
        swap_total_bytes,
        swap_used_bytes: swap_total_bytes.saturating_sub(swap("SwapFree:")),
        oom_kills: None,
    })
}

/// Whole disks. Partitions, and the devices built on top of disks (LVM,
/// RAID, loop, RAM), would count the same request again.
fn is_disk(name: &str) -> bool {
    let layered = ["loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd"];
    !layered.iter().any(|p| name.starts_with(p)) && Path::new("/sys/block").join(name).exists()
}

/// Loopback, and the host's end of a container's interface.
fn is_shown_interface(name: &str) -> bool {
    name != "lo" && !name.starts_with("veth")
}

/// A process at one reading.
#[derive(Clone, Debug, PartialEq)]
struct Process {
    name: String,
    /// Processor time since it started, and when that was, in clock ticks.
    ticks: u64,
    started: u64,
    memory_bytes: u64,
}

/// A line of `/proc/PID/stat`. The name is in brackets and can hold any
/// character, brackets too.
fn parse_process(stat: &str, page: u64) -> Option<Process> {
    let (head, rest) = stat.rsplit_once(')')?;
    let (_, name) = head.split_once('(')?;
    // Counted from the state, the third field of the line.
    let f: Vec<&str> = rest.split_whitespace().collect();
    let n = |i: usize| f.get(i)?.parse::<u64>().ok();
    Some(Process {
        name: name.chars().filter(|c| !c.is_control()).collect(),
        ticks: n(11)? + n(12)?,
        started: n(19)?,
        memory_bytes: n(21)?.saturating_mul(page),
    })
}

fn processes() -> HashMap<u32, Process> {
    let page = rustix::param::page_size() as u64;
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse().ok()?;
            // Names need not be UTF-8.
            let stat = fs::read(e.path().join("stat")).ok()?;
            Some((pid, parse_process(&String::from_utf8_lossy(&stat), page)?))
        })
        .collect()
}

/// Processes shown for each of processor and memory.
const TOP: usize = 8;

/// The processes with the highest use of the processor, then those with the
/// most memory. `total`: processor time of the period in clock ticks.
fn top_processes(
    now: &HashMap<u32, Process>,
    prev: &HashMap<u32, Process>,
    total: f64,
) -> Vec<ProcessUse> {
    let mut all: Vec<ProcessUse> = now
        .iter()
        .map(|(pid, p)| {
            // The number of a process that ended can be given to a new one.
            let before = prev.get(pid).filter(|b| b.started == p.started);
            let ticks = p.ticks.saturating_sub(before.map_or(0, |b| b.ticks));
            ProcessUse {
                pid: *pid,
                name: p.name.clone(),
                cpu: percent(ticks as f64, total),
                memory_bytes: p.memory_bytes,
            }
        })
        .collect();
    all.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(a.pid.cmp(&b.pid)));
    let mut out: Vec<ProcessUse> = all
        .iter()
        .take(TOP)
        .filter(|p| p.cpu > 0.0)
        .cloned()
        .collect();
    all.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes).then(a.pid.cmp(&b.pid)));
    for p in all.into_iter().take(TOP).filter(|p| p.memory_bytes > 0) {
        if !out.iter().any(|o| o.pid == p.pid) {
            out.push(p);
        }
    }
    out
}

/// The processes with the highest use of the processor during `sample`, and
/// those with the most memory, as text. Names only: arguments can hold
/// passwords. Empty when nothing can be read.
pub async fn busiest(sample: Duration, top: usize) -> String {
    let (before, start) = (processes(), Instant::now());
    tokio::time::sleep(sample).await;
    let now = processes();
    let ticks = start.elapsed().as_secs_f64() * rustix::param::clock_ticks_per_second() as f64;
    let mut all: Vec<(u32, &Process, f64)> = now
        .iter()
        .map(|(pid, p)| {
            let old = before.get(pid).filter(|b| b.started == p.started);
            let used = p.ticks.saturating_sub(old.map_or(0, |b| b.ticks));
            (*pid, p, used as f64 * 100.0 / ticks)
        })
        .collect();
    if all.is_empty() {
        return String::new();
    }
    let line = |(pid, p, cpu): &(u32, &Process, f64)| {
        let mib = p.memory_bytes / (1024 * 1024);
        format!("{cpu:>6.1} %  {mib:>8} MiB  {pid:>8}  {}\n", p.name)
    };
    all.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    let mut out = format!(
        "Highest CPU use in the last {:.0} seconds (100 % is one core): CPU, memory, process id, name\n",
        sample.as_secs_f64()
    );
    let busy: Vec<String> = all
        .iter()
        .filter(|p| p.2 > 0.0)
        .take(top)
        .map(line)
        .collect();
    out.push_str(&if busy.is_empty() {
        "none\n".into()
    } else {
        busy.concat()
    });
    all.sort_by(|a, b| b.1.memory_bytes.cmp(&a.1.memory_bytes).then(a.0.cmp(&b.0)));
    out.push_str("Highest memory use\n");
    out.extend(all.iter().take(top).map(line));
    out
}

/// What the kernel counted since boot, from `/proc/stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct KernelCounters {
    context_switches: u64,
    interrupts: u64,
    processes_started: u64,
    booted_at: i64,
    blocked: u32,
}

fn parse_kernel(stat: &str) -> Option<KernelCounters> {
    // The first number of `intr` is the total; one for each interrupt follows.
    let first = |name: &str| {
        stat.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
            .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
    };
    Some(KernelCounters {
        context_switches: first("ctxt")?,
        interrupts: first("intr")?,
        processes_started: first("processes")?,
        booted_at: first("btime")?.try_into().ok()?,
        blocked: first("procs_blocked")?.try_into().ok()?,
    })
}

/// (running, all) processes and threads: the fourth field of `/proc/loadavg`.
fn parse_tasks(loadavg: &str) -> Option<(u32, u32)> {
    let (running, all) = loadavg.split_whitespace().nth(3)?.split_once('/')?;
    Some((running.parse().ok()?, all.parse().ok()?))
}

/// (open, most) files, from `/proc/sys/fs/file-nr`.
fn parse_open_files(text: &str) -> Option<(u64, u64)> {
    let mut f = text.split_whitespace().map(|v| v.parse().ok());
    let (open, unused, max) = (f.next()??, f.next()??, f.next()??);
    Some((u64::saturating_sub(open, unused), max))
}

/// Sessions of people, from the files of systemd-logind. Its own, those of
/// services and those that are closing do not count.
fn is_user_session(file: &str) -> bool {
    let has = |line: &str| file.lines().any(|l| l == line);
    (has("CLASS=user") || has("CLASS=user-early")) && !has("STATE=closing")
}

fn users(dir: &Path) -> Option<u32> {
    let n = fs::read_dir(dir)
        .ok()?
        .flatten()
        // Next to each session there can be a named pipe, and reading that
        // would wait until the user logs out.
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| fs::read_to_string(e.path()).is_ok_and(|t| is_user_session(&t)))
        .count();
    n.try_into().ok()
}

/// `None` when the kernel does not offer one of the figures.
fn system_usage(now: &Reading, prev: &Reading, secs: f64) -> Option<SystemUsage> {
    let read = |p: &str| fs::read_to_string(p).ok();
    let limit = |p: &str| read(p)?.trim().parse::<u32>().ok();
    let (n, p) = (now.kernel?, prev.kernel?);
    let (tasks_running, tasks) = parse_tasks(&read("/proc/loadavg")?)?;
    let (open_files, open_files_max) = parse_open_files(&read("/proc/sys/fs/file-nr")?)?;
    let per_sec = |a: u64, b: u64| round(a.saturating_sub(b) as f64 / secs);
    Some(SystemUsage {
        tasks,
        // Whichever is reached first.
        tasks_max: limit("/proc/sys/kernel/pid_max")?
            .min(limit("/proc/sys/kernel/threads-max").unwrap_or(u32::MAX)),
        tasks_running,
        tasks_blocked: n.blocked,
        processes: now.processes.len().try_into().ok()?,
        processes_started: per_sec(n.processes_started, p.processes_started),
        context_switches: per_sec(n.context_switches, p.context_switches),
        interrupts: per_sec(n.interrupts, p.interrupts),
        open_files,
        open_files_max,
        boot_id: read("/proc/sys/kernel/random/boot_id")?.trim().to_owned(),
        booted_at: n.booted_at,
        users: users(Path::new("/run/systemd/sessions")),
        accounts_sha256: fs::read("/etc/passwd")
            .ok()
            .map(|t| hex::encode(Sha256::digest(t))),
        read_only: system::unexpected_read_only(),
    })
}

struct Reading {
    at: Instant,
    kernel: Option<KernelCounters>,
    cpu: CpuTicks,
    cores: HashMap<u32, CpuTicks>,
    disks: HashMap<String, DiskCounters>,
    interfaces: HashMap<String, NetCounters>,
    tcp: Option<(u32, u64, u64)>,
    oom_kills: Option<u64>,
    processes: HashMap<u32, Process>,
    containers: HashMap<String, containers::Counters>,
}

impl Reading {
    fn now() -> Option<Self> {
        let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
        let stat = read("/proc/stat");
        let (cpu, cores) = parse_stat(&stat)?;
        let mut disks = parse_diskstats(&read("/proc/diskstats"));
        disks.retain(|name, _| is_disk(name));
        let mut interfaces = parse_net_dev(&read("/proc/net/dev"));
        interfaces.retain(|name, _| is_shown_interface(name));
        Some(Self {
            at: Instant::now(),
            kernel: parse_kernel(&stat),
            cpu,
            cores,
            disks,
            interfaces,
            tcp: parse_tcp(&read("/proc/net/snmp")),
            // Kernels before 4.13 do not count them.
            oom_kills: counter(&read("/proc/vmstat"), "oom_kill"),
            processes: processes(),
            containers: containers::read(),
        })
    }
}

fn disk_rates(now: &Reading, prev: &Reading, secs: f64) -> Vec<DiskRate> {
    let mut out: Vec<DiskRate> = now
        .disks
        .iter()
        .filter_map(|(name, n)| {
            let p = prev.disks.get(name)?;
            let d = |a: u64, b: u64| a.saturating_sub(b) as f64;
            let requests = d(n.reads, p.reads) + d(n.writes, p.writes);
            Some(DiskRate {
                name: name.clone(),
                // diskstats counts sectors of 512 bytes on every disk.
                read_bytes: (d(n.sectors_read, p.sectors_read) * 512.0 / secs) as u64,
                written_bytes: (d(n.sectors_written, p.sectors_written) * 512.0 / secs) as u64,
                reads: round(d(n.reads, p.reads) / secs),
                writes: round(d(n.writes, p.writes) / secs),
                busy: percent(d(n.busy_ms, p.busy_ms), secs * 1000.0),
                latency_ms: (requests > 0.0)
                    .then(|| round(d(n.request_ms, p.request_ms) / requests)),
                queue: round(d(n.weighted_ms, p.weighted_ms) / (secs * 1000.0)),
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.truncate(MAX_DEVICES);
    out
}

fn interface_rates(now: &Reading, prev: &Reading, secs: f64) -> Vec<InterfaceRate> {
    let mut out: Vec<InterfaceRate> = now
        .interfaces
        .iter()
        .filter_map(|(name, n)| {
            let p = prev.interfaces.get(name)?;
            let d = |a: u64, b: u64| a.saturating_sub(b) as f64 / secs;
            let sys = Path::new("/sys/class/net").join(name);
            Some(InterfaceRate {
                name: name.clone(),
                up: fs::read_to_string(sys.join("operstate")).is_ok_and(|s| s.trim() == "up"),
                physical: sys.join("device").exists(),
                rx_bytes: d(n.rx_bytes, p.rx_bytes) as u64,
                tx_bytes: d(n.tx_bytes, p.tx_bytes) as u64,
                rx_packets: round(d(n.rx_packets, p.rx_packets)),
                tx_packets: round(d(n.tx_packets, p.tx_packets)),
                errors: round(d(n.errors, p.errors)),
                drops: round(d(n.drops, p.drops)),
                // -1 or an error when there is no link, or no known speed.
                speed_mbps: fs::read_to_string(sys.join("speed"))
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .filter(|s| *s > 0),
            })
        })
        .collect();
    out.sort_by(|a, b| (!a.physical, &a.name).cmp(&(!b.physical, &b.name)));
    out.truncate(MAX_DEVICES);
    out
}

fn sample(
    now: &Reading,
    prev: &Reading,
    names: &HashMap<String, String>,
    at: i64,
) -> Option<MetricSample> {
    let secs = now.at.duration_since(prev.at).as_secs_f64();
    let cpu = now.cpu.since(prev.cpu);
    if secs < 1.0 || cpu.total() == 0.0 {
        return None;
    }
    let mut core_ids: Vec<&u32> = now.cores.keys().collect();
    core_ids.sort();
    let mut memory = memory(&fs::read_to_string("/proc/meminfo").ok()?)?;
    memory.oom_kills = now
        .oom_kills
        .zip(prev.oom_kills)
        .map(|(n, p)| n.saturating_sub(p).try_into().unwrap_or(u32::MAX));
    let containers = containers::usage(
        &now.containers,
        &prev.containers,
        names,
        secs,
        now.cores.len(),
        memory.total_bytes,
    );
    Some(MetricSample {
        at,
        period_secs: secs.round() as u32,
        cpu: CpuUsage {
            used: cpu.used(),
            user: percent(cpu.user as f64, cpu.total()),
            system: percent(cpu.system as f64, cpu.total()),
            iowait: percent(cpu.iowait as f64, cpu.total()),
            steal: percent(cpu.steal as f64, cpu.total()),
            cores: core_ids
                .into_iter()
                .filter_map(|n| Some(now.cores[n].since(*prev.cores.get(n)?).used()))
                .take(MAX_CORES)
                .collect(),
        },
        load_average: system::load_average(),
        memory,
        pressure: pressure(),
        disks: disk_rates(now, prev, secs),
        filesystems: filesystems(),
        interfaces: interface_rates(now, prev, secs),
        tcp: now.tcp.map(|(established, sent, again)| TcpUsage {
            established,
            retransmitted: prev.tcp.and_then(|(_, s, a)| {
                let sent = sent.saturating_sub(s);
                (sent > 0).then(|| percent(again.saturating_sub(a) as f64, sent as f64))
            }),
        }),
        processes: top_processes(&now.processes, &prev.processes, cpu.total()),
        system: system_usage(now, prev, secs),
        containers,
    })
}

fn filesystems() -> Vec<FilesystemUsage> {
    system::local_writable()
        .into_iter()
        .map(|(mount_point, filesystem, st, block)| FilesystemUsage {
            mount_point,
            filesystem,
            total_bytes: st.f_blocks.saturating_mul(block),
            used_bytes: st.f_blocks.saturating_sub(st.f_bfree).saturating_mul(block),
            available_bytes: st.f_bavail.saturating_mul(block),
            inodes_total: st.f_files,
            inodes_used: st.f_files.saturating_sub(st.f_ffree),
        })
        .collect()
}

/// Takes samples and keeps them until the server has them.
#[derive(Default)]
pub struct Recorder {
    prev: Option<Reading>,
    waiting: VecDeque<MetricSample>,
    names: ContainerNames,
}

/// How often the names of containers are asked for again, in case one was
/// renamed or could not be found.
const NAMES_AGAIN: Duration = Duration::from_secs(600);
const NAMES_TIMEOUT: Duration = Duration::from_secs(5);

type Names = Option<HashMap<String, String>>;

/// Names by container id. Docker is asked when a container appears, and in a
/// task of its own: one that hangs must not hold up the samples.
#[derive(Default)]
struct ContainerNames {
    known: HashMap<String, String>,
    /// Containers that were there when Docker answered last.
    seen: HashSet<String>,
    answered: Option<Instant>,
    /// The question that is under way, and the containers that ran then.
    asking: Option<(oneshot::Receiver<Names>, HashSet<String>)>,
}

impl ContainerNames {
    fn wants(&self, running: &HashMap<String, containers::Counters>) -> bool {
        !running.is_empty()
            && (self.answered.is_none_or(|t| t.elapsed() >= NAMES_AGAIN)
                || running.keys().any(|id| !self.seen.contains(id)))
    }

    /// Without an answer the names from before still hold, and the next
    /// sample asks again.
    fn learn(&mut self, ran: HashSet<String>, names: Names) {
        if let Some(names) = names {
            self.known.extend(names);
            self.seen = ran;
            self.answered = Some(Instant::now());
        }
    }

    fn update(&mut self, running: &HashMap<String, containers::Counters>) {
        if let Some((mut answer, ran)) = self.asking.take() {
            match answer.try_recv() {
                Ok(names) => self.learn(ran, names),
                Err(oneshot::error::TryRecvError::Empty) => self.asking = Some((answer, ran)),
                Err(oneshot::error::TryRecvError::Closed) => {}
            }
        }
        self.known.retain(|id, _| running.contains_key(id));
        if self.asking.is_none() && self.wants(running) {
            let (tx, rx) = oneshot::channel();
            tokio::spawn(async move {
                let _ = tx.send(docker::names(NAMES_TIMEOUT).await);
            });
            self.asking = Some((rx, running.keys().cloned().collect()));
        }
    }
}

impl Recorder {
    /// Read the counters; from the second reading on this gives a sample.
    pub fn record(&mut self, at: i64) {
        let Some(now) = Reading::now() else {
            return;
        };
        self.names.update(&now.containers);
        let known = &self.names.known;
        if let Some(s) = self.prev.as_ref().and_then(|p| sample(&now, p, known, at)) {
            if self.waiting.len() == MAX_SAMPLES {
                self.waiting.pop_front();
            }
            // Only the newest sample is kept in detail.
            if let Some(older) = self.waiting.back_mut() {
                older.processes.clear();
            }
            self.waiting.push_back(s);
        }
        self.prev = Some(now);
    }

    pub fn waiting(&self) -> Vec<MetricSample> {
        self.waiting.iter().cloned().collect()
    }

    /// Forget the oldest `n` samples: the server has them.
    pub fn delivered(&mut self, n: usize) {
        self.waiting.drain(..n.min(self.waiting.len()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_time_becomes_percent() {
        let (all, cores) = parse_stat(
            "cpu  100 10 40 800 30 5 5 10 7 0\ncpu0 50 5 20 400 15 3 2 5 0 0\ncpu2 50 5 20 400 15 2 3 5 0 0\nintr 5\n",
        )
        .expect("stat");
        assert_eq!(
            all,
            CpuTicks {
                user: 110,
                system: 50,
                idle: 800,
                iowait: 30,
                steal: 10
            }
        );
        assert_eq!(all.used(), 17.0);
        assert_eq!(cores.len(), 2);
        assert!(cores.contains_key(&2), "core 1 is offline");
        // iowait may go backwards.
        let later = CpuTicks {
            iowait: 29,
            idle: 900,
            ..all
        };
        assert_eq!(later.since(all).used(), 0.0);
        assert!(parse_stat("intr 5\n").is_none());
    }

    #[test]
    fn docker_is_asked_only_when_a_container_appears() {
        let running = |ids: &[&str]| -> HashMap<String, containers::Counters> {
            ids.iter()
                .map(|i| ((*i).to_owned(), containers::Counters::default()))
                .collect()
        };
        let ids =
            |ids: &[&str]| -> HashSet<String> { ids.iter().map(|i| (*i).to_owned()).collect() };
        let named = |id: &str| HashMap::from([(id.to_owned(), format!("name-{id}"))]);
        let mut n = ContainerNames::default();
        assert!(!n.wants(&running(&[])), "no container, no question");
        assert!(n.wants(&running(&["a"])));
        n.learn(ids(&["a"]), Some(named("a")));
        assert!(!n.wants(&running(&["a"])));
        assert!(n.wants(&running(&["a", "b"])));
        n.learn(ids(&["a", "b"]), None);
        assert!(n.wants(&running(&["a", "b"])), "no answer: ask again");
        // One that Docker does not know is not asked for every minute.
        n.learn(ids(&["a", "b"]), Some(HashMap::new()));
        assert!(!n.wants(&running(&["a", "b"])));
        assert_eq!(n.known["a"], "name-a");
        n.known.extend(named("b"));
        n.update(&running(&["b"]));
        assert_eq!(n.known, named("b"), "one that ended is forgotten");
    }

    #[test]
    fn disk_counters_become_rates() {
        let read = |secs: u64, stats: &str| Reading {
            at: start() + std::time::Duration::from_secs(secs),
            kernel: None,
            cpu: CpuTicks::default(),
            cores: HashMap::new(),
            disks: parse_diskstats(stats),
            interfaces: HashMap::new(),
            tcp: None,
            oom_kills: None,
            processes: HashMap::new(),
            containers: HashMap::new(),
        };
        let a = read(
            0,
            "   8  0 sda 100 0 2000 50 10 0 400 30 0 1000 80 0 0 0 0\n",
        );
        let b = read(
            10,
            "   8  0 sda 200 0 22000 250 110 0 2400 130 0 6000 5080 0 0 0 0\n 8 16 sdb 1 0 1 1 1 0 1 1 0 1 1\n",
        );
        let rates = disk_rates(&b, &a, 10.0);
        assert_eq!(
            rates,
            [DiskRate {
                name: "sda".into(),
                read_bytes: 20_000 * 512 / 10,
                written_bytes: 2_000 * 512 / 10,
                reads: 10.0,
                writes: 10.0,
                busy: 50.0,
                latency_ms: Some(1.5),
                queue: 0.5,
            }],
            "a disk that has just appeared has no rate yet"
        );
        // No request: no latency. Counters reset: no rate below zero.
        assert_eq!(disk_rates(&b, &b, 10.0)[0].latency_ms, None);
        assert_eq!(disk_rates(&a, &b, 10.0)[0].read_bytes, 0);
    }

    #[test]
    fn processes_are_ranked_by_what_they_used_in_the_period() {
        let stat = |name: &str, user: u64, started: u64, pages: u64| {
            format!(
                "7 ({name}) S 1 7 7 0 -1 4 9 9 9 9 {user} 0 0 0 20 0 1 0 {started} 99 {pages} 1 1\n"
            )
        };
        let p = |s: &str| parse_process(s, 4096).expect("process");
        assert_eq!(
            p(&stat("a) (b", 30, 5, 2)),
            Process {
                name: "a) (b".into(),
                ticks: 30,
                started: 5,
                memory_bytes: 8192
            }
        );
        assert!(parse_process("7 (x", 1).is_none());
        assert!(parse_process("7 (x) S 1", 1).is_none());
        let prev = HashMap::from([
            (1, p(&stat("old", 1000, 5, 1))),
            (2, p(&stat("gone", 900, 6, 1))),
        ]);
        let now = HashMap::from([
            (1, p(&stat("old", 1010, 5, 1))),
            // A new process with the number of one that ended.
            (2, p(&stat("new", 50, 80, 1))),
            (3, p(&stat("big", 0, 7, 500))),
        ]);
        let top = top_processes(&now, &prev, 100.0);
        let seen: Vec<_> = top.iter().map(|t| (t.name.as_str(), t.cpu)).collect();
        assert_eq!(seen, [("new", 50.0), ("old", 10.0), ("big", 0.0)]);
    }

    fn start() -> Instant {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *START.get_or_init(Instant::now)
    }

    #[test]
    fn network_files_are_parsed() {
        let dev = "Inter-|   Receive                                                |  Transmit\n \
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
             lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n  \
             eth0:1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n";
        let v = parse_net_dev(dev);
        assert_eq!(v.len(), 2);
        assert_eq!(
            v["eth0"],
            NetCounters {
                rx_bytes: 1000,
                rx_packets: 10,
                tx_bytes: 2000,
                tx_packets: 20,
                errors: 4,
                drops: 6
            }
        );
        let snmp = "Ip: Forwarding\nIp: 1\nTcp: RtoAlgorithm CurrEstab InSegs OutSegs RetransSegs\nTcp: 1 7 100 200 3\nUdp: x\nUdp: 1\n";
        assert_eq!(parse_tcp(snmp), Some((7, 200, 3)));
        assert_eq!(parse_tcp("Ip: 1\n"), None);
    }

    #[test]
    fn pressure_memory_and_counters_are_parsed() {
        let psi = "some avg10=1.00 avg60=2.50 avg300=3.00 total=9\nfull avg10=0.00 avg60=0.25 avg300=0.00 total=1\n";
        assert_eq!(parse_pressure(psi), (Some(2.5), Some(0.25)));
        // Kernels before 5.13 have no `full` line for the processor.
        assert_eq!(parse_pressure("some avg60=1.0\n"), (Some(1.0), None));
        let m = memory("MemTotal: 100 kB\nMemAvailable: 40 kB\nSwapTotal: 10 kB\nSwapFree: 4 kB\n")
            .expect("memory");
        assert_eq!((m.swap_total_bytes, m.swap_used_bytes), (10_240, 6_144));
        assert!(memory("").is_none());
        assert_eq!(counter("oom_kill_x 9\noom_kill 3\n", "oom_kill"), Some(3));
        assert_eq!(counter("", "oom_kill"), None);
    }

    #[test]
    fn system_files_are_parsed() {
        let stat = "cpu 1 2 3 4 5 6 7 8\nintr 900 1 2 3\nctxt 5000\nbtime 1700000000\n\
            processes 70\nprocs_running 2\nprocs_blocked 1\nsoftirq 5 1\n";
        assert_eq!(
            parse_kernel(stat),
            Some(KernelCounters {
                context_switches: 5000,
                interrupts: 900,
                processes_started: 70,
                booted_at: 1_700_000_000,
                blocked: 1
            })
        );
        assert_eq!(parse_kernel("ctxt 1\n"), None);
        assert_eq!(parse_tasks("0.1 0.2 0.3 3/412 999\n"), Some((3, 412)));
        assert_eq!(parse_tasks("0.1 0.2 0.3\n"), None);
        assert_eq!(
            parse_open_files("2100\t100\t9223372036854775807\n"),
            Some((2000, i64::MAX as u64))
        );
        assert_eq!(parse_open_files("x\n"), None);
        assert!(is_user_session("UID=0\nSTATE=active\nCLASS=user\n"));
        assert!(!is_user_session("STATE=closing\nCLASS=user\n"));
        assert!(!is_user_session("STATE=active\nCLASS=greeter\n"));
        assert!(!is_user_session("STATE=active\nCLASS=manager\n"));
    }

    #[test]
    fn sessions_are_counted_without_waiting_for_their_pipes() {
        let dir = tempfile::tempdir().expect("dir");
        fs::write(dir.path().join("5"), "STATE=active\nCLASS=user\n").expect("session");
        let pipe = dir.path().join("5.ref");
        rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, rustix::fs::Mode::RWXU).expect("pipe");
        assert_eq!(users(dir.path()), Some(1));
        assert_eq!(users(&dir.path().join("none")), None);
    }

    // Within a runtime: on a build host with containers it asks Docker.
    #[tokio::test]
    async fn records_the_build_host_and_keeps_undelivered_samples() {
        let mut r = Recorder::default();
        r.record(1);
        assert!(r.waiting().is_empty(), "nothing to compare with yet");
        std::thread::sleep(Duration::from_millis(1100));
        r.record(2);
        let s = r.waiting().pop().expect("a sample");
        assert_eq!(s.validate(), Ok(()));
        assert!(s.memory.total_bytes > 0 && !s.cpu.cores.is_empty());
        assert!(!s.processes.is_empty(), "this test runs in one");
        let y = s.system.as_ref().expect("system");
        assert!(y.tasks > 0 && y.tasks <= y.tasks_max && y.processes > 0);
        assert!(y.booted_at > 0 && y.boot_id.len() == 36);
        assert_eq!(y.accounts_sha256.as_ref().map(String::len), Some(64));
        for at in 0..200 {
            r.waiting.push_back(MetricSample { at, ..s.clone() });
            if r.waiting.len() > MAX_SAMPLES {
                r.waiting.pop_front();
            }
        }
        r.delivered(MAX_SAMPLES - 1);
        assert_eq!(r.waiting().len(), 1);
        assert_eq!(r.waiting()[0].at, 199, "the newest is kept");
        r.delivered(5);
        assert!(r.waiting().is_empty());
    }
}
