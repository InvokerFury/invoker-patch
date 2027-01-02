//! Host facts read from procfs and sysfs. No commands are executed here.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, bail};
use invoker_agent_protocol::identity::{MAX_MAC_ADDRESSES, usable_vm_uuid};
use invoker_agent_protocol::{CpuInfo, DiskInfo, HostIdentity, Instance, MAX_ADDRESSES, MAX_DISKS};
use uuid::Uuid;

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// The name in `/etc/hostname`, which may start with comments.
pub fn static_hostname() -> Option<String> {
    fs::read_to_string("/etc/hostname")
        .ok()?
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
}

/// The name of the host now, also when it changed while the agent runs.
///
/// Units before 0.11 have `ProtectHostname=yes`: there the running name stays
/// as it was when the agent started, but `/etc/hostname` shows a new one.
pub fn hostname() -> String {
    static AT_START: OnceLock<Option<String>> = OnceLock::new();
    let configured = static_hostname();
    let before = AT_START.get_or_init(|| configured.clone());
    pick_hostname(
        read_trim("/proc/sys/kernel/hostname"),
        configured,
        before.as_deref(),
    )
}

fn pick_hostname(
    running: Option<String>,
    configured: Option<String>,
    configured_at_start: Option<&str>,
) -> String {
    let changed = configured.is_some() && configured.as_deref() != configured_at_start;
    let (first, second) = if changed {
        (configured, running)
    } else {
        (running, configured)
    };
    first.or(second).unwrap_or_else(|| "localhost".into())
}

fn in_container() -> bool {
    Path::new("/run/systemd/container").exists()
        || Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
}

/// UUID that the firmware gives this (virtual) machine. Only root can read it.
/// A container would see the one of the machine it runs on.
fn vm_uuid(container: bool) -> Option<Uuid> {
    if container {
        return None;
    }
    ["/sys/class/dmi/id/product_uuid", "/sys/hypervisor/uuid"]
        .iter()
        .filter_map(|p| read_trim(p))
        .filter_map(|s| Uuid::parse_str(&s).ok())
        .find_map(usable_vm_uuid)
}

/// What runs this machine, from the names in its firmware.
fn hypervisor_from(vendor: &str, product: &str, cpu_flag: bool) -> &'static str {
    let (v, p) = (vendor.to_lowercase(), product.to_lowercase());
    let has = |s: &str| v.contains(s) || p.contains(s);
    if has("vmware") {
        "vmware"
    } else if v.contains("microsoft") && p.contains("virtual machine") {
        "hyperv"
    } else if has("virtualbox") || has("innotek") {
        "virtualbox"
    } else if has("amazon ec2") {
        // Also on their physical machines, which have no such flag.
        if cpu_flag { "amazon" } else { "none" }
    } else if has("google") && cpu_flag {
        "google"
    } else if has("xen") {
        "xen"
    } else if has("qemu") || has("kvm") || has("bochs") {
        "kvm"
    } else if cpu_flag {
        "other"
    } else {
        "none"
    }
}

fn hypervisor(container: bool) -> String {
    if container {
        return "container".into();
    }
    let read = |n: &str| read_trim(&format!("/sys/class/dmi/id/{n}")).unwrap_or_default();
    let flag = fs::read_to_string("/proc/cpuinfo").is_ok_and(|t| {
        t.lines()
            .any(|l| l.starts_with("flags") && l.split_whitespace().any(|f| f == "hypervisor"))
    });
    hypervisor_from(&read("sys_vendor"), &read("product_name"), flag).into()
}

/// Of the network cards: bridges, bonds and container interfaces have no
/// device behind them, and some change with every start.
fn mac_addresses(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("device").exists())
        .filter_map(|p| fs::read_to_string(p.join("address")).ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|m| m.len() == 17 && m != "00:00:00:00:00:00")
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_MAC_ADDRESSES);
    out
}

fn boot_id() -> Option<Uuid> {
    Uuid::parse_str(&read_trim("/proc/sys/kernel/random/boot_id")?).ok()
}

pub fn identity() -> HostIdentity {
    let container = in_container();
    HostIdentity {
        boot_id: boot_id(),
        vm_uuid: vm_uuid(container),
        hypervisor: Some(hypervisor(container)),
        static_hostname: static_hostname()
            .filter(|h| h.len() <= 253 && !h.chars().any(char::is_control)),
        mac_addresses: mac_addresses(Path::new("/sys/class/net")),
    }
}

/// The running system, for [`invoker_agent_protocol::headers::INSTANCE`].
/// `None` without a boot id or machine-id: the server then goes by the
/// certificate alone.
pub fn instance() -> Option<Instance> {
    static NAME: OnceLock<String> = OnceLock::new();
    let vm_uuid = vm_uuid(in_container());
    let i = Instance {
        boot_id: boot_id()?,
        machine_id: machine_id().ok()?,
        vm_uuid,
        // Without a UUID the server tells systems apart by their name, so it
        // must not change while this one runs.
        hostname: Some(match vm_uuid {
            Some(_) => hostname(),
            None => NAME.get_or_init(hostname).clone(),
        }),
    };
    // A name that is no host name is left out.
    Some(match i.validate() {
        Ok(()) => i,
        Err(_) => Instance {
            hostname: None,
            ..i
        },
    })
}

/// FQDN only when the configured hostname is already qualified; the agent
/// does not do DNS lookups to guess one.
pub fn fqdn(hostname: &str) -> Option<String> {
    hostname.contains('.').then(|| hostname.to_owned())
}

pub fn machine_id() -> anyhow::Result<String> {
    let id = read_trim("/etc/machine-id")
        .or_else(|| read_trim("/var/lib/dbus/machine-id"))
        .context("no machine-id found")?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("machine-id is not 32 hex characters");
    }
    Ok(id.to_ascii_lowercase())
}

pub fn kernel_version() -> String {
    read_trim("/proc/sys/kernel/osrelease").unwrap_or_default()
}

/// Kernel architecture names as package managers use them.
pub fn architecture() -> String {
    std::env::consts::ARCH.to_owned()
}

pub fn parse_cpuinfo(text: &str) -> CpuInfo {
    let mut model = String::new();
    let mut cores = 0u32;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        if k == "processor" {
            cores += 1;
        } else if model.is_empty() && matches!(k, "model name" | "Model" | "cpu model" | "Hardware")
        {
            model = v.trim().to_owned();
        }
    }
    CpuInfo {
        model,
        logical_cores: cores,
    }
}

pub fn cpu() -> CpuInfo {
    let mut info = fs::read_to_string("/proc/cpuinfo")
        .map(|t| parse_cpuinfo(&t))
        .unwrap_or_default();
    if info.logical_cores == 0 {
        info.logical_cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
    }
    info
}

/// (MemTotal, MemAvailable) in bytes.
pub fn parse_meminfo(text: &str) -> (u64, u64) {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|rest| {
                rest.trim_start_matches(':')
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .map(|kib| kib * 1024)
    };
    let total = field("MemTotal").unwrap_or(0);
    let avail = field("MemAvailable")
        .or_else(|| field("MemFree"))
        .unwrap_or(0);
    (total, avail)
}

pub fn memory() -> (u64, u64) {
    fs::read_to_string("/proc/meminfo")
        .map(|t| parse_meminfo(&t))
        .unwrap_or((0, 0))
}

const DISK_FILESYSTEMS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "vfat", "nfs",
    "nfs4", "cifs",
];
const NETWORK_FILESYSTEMS: &[&str] = &["nfs", "nfs4", "cifs"];

/// Decode the octal escapes used in /proc/mounts (`\040` for space).
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// (device, mount point, filesystem) of real, local or network disks.
pub fn parse_mounts(text: &str) -> Vec<(String, String, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let (Some(dev), Some(mnt), Some(fs)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if !DISK_FILESYSTEMS.contains(&fs) {
            continue;
        }
        // Bind mounts and btrfs subvolumes repeat the same device.
        if !seen.insert(dev.to_owned()) {
            continue;
        }
        out.push((dev.to_owned(), unescape_mount(mnt), fs.to_owned()));
        if out.len() >= MAX_DISKS {
            break;
        }
    }
    out
}

/// Devices whose filesystem itself is read-only, from `/proc/self/mountinfo`.
/// The sandbox of the agent's unit shows every mount as read-only in
/// `/proc/self/mounts`, so only the options of the filesystem count.
fn read_only_devices(mountinfo: &str) -> HashSet<&str> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let mut f = line.split_once(" - ")?.1.split_whitespace().skip(1);
            let (dev, options) = (f.next()?, f.next()?);
            options.split(',').any(|o| o == "ro").then_some(dev)
        })
        .collect()
}

/// Mount points in `fstab` whose filesystem is read-only although their line
/// does not ask for it. The kernel does that after a disk error.
fn parse_unexpected_read_only(mountinfo: &str, fstab: &str) -> Vec<String> {
    let writable: HashSet<(String, &str)> = fstab
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split_whitespace().skip(1);
            let (mount, fs, options) = (f.next()?, f.next()?, f.next().unwrap_or("defaults"));
            (DISK_FILESYSTEMS.contains(&fs)
                && !NETWORK_FILESYSTEMS.contains(&fs)
                && !options.split(',').any(|o| o == "ro"))
            .then(|| (unescape_mount(mount), fs))
        })
        .collect();
    let mut out: Vec<String> = mountinfo
        .lines()
        .filter_map(|l| {
            let (mount, fs) = l.split_once(" - ")?;
            let mount = unescape_mount(mount.split_whitespace().nth(4)?);
            let mut f = fs.split_whitespace();
            let (kind, options) = (f.next()?, f.nth(1)?);
            // Another filesystem can be mounted there: an image, or the
            // overlay of a system that is read-only by design.
            let wanted = (mount, kind);
            (options.split(',').any(|o| o == "ro") && writable.contains(&wanted))
                .then_some(wanted.0)
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_DISKS);
    out
}

pub fn unexpected_read_only() -> Vec<String> {
    let read = |p| fs::read_to_string(p).unwrap_or_default();
    parse_unexpected_read_only(&read("/proc/self/mountinfo"), &read("/etc/fstab"))
}

/// Local filesystems that can fill up. Asking a network filesystem can hang
/// for as long as its server is away, and a read-only one is full by design.
pub fn local_writable() -> Vec<(String, String, rustix::fs::StatVfs, u64)> {
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let read_only = read_only_devices(&info);
    statvfs_where(|dev, fs| !NETWORK_FILESYSTEMS.contains(&fs) && !read_only.contains(dev))
}

/// (mount point, filesystem, statistics, block size) of the disks for which
/// `wanted(device, filesystem)` holds.
fn statvfs_where(
    wanted: impl Fn(&str, &str) -> bool,
) -> Vec<(String, String, rustix::fs::StatVfs, u64)> {
    let text = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    parse_mounts(&text)
        .into_iter()
        .filter(|(dev, _, fs)| wanted(dev, fs))
        .filter_map(|(_, mount_point, filesystem)| {
            let st = rustix::fs::statvfs(mount_point.as_str()).ok()?;
            let block = if st.f_frsize > 0 {
                st.f_frsize
            } else {
                st.f_bsize
            };
            Some((mount_point, filesystem, st, block))
        })
        .collect()
}

pub fn disks() -> Vec<DiskInfo> {
    statvfs_where(|_, _| true)
        .into_iter()
        .map(|(mount_point, filesystem, st, block)| DiskInfo {
            total_bytes: st.f_blocks.saturating_mul(block),
            available_bytes: st.f_bavail.saturating_mul(block),
            mount_point,
            filesystem,
        })
        .collect()
}

/// Non-loopback, non-link-local addresses.
pub fn ip_addresses() -> Vec<String> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out: Vec<String> = ifaces
        .into_iter()
        .filter(|i| !i.is_loopback())
        .map(|i| i.ip())
        .filter(|ip| match ip {
            std::net::IpAddr::V4(v4) => !v4.is_link_local(),
            std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
        })
        .map(|ip| ip.to_string())
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_ADDRESSES);
    out
}

pub fn uptime_secs() -> u64 {
    read_trim("/proc/uptime")
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

pub fn load_average() -> [f32; 3] {
    let mut out = [0.0; 3];
    if let Some(s) = read_trim("/proc/loadavg") {
        for (slot, v) in out.iter_mut().zip(s.split_whitespace()) {
            *slot = v
                .parse::<f32>()
                .ok()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .unwrap_or(0.0);
        }
    }
    out
}

/// Resident set size of this process.
pub fn rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kib * 1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filesystem_that_turned_read_only_is_told_from_one_that_should_be() {
        let mountinfo = "22 1 8:1 / / rw - ext4 /dev/sda1 ro,errors=remount-ro\n\
            23 1 8:2 / /my\\040data ro - xfs /dev/sdb1 rw\n\
            24 1 8:3 / /srv rw - xfs /dev/sdc1 ro\n\
            25 1 8:4 / /usr rw - ext4 /dev/sdd1 ro\n\
            26 1 8:5 / /mnt rw - ext4 /dev/sde1 ro\n\
            27 1 0:9 / /image rw - overlay composefs ro\n";
        let fstab = "# / is here\nUUID=1 / ext4 errors=remount-ro 0 1\n/dev/sdb1 /my\\040data xfs defaults 0 0\n\
            /dev/sdc1 /srv xfs\n/dev/sdd1 /usr ext4 defaults,ro 0 0\n#/dev/sde1 /mnt ext4 defaults 0 0\n\
            /dev/sdf1 /image xfs defaults 0 0\n";
        assert_eq!(parse_unexpected_read_only(mountinfo, fstab), ["/", "/srv"]);
        assert!(parse_unexpected_read_only(mountinfo, "").is_empty());
    }

    #[test]
    fn a_new_host_name_shows_while_the_agent_runs() {
        let s = |v: &str| Some(v.to_owned());
        assert_eq!(pick_hostname(s("web"), s("web"), Some("web")), "web");
        // The name from DHCP wins over the configured one.
        assert_eq!(pick_hostname(s("dhcp"), s("web"), Some("web")), "dhcp");
        // Renamed: seen by the kernel, and only in the file.
        assert_eq!(pick_hostname(s("db"), s("db"), Some("web")), "db");
        assert_eq!(pick_hostname(s("web"), s("db"), Some("web")), "db");
        assert_eq!(pick_hostname(s("web"), None, Some("web")), "web");
        assert_eq!(pick_hostname(None, None, None), "localhost");
    }

    #[test]
    fn hypervisors() {
        for (vendor, product, flag, want) in [
            ("QEMU", "Standard PC (i440FX + PIIX, 1996)", true, "kvm"),
            ("VMware, Inc.", "VMware Virtual Platform", true, "vmware"),
            ("Microsoft Corporation", "Virtual Machine", true, "hyperv"),
            ("Microsoft Corporation", "Surface", false, "none"),
            ("Amazon EC2", "t3.micro", true, "amazon"),
            ("Google", "Google Compute Engine", true, "google"),
            ("Dell Inc.", "PowerEdge R640", false, "none"),
            ("Tencent Cloud", "CVM", true, "other"),
            ("", "", false, "none"),
        ] {
            assert_eq!(hypervisor_from(vendor, product, flag), want, "{vendor}");
        }
    }

    #[test]
    fn only_network_cards_have_an_address_that_counts() {
        let tmp = tempfile::tempdir().expect("tmp");
        for (name, mac, card) in [
            ("eth1", "BC:24:11:00:00:02\n", true),
            ("eth0", "bc:24:11:00:00:01\n", true),
            ("lo", "00:00:00:00:00:00\n", false),
            ("docker0", "02:42:ac:11:00:02\n", false),
            ("odd", "00:00:00:00:00:00\n", true),
        ] {
            let dir = tmp.path().join(name);
            fs::create_dir(&dir).expect("dir");
            fs::write(dir.join("address"), mac).expect("address");
            if card {
                fs::create_dir(dir.join("device")).expect("device");
            }
        }
        assert_eq!(
            mac_addresses(tmp.path()),
            ["bc:24:11:00:00:01", "bc:24:11:00:00:02"]
        );
        assert!(mac_addresses(&tmp.path().join("none")).is_empty());
    }

    #[test]
    fn cpuinfo_x86_and_arm() {
        let x86 = "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU\nprocessor\t: 1\nmodel name\t: Intel(R) Xeon(R) CPU\n";
        assert_eq!(
            parse_cpuinfo(x86),
            CpuInfo {
                model: "Intel(R) Xeon(R) CPU".into(),
                logical_cores: 2
            }
        );
        let arm = "processor\t: 0\nBogoMIPS\t: 50.00\nprocessor\t: 1\n\nModel\t: Raspberry Pi 4\n";
        assert_eq!(parse_cpuinfo(arm).logical_cores, 2);
        assert_eq!(parse_cpuinfo(arm).model, "Raspberry Pi 4");
    }

    #[test]
    fn meminfo() {
        let t = "MemTotal:       16303424 kB\nMemFree:          512000 kB\nMemAvailable:    8000000 kB\n";
        assert_eq!(parse_meminfo(t), (16303424 * 1024, 8000000 * 1024));
        assert_eq!(
            parse_meminfo("MemTotal: 10 kB\nMemFree: 4 kB\n"),
            (10240, 4096)
        );
    }

    #[test]
    fn a_read_only_mount_of_a_writable_filesystem_is_not_read_only() {
        // What ProtectSystem=strict makes of `/`, and an image that is.
        let info = "36 35 8:1 / / ro,relatime master:1 - ext4 /dev/sda1 rw,errors=remount-ro\n\
                    37 36 7:0 / /opt/image rw - ext4 /dev/loop0 ro,norecovery\n";
        assert_eq!(read_only_devices(info), HashSet::from(["/dev/loop0"]));
    }

    #[test]
    fn mounts_filter_and_unescape() {
        let t = "proc /proc proc rw 0 0\n\
                 /dev/sda1 / ext4 rw 0 0\n\
                 /dev/sda1 /var/lib/docker ext4 rw 0 0\n\
                 tmpfs /run tmpfs rw 0 0\n\
                 /dev/sdb1 /mnt/my\\040data xfs rw 0 0\n\
                 overlay /var/lib/containers overlay rw 0 0\n";
        let m = parse_mounts(t);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].1, "/");
        assert_eq!(
            m[1],
            ("/dev/sdb1".into(), "/mnt/my data".into(), "xfs".into())
        );
    }

    #[test]
    fn live_procfs_reads_work() {
        // Smoke test on the build host: these must not panic and should be plausible.
        assert!(!hostname().is_empty());
        assert!(cpu().logical_cores >= 1);
        assert!(memory().0 > 0);
        assert!(rss_bytes().is_some());
    }
}
