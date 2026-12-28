//! Host facts read from procfs and sysfs. No commands are executed here.

use std::collections::HashSet;
use std::fs;

use anyhow::{Context, bail};
use invoker_agent_protocol::{CpuInfo, DiskInfo, MAX_ADDRESSES, MAX_DISKS};

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub fn hostname() -> String {
    read_trim("/proc/sys/kernel/hostname")
        .or_else(|| read_trim("/etc/hostname"))
        .unwrap_or_else(|| "localhost".into())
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
