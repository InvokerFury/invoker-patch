//! Inventory collection.
//!
//! Collectors read procfs, os-release and repository files directly and run
//! only the read-only package query tools (`rpm -qa`, `dpkg-query -W`,
//! `needs-restarting -r`, `systemctl list-units`) with fixed arguments. [`docker`]
//! asks the local Docker engine. [`stale`] starts
//! this binary again through `systemd-run`.

pub mod containers;
pub mod deb;
pub mod docker;
pub mod metrics;
pub mod os;
pub mod repos;
pub mod rpm;
pub mod services;
pub mod stale;
pub mod system;
pub mod updates;

use std::time::Duration;

use anyhow::{Context, bail};
use invoker_agent_protocol::{
    AvailableUpdate, HostFacts, InventoryReport, MAX_PACKAGES, PackageManager, Repository,
};
use invoker_package_inventory::{Package, PackageFormat};
use sha2::{Digest, Sha256};

use crate::exec;

/// Docker answers from memory; one that hangs must not hold up the inventory.
pub const DOCKER_TIMEOUT: Duration = Duration::from_secs(20);

/// Facts that are cheap to read on every heartbeat.
pub struct LiveFacts {
    pub uptime_secs: u64,
    pub load_average: [f32; 3],
}

pub fn live_facts() -> LiveFacts {
    LiveFacts {
        uptime_secs: system::uptime_secs(),
        load_average: system::load_average(),
    }
}

pub async fn inventory_report(timeout: Duration) -> anyhow::Result<InventoryReport> {
    let os = os::read_os_release();
    let pm = os::detect_package_manager(&os).with_context(|| {
        format!(
            "no supported package manager found (os id {:?}); DNF, YUM and APT are supported",
            os.id
        )
    })?;
    let format = pm.format();

    let mut packages = installed_packages(format, timeout).await?;
    if packages.len() > MAX_PACKAGES {
        tracing::warn!(
            count = packages.len(),
            max = MAX_PACKAGES,
            "truncating package list"
        );
        packages.truncate(MAX_PACKAGES);
    }
    sort_packages(&mut packages);

    let repositories = match pm {
        PackageManager::Dnf | PackageManager::Yum => repos::yum_repositories(),
        PackageManager::Apt => repos::apt_repositories(),
    };
    let detected = updates::detect(pm, &packages, timeout).await;
    if let Some(e) = &detected.status.error {
        tracing::warn!(state = %detected.status.state, error = %e, "update detection incomplete");
    }
    let kernel = system::kernel_version();
    let reboot_required = reboot_required(pm, &packages, &kernel, timeout).await;
    let hostname = system::hostname();
    let mut services = services::services(timeout).await;
    if let Some(list) = &mut services {
        stale::mark(list, timeout).await;
    }
    let (mem_total, mem_avail) = system::memory();

    let facts = HostFacts {
        fqdn: system::fqdn(&hostname),
        hostname,
        machine_id: system::machine_id().unwrap_or_default(),
        os,
        kernel_version: kernel,
        architecture: system::architecture(),
        cpu: system::cpu(),
        memory_total_bytes: mem_total,
        memory_available_bytes: mem_avail,
        disks: system::disks(),
        ip_addresses: system::ip_addresses(),
        package_manager: Some(pm),
        reboot_required,
        uptime_secs: system::uptime_secs(),
        identity: Some(system::identity()),
    };
    let report = InventoryReport {
        collected_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        inventory_hash: inventory_hash(format, &packages, &repositories, &detected.updates),
        facts,
        format,
        packages,
        repositories,
        updates: detected.updates,
        update_status: Some(detected.status),
        services,
        docker: docker::report(timeout.min(DOCKER_TIMEOUT)).await,
        scanner: Some(crate::benchmark::status()),
        restarts_services: crate::jobs::Runner::from_env() == crate::jobs::Runner::Systemd,
        checks_health: crate::jobs::Runner::from_env() == crate::jobs::Runner::Systemd,
        runs_steps: crate::jobs::Runner::from_env() == crate::jobs::Runner::Systemd,
        repairs_host: crate::jobs::Runner::from_env() == crate::jobs::Runner::Systemd,
    };
    report
        .validate()
        .context("collected inventory failed validation")?;
    Ok(report)
}

/// Installed packages from the local package database (rpm or dpkg).
pub async fn installed_packages(
    format: PackageFormat,
    timeout: Duration,
) -> anyhow::Result<Vec<Package>> {
    let (packages, bad) = match format {
        PackageFormat::Rpm => {
            let mut out =
                exec::run("rpm", &["-qa", "--qf", rpm::RPM_QUERY_FORMAT], timeout).await?;
            // rpm rejects an unknown tag with a message on stderr, no output
            // and (depending on the version) exit status 0.
            if out.status != 0 || out.stdout.trim().is_empty() {
                out = exec::run(
                    "rpm",
                    &["-qa", "--qf", rpm::RPM_QUERY_FORMAT_NO_MODULE],
                    timeout,
                )
                .await?;
            }
            if out.status != 0 {
                bail!("rpm -qa exited with status {}", out.status);
            }
            rpm::parse_rpm_qa(&out.stdout)
        }
        PackageFormat::Deb => {
            let out =
                exec::run("dpkg-query", &["-W", "-f", deb::DPKG_QUERY_FORMAT], timeout).await?;
            if out.status != 0 {
                bail!("dpkg-query exited with status {}", out.status);
            }
            deb::parse_dpkg_query(&out.stdout)
        }
    };
    if bad > 0 {
        tracing::warn!(lines = bad, "skipped unparseable package lines");
    }
    if packages.is_empty() {
        bail!("package query returned no installed packages");
    }
    Ok(packages)
}

/// Debian: the `reboot-required` flag file written by update-notifier and
/// unattended-upgrades. RPM: `needs-restarting -r`,
/// falling back to comparing the running kernel with the newest installed one.
pub async fn reboot_required(
    pm: PackageManager,
    packages: &[Package],
    kernel: &str,
    timeout: Duration,
) -> bool {
    match pm {
        PackageManager::Apt => std::path::Path::new("/var/run/reboot-required").exists(),
        PackageManager::Dnf | PackageManager::Yum => {
            if exec::which("needs-restarting").is_some()
                && let Ok(out) = exec::run(
                    "needs-restarting",
                    &["-r", updates::DNF_PRIVATE_LOG, updates::DNF_PRIVATE_STATE],
                    timeout,
                )
                .await
            {
                if let Some(needed) = rpm::needs_restarting_answer(out.status, &out.stdout) {
                    return needed;
                }
                tracing::warn!(error = %out.failure(), "needs-restarting gave no answer, comparing kernels");
            }
            rpm::newer_kernel_installed(packages, kernel)
        }
    }
}

pub fn sort_packages(packages: &mut [Package]) {
    packages.sort_by(|a, b| {
        (&a.name, &a.arch, &a.version, &a.release).cmp(&(&b.name, &b.arch, &b.version, &b.release))
    });
}

/// SHA-256 over the canonical package and repository lists. The server skips
/// package processing when the hash matches the previous report.
pub fn inventory_hash(
    format: PackageFormat,
    packages: &[Package],
    repos: &[Repository],
    updates: &[AvailableUpdate],
) -> String {
    let mut h = Sha256::new();
    h.update(format.as_str());
    h.update(b"\n");
    for p in packages {
        let line = format!(
            "p\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            p.name,
            p.arch,
            p.epoch.map(|e| e.to_string()).unwrap_or_default(),
            p.version,
            p.release,
            p.repository.as_deref().unwrap_or(""),
            p.source_name.as_deref().unwrap_or(""),
        );
        h.update(line.as_bytes());
        // Appended only when present so RPM hashes stay unchanged.
        if let Some(sv) = &p.source_version {
            h.update(format!("s\t{sv}\n").as_bytes());
        }
        if let Some(m) = &p.module {
            h.update(format!("m\t{m}\n").as_bytes());
        }
    }
    let mut repos: Vec<&Repository> = repos.iter().collect();
    repos.sort_by(|a, b| a.id.cmp(&b.id));
    for r in repos {
        h.update(
            format!(
                "r\t{}\t{}\t{}\t{}\n",
                r.id,
                r.name,
                r.enabled,
                r.url.as_deref().unwrap_or("")
            )
            .as_bytes(),
        );
    }
    let mut ups: Vec<&AvailableUpdate> = updates.iter().collect();
    ups.sort_by(|a, b| (&a.name, &a.arch, &a.version).cmp(&(&b.name, &b.arch, &b.version)));
    for u in ups {
        h.update(format!("u\t{}\t{}\t{}\t{}\t", u.name, u.arch, u.version, u.security).as_bytes());
        for a in &u.advisories {
            h.update(
                format!(
                    "{}/{}/{};",
                    a.id,
                    a.kind,
                    a.severity.as_deref().unwrap_or("")
                )
                .as_bytes(),
            );
        }
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, v: &str) -> Package {
        Package {
            name: name.into(),
            epoch: None,
            version: v.into(),
            release: "1".into(),
            arch: "x86_64".into(),
            repository: None,
            installed_at: Some(1),
            source_name: None,
            source_version: None,
            module: None,
        }
    }

    #[test]
    fn hash_is_order_independent_and_sensitive_to_versions() {
        let mut a = vec![pkg("zlib", "1.2"), pkg("bash", "5.1")];
        let mut b = vec![pkg("bash", "5.1"), pkg("zlib", "1.2")];
        sort_packages(&mut a);
        sort_packages(&mut b);
        let h1 = inventory_hash(PackageFormat::Rpm, &a, &[], &[]);
        assert_eq!(h1, inventory_hash(PackageFormat::Rpm, &b, &[], &[]));
        b[1].version = "1.3".into();
        assert_ne!(h1, inventory_hash(PackageFormat::Rpm, &b, &[], &[]));
        // Install time alone does not count as a change.
        a[0].installed_at = Some(2);
        assert_eq!(h1, inventory_hash(PackageFormat::Rpm, &a, &[], &[]));
        assert_eq!(h1.len(), 64);
    }
}
