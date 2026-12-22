//! RPM installed packages via `rpm -qa`.

use std::cmp::Ordering;

use invoker_package_inventory::{Package, modularity, rpm};

/// Query format passed to `rpm -qa --qf`. `%{EPOCH}` prints `(none)` when a
/// package has no epoch, which keeps "no epoch" distinct from `0`.
pub const RPM_QUERY_FORMAT: &str = "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{INSTALLTIME}\\t%{SOURCERPM}\\t%{MODULARITYLABEL}\\n";

/// Same without the module label, for rpm versions that do not know the tag
/// and reject the whole query.
pub const RPM_QUERY_FORMAT_NO_MODULE: &str =
    "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{INSTALLTIME}\\t%{SOURCERPM}\\n";

const NONE: &str = "(none)";

/// Parse `rpm -qa` output. GPG public keys show up as `gpg-pubkey`
/// pseudo-packages and are skipped.
pub fn parse_rpm_qa(text: &str) -> (Vec<Package>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let (fields, label) = match f.len() {
            8 => (&f[..7], Some(f[7])),
            _ => (&f[..], None),
        };
        let [name, epoch, version, release, arch, installtime, sourcerpm] = fields[..] else {
            bad += 1;
            continue;
        };
        if name == "gpg-pubkey" {
            continue;
        }
        if name.is_empty() || version.is_empty() || version == NONE {
            bad += 1;
            continue;
        }
        let epoch = match epoch {
            NONE | "" => None,
            e => match e.parse::<u32>() {
                Ok(n) => Some(n),
                Err(_) => {
                    bad += 1;
                    continue;
                }
            },
        };
        out.push(Package {
            name: name.to_owned(),
            epoch,
            version: version.to_owned(),
            release: if release == NONE {
                String::new()
            } else {
                release.to_owned()
            },
            arch: if arch == NONE {
                "noarch".into()
            } else {
                arch.to_owned()
            },
            repository: None,
            installed_at: installtime.parse::<i64>().ok(),
            source_name: source_name(sourcerpm).filter(|s| s != name),
            source_version: None,
            module: label.and_then(modularity::stream_of_label),
        });
    }
    (out, bad)
}

/// `openssl-3.0.7-27.el9.src.rpm` → `openssl`.
pub fn source_name(sourcerpm: &str) -> Option<String> {
    let base = sourcerpm
        .strip_suffix(".src.rpm")
        .or_else(|| sourcerpm.strip_suffix(".nosrc.rpm"))?;
    let mut parts = base.rsplitn(3, '-');
    let (_release, _version, name) = (parts.next()?, parts.next()?, parts.next()?);
    (!name.is_empty()).then(|| name.to_owned())
}

/// What `needs-restarting -r` said. It exits with 1 both when a reboot is
/// needed and when it failed, so the text decides; `None` when it failed.
pub fn needs_restarting_answer(status: i32, stdout: &str) -> Option<bool> {
    match status {
        0 => Some(false),
        1 if stdout.contains("Reboot is required") => Some(true),
        _ => None,
    }
}

const KERNEL_PACKAGES: &[&str] = &[
    "kernel-core",
    "kernel",
    "kernel-uek-core",
    "kernel-uek",
    "kernel-rt-core",
    "kernel-64k-core",
];

/// Without `needs-restarting`, a reboot is needed when the newest installed
/// kernel is not the one running. `running` is `uname -r`, which for RPM
/// kernels is `version-release.arch`, plus `+64k` or `+rt` for the variants.
pub fn newer_kernel_installed(packages: &[Package], running: &str) -> bool {
    let (running, variant) = running.split_once('+').unwrap_or((running, ""));
    let variant_package = format!("kernel-{variant}-core");
    let Some(family) = std::iter::once(variant_package.as_str())
        .chain(KERNEL_PACKAGES.iter().copied())
        .find(|k| packages.iter().any(|p| p.name == *k))
    else {
        return false;
    };
    let newest = packages.iter().filter(|p| p.name == family).max_by(|a, b| {
        rpm::compare_evr(
            (a.epoch.unwrap_or(0), &a.version, Some(&a.release)),
            (b.epoch.unwrap_or(0), &b.version, Some(&b.release)),
        )
    });
    let Some(newest) = newest else { return false };
    let newest_uname = format!("{}-{}.{}", newest.version, newest.release, newest.arch);
    // Running kernel must not be older than the newest installed one.
    let running_vr = running
        .strip_suffix(&format!(".{}", newest.arch))
        .unwrap_or(running);
    let (rv, rr) = running_vr.rsplit_once('-').unwrap_or((running_vr, ""));
    newest_uname != running
        && rpm::compare_evr(
            (0, rv, Some(rr)),
            (0, &newest.version, Some(&newest.release)),
        ) == Ordering::Less
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "bash\t(none)\t5.1.8\t9.el9\tx86_64\t1715000000\tbash-5.1.8-9.el9.src.rpm\n\
openssl-libs\t1\t3.0.7\t27.el9\tx86_64\t1715000001\topenssl-3.0.7-27.el9.src.rpm\n\
gpg-pubkey\t(none)\t350d275d\t6279464b\t(none)\t1715000002\t(none)\n\
kernel-core\t(none)\t5.14.0\t427.13.1.el9_4\tx86_64\t1715000003\tkernel-5.14.0-427.13.1.el9_4.src.rpm\n\
kernel-core\t(none)\t5.14.0\t503.14.1.el9_5\tx86_64\t1715000004\tkernel-5.14.0-503.14.1.el9_5.src.rpm\n\
bad\tx\t1\t1\tx86_64\t0\t(none)\n\
short\tline\n";

    #[test]
    fn a_failure_of_needs_restarting_is_not_a_reboot() {
        let needed = "Core libraries or services have been updated since boot-up:\n  * kernel\n\n\
                      Reboot is required to fully utilize these updates.\n";
        assert_eq!(needs_restarting_answer(1, needed), Some(true));
        let fine = "No core libraries or services have been updated since boot-up.\n\
                    Reboot should not be necessary.\n";
        assert_eq!(needs_restarting_answer(0, fine), Some(false));
        assert_eq!(needs_restarting_answer(1, ""), None);
    }

    #[test]
    fn parses_rpm_qa() {
        let (pkgs, bad) = parse_rpm_qa(SAMPLE);
        assert_eq!(bad, 2);
        assert_eq!(pkgs.len(), 4);
        assert_eq!(pkgs[0].epoch, None);
        assert_eq!(pkgs[0].source_name, None);
        assert_eq!(pkgs[1].epoch, Some(1));
        assert_eq!(pkgs[1].source_name.as_deref(), Some("openssl"));
        assert_eq!(pkgs[1].installed_at, Some(1_715_000_001));
        assert_eq!(pkgs[2].source_name.as_deref(), Some("kernel"));
    }

    #[test]
    fn reads_module_streams() {
        let (pkgs, bad) = parse_rpm_qa(
            "nodejs\t1\t22.11.0\t1.module+el9.5.0+1+a\tx86_64\t1\tnodejs-22.11.0-1.module+el9.5.0+1+a.src.rpm\tnodejs:22:9050020241113:rhel9\n\
             bash\t(none)\t5.1.8\t9.el9\tx86_64\t1\tbash-5.1.8-9.el9.src.rpm\t(none)\n",
        );
        assert_eq!(bad, 0);
        assert_eq!(pkgs[0].module.as_deref(), Some("nodejs:22"));
        assert_eq!(pkgs[1].module, None);
    }

    #[test]
    fn source_rpm_names() {
        assert_eq!(
            source_name("python3.11-3.11.7-1.el9.src.rpm").as_deref(),
            Some("python3.11")
        );
        assert_eq!(source_name("(none)"), None);
    }

    #[test]
    fn kernel_reboot_detection() {
        let (pkgs, _) = parse_rpm_qa(SAMPLE);
        assert!(newer_kernel_installed(
            &pkgs,
            "5.14.0-427.13.1.el9_4.x86_64"
        ));
        assert!(!newer_kernel_installed(
            &pkgs,
            "5.14.0-503.14.1.el9_5.x86_64"
        ));
        // A custom kernel newer than any package is not a reason to reboot.
        assert!(!newer_kernel_installed(&pkgs, "6.8.0-1.custom.x86_64"));
        assert!(!newer_kernel_installed(&pkgs[..2], "5.14.0-1.el9.x86_64"));
    }

    #[test]
    fn kernel_reboot_detection_arm_64k_pages() {
        let (pkgs, _) = parse_rpm_qa(
            "kernel-core\t0\t5.14.0\t611.5.1.el9_7\taarch64\t1\tkernel-5.14.0-611.5.1.el9_7.src.rpm\t(none)\n\
             kernel-64k-core\t0\t5.14.0\t503.14.1.el9_5\taarch64\t1\tkernel-5.14.0-503.14.1.el9_5.src.rpm\t(none)\n",
        );
        assert_eq!(pkgs.len(), 2);
        // The running variant decides, not a newer kernel of another one.
        assert!(!newer_kernel_installed(
            &pkgs,
            "5.14.0-503.14.1.el9_5.aarch64+64k"
        ));
        assert!(newer_kernel_installed(
            &pkgs,
            "5.14.0-427.13.1.el9_4.aarch64+64k"
        ));
        assert!(newer_kernel_installed(
            &pkgs,
            "5.14.0-503.14.1.el9_5.aarch64"
        ));
    }
}
