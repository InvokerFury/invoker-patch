//! `/etc/os-release` parsing and package-manager detection.

use invoker_agent_protocol::{OsInfo, PackageManager};

use crate::exec;

/// Parse os-release(5): `KEY=value` lines, values optionally quoted with
/// shell-style escapes. Unknown keys are ignored.
pub fn parse_os_release(text: &str) -> OsInfo {
    let mut os = OsInfo::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = unquote(v.trim());
        match k.trim() {
            "ID" => os.id = v.to_ascii_lowercase(),
            "ID_LIKE" => {
                os.id_like = v
                    .split_whitespace()
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            }
            "NAME" => os.name = v,
            "VERSION_ID" => os.version_id = v,
            "PRETTY_NAME" => os.pretty_name = v,
            "VERSION_CODENAME" if !v.is_empty() => os.codename = Some(v),
            _ => {}
        }
    }
    os
}

fn unquote(v: &str) -> String {
    let inner = if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        &v[1..v.len() - 1]
    } else {
        v
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

pub fn read_os_release() -> OsInfo {
    ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|t| parse_os_release(&t))
        .unwrap_or_default()
}

/// Family of the distribution, from `ID` and `ID_LIKE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Rpm,
    Deb,
    Unknown,
}

pub fn family(os: &OsInfo) -> Family {
    const RPM: &[&str] = &[
        "rhel",
        "fedora",
        "centos",
        "rocky",
        "almalinux",
        "ol",
        "amzn",
    ];
    const DEB: &[&str] = &["debian", "ubuntu"];
    let ids = std::iter::once(os.id.as_str()).chain(os.id_like.iter().map(String::as_str));
    for id in ids {
        if RPM.contains(&id) {
            return Family::Rpm;
        }
        if DEB.contains(&id) {
            return Family::Deb;
        }
    }
    Family::Unknown
}

/// Pick the package manager actually installed, preferring the family's
/// native tool. DNF wins over YUM where both exist (EL8+ ships `yum` as a
/// DNF alias).
pub fn detect_package_manager(os: &OsInfo) -> Option<PackageManager> {
    let has = |p| exec::which(p).is_some();
    match family(os) {
        Family::Rpm if has("dnf") => Some(PackageManager::Dnf),
        Family::Rpm if has("yum") => Some(PackageManager::Yum),
        Family::Deb if has("apt-get") || has("dpkg-query") => Some(PackageManager::Apt),
        _ if has("dpkg-query") && !has("rpm") => Some(PackageManager::Apt),
        _ if has("dnf") => Some(PackageManager::Dnf),
        _ if has("yum") => Some(PackageManager::Yum),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rocky() {
        let os = parse_os_release(
            r#"NAME="Rocky Linux"
VERSION="9.4 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.4"
PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"
"#,
        );
        assert_eq!(os.id, "rocky");
        assert_eq!(os.version_id, "9.4");
        assert_eq!(os.id_like, ["rhel", "centos", "fedora"]);
        assert_eq!(os.codename, None);
        assert_eq!(family(&os), Family::Rpm);
    }

    #[test]
    fn parses_ubuntu_and_escapes() {
        let os = parse_os_release(
            "# comment\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=Ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\nBAD LINE\nX=\"a \\\"q\\\" b\"\n",
        );
        assert_eq!(os.id, "ubuntu");
        assert_eq!(os.name, "Ubuntu");
        assert_eq!(os.codename.as_deref(), Some("noble"));
        assert_eq!(family(&os), Family::Deb);
        assert_eq!(unquote("\"a \\\"q\\\" b\""), "a \"q\" b");
    }

    #[test]
    fn oracle_and_unknown_families() {
        let ol = parse_os_release("ID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.4\"\n");
        assert_eq!(family(&ol), Family::Rpm);
        let arch = parse_os_release("ID=arch\n");
        assert_eq!(family(&arch), Family::Unknown);
    }
}
