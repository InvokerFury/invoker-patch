//! Restarting services that still use files an update replaced.
//!
//! The server names services; the agent restarts one only when its own check
//! finds that the service still uses replaced files and the service is not
//! [`protected`]. A runbook can also restart a service, and turn one off that
//! does not run.

use serde::{Deserialize, Serialize};

use crate::{ValidationError, check_text, invalid};

/// Most services in one request.
pub const MAX_RESTARTS: usize = 50;

/// The name of a system service without `.service`, safe to pass as one
/// argument to systemctl: no option, glob or path, and never another kind of
/// unit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServiceName(String);

impl ServiceName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ServiceName {
    type Error = ValidationError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let ok = s.len() <= 200
            && s.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'_' | b'-' | b'@' | b':' | b'\\' | b'+')
            })
            && !s.ends_with(".service");
        if ok {
            Ok(Self(s))
        } else {
            Err(invalid("service_name", "not a valid service name"))
        }
    }
}

impl From<ServiceName> for String {
    fn from(s: ServiceName) -> String {
        s.0
    }
}

/// Why a service is never restarted this way, or `None`. Restarting these
/// breaks the running system or ends the workloads and sessions on it.
pub fn protected(name: &str) -> Option<&'static str> {
    // An instance is as sensitive as its template.
    let base = name.split('@').next().unwrap_or(name);
    // Packages from the snap store: `snap.docker.dockerd`.
    let base = match base.strip_prefix("snap.") {
        Some(s) => s.split('.').next().unwrap_or(s),
        None => base,
    };
    match base {
        "dbus" | "dbus-broker" | "messagebus" | "auditd" => {
            Some("the running system depends on it: reboot the host instead")
        }
        _ if base.starts_with("systemd-") => {
            Some("the running system depends on it: reboot the host instead")
        }
        "NetworkManager" | "network" | "networking" | "wpa_supplicant" | "netplan" | "wicked"
        | "wickedd" | "connman" | "dhcpcd" | "dhclient" | "iwd" | "ovs-vswitchd"
        | "ovsdb-server" | "openvswitch" | "openvswitch-switch" | "iscsid" | "iscsi"
        | "multipathd" | "lvm2-monitor" | "lvm2-lvmetad" | "zfs-zed" | "drbd" => {
            Some("the host could lose its network or disks: reboot the host instead")
        }
        "docker" | "containerd" | "crio" | "cri-docker" | "podman" | "kubelet" | "k3s"
        | "k3s-agent" | "rke2-server" | "rke2-agent" | "k0scontroller" | "k0sworker"
        | "microk8s" | "nomad" | "libvirtd" | "virtqemud" | "virtlxcd" | "lxc" | "lxd"
        | "incus" | "xenstored" => {
            Some("it can stop the containers or virtual machines of the host")
        }
        "getty" | "serial-getty" | "console-getty" | "autovt" | "user" | "user-runtime-dir"
        | "gdm" | "gdm3" | "lightdm" | "sddm" | "display-manager" => {
            Some("it ends the sessions of logged-in users")
        }
        _ if base.starts_with("invoker-agent") => {
            Some("the agent cannot restart itself: update or restart it on the host")
        }
        _ => None,
    }
}

/// Why a runbook never restarts this service, or `None`. A runbook names any
/// service, so this goes further than [`protected`]: no packages are
/// installed without a patch job, and no name hides another service.
pub fn refused_in_runbook(name: &str) -> Option<&'static str> {
    if let Some(why) = protected(name) {
        return Some(why);
    }
    let updates = [
        "apt-daily",
        "dnf-automatic",
        "dnf5-automatic",
        "dnf-system-upgrade",
        "dnf5-offline-transaction",
        "packagekit",
        "rpm-ostree",
        "unattended-upgrades",
        "yum-cron",
        "yum-updatesd",
    ];
    if updates.iter().any(|u| name.starts_with(u)) {
        Some("it can install packages: use a patch job")
    } else if name.starts_with("dbus-org.") {
        Some("it is another name of a service: use the service's own name")
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartResult {
    /// Restarted, and running afterwards.
    Restarted,
    /// It no longer uses replaced files, so nothing was done.
    NotNeeded,
    /// Protected on the host; nothing was done.
    Refused,
    /// The restart failed or the service did not stay up.
    Failed,
}

impl RestartResult {
    pub fn as_str(self) -> &'static str {
        match self {
            RestartResult::Restarted => "restarted",
            RestartResult::NotNeeded => "not_needed",
            RestartResult::Refused => "refused",
            RestartResult::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRestart {
    pub service: ServiceName,
    pub result: RestartResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ServiceRestart {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.detail
            .as_deref()
            .map_or(Ok(()), |d| check_text("restarts.detail", d, 1024))
    }
}

/// Why a runbook never turns this service on or off, or `None`: what lets
/// people sign in, or protects the host, is decided on the host itself.
pub fn kept_on(name: &str) -> Option<&'static str> {
    if let Some(why) = refused_in_runbook(name) {
        return Some(why);
    }
    // Parts of names: such programs come in many variants.
    const WORDS: &[&str] = &[
        "ssh",
        "dropbear",
        "teleport",
        "sssd",
        "winbind",
        "nslcd",
        "krb5",
        "ldap",
        "vpn",
        "wireguard",
        "wg-quick",
        "swan",
        "ipsec",
        "tailscale",
        "zerotier",
        "cloudflared",
        "firewall",
        "nftables",
        "iptables",
        "ip6tables",
        "netfilter",
        "ufw",
        "shorewall",
        "fail2ban",
        "crowdsec",
        "apparmor",
        "selinux",
        "fapolicyd",
        "usbguard",
        "wazuh",
    ];
    let name = name.to_ascii_lowercase();
    let access = WORDS.iter().any(|w| name.contains(w));
    access.then_some(
        "it protects the host or lets people sign in: decide about it on the host itself",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_service_names() {
        for good in [
            "nginx",
            "php8.2-fpm",
            "openvpn@office",
            r"dev-disk\x2dby",
            "_x",
        ] {
            assert!(ServiceName::try_from(good.to_owned()).is_ok(), "{good}");
        }
        for bad in [
            "",
            "-H",
            "--force",
            "ngin*",
            "ngin?",
            "a b",
            "/etc/x",
            "nginx.service",
            "a\nb",
            "a;b",
            "$(x)",
            "[a]",
        ] {
            assert!(ServiceName::try_from(bad.to_owned()).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<ServiceName>("\"--now\"").is_err());
        assert!(ServiceName::try_from("x".repeat(201)).is_err());
    }

    #[test]
    fn services_the_system_needs_are_protected() {
        for name in [
            "dbus",
            "systemd-logind",
            "NetworkManager",
            "docker",
            "snap.docker.dockerd",
            "snap.lxd.daemon",
            "rke2-server",
            "ovs-vswitchd",
            "getty@tty1",
            "user@1000",
            "invoker-agent",
            "invoker-agent-exec@1",
        ] {
            assert!(protected(name).is_some(), "{name}");
        }
        for name in [
            "nginx",
            "sshd",
            "postgresql@16-main",
            "crond",
            "invoker-api",
        ] {
            assert!(protected(name).is_none(), "{name}");
            assert!(refused_in_runbook(name).is_none(), "{name}");
        }
        for name in [
            "dbus",
            "apt-daily-upgrade",
            "dnf-automatic-install",
            "unattended-upgrades",
            "dbus-org.freedesktop.login1",
        ] {
            assert!(refused_in_runbook(name).is_some(), "{name}");
            assert!(kept_on(name).is_some(), "{name}");
        }
        for name in [
            "sshd",
            "ssh",
            "sshd-keygen@rsa",
            "dropbear",
            "tailscaled",
            "openvpn-server@office",
            "strongswan-starter",
            "winbind",
            "firewalld",
            "nftables",
            "shorewall6",
            "crowdsec-firewall-bouncer",
        ] {
            assert!(kept_on(name).is_some(), "{name}");
        }
        for name in ["mcelog", "nginx", "postgresql@16-main"] {
            assert!(kept_on(name).is_none(), "{name}");
        }
    }
}
