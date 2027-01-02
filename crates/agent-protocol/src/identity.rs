//! What tells one installation of the agent from a copy of it.
//!
//! The identity of a host is the id in its certificate. Everything here is a
//! secondary sign: cloned machines can share any of it, and a virtual machine
//! can get new values when it moves. None of it identifies a host by itself.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ValidationError, check_text, invalid};

/// Error code of the answer to a machine that uses the identity of another.
pub const IDENTITY_IN_USE: &str = "identity_in_use";

pub const MAX_MAC_ADDRESSES: usize = 32;

/// UUIDs that firmware vendors leave in place of a real one.
const PLACEHOLDERS: &[u128] = &[
    0x03000200_0400_0500_0006_000700080009,
    0x00020003_0004_0005_0006_000700080009,
    0x12345678_1234_5678_90ab_cddeefaabbcc,
];

/// The UUID of the (virtual) machine, unless it says nothing about it.
pub fn usable_vm_uuid(id: Uuid) -> Option<Uuid> {
    let bytes = id.as_bytes();
    let same = bytes.iter().all(|b| *b == bytes[0]);
    (!same && !PLACEHOLDERS.contains(&id.as_u128())).then_some(id)
}

pub fn valid_machine_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_mac(s: &str) -> bool {
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The running system that sends a request, in [`crate::headers::INSTANCE`].
///
/// Two machines never share a boot id, so a second one that uses a copied
/// certificate is noticed with its first request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    /// New with every boot.
    pub boot_id: Uuid,
    pub machine_id: String,
    /// `None` when the firmware has none, and in containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_uuid: Option<Uuid>,
    /// Helps a person to find the machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

fn plain_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl Instance {
    pub fn to_header(&self) -> String {
        let mut h = format!("boot={};machine={}", self.boot_id, self.machine_id);
        if let Some(vm) = self.vm_uuid {
            h.push_str(&format!(";vm={vm}"));
        }
        if let Some(name) = self.hostname.as_deref().filter(|n| plain_hostname(n)) {
            h.push_str(&format!(";host={name}"));
        }
        h
    }

    pub fn from_header(text: &str) -> Result<Self, ValidationError> {
        let bad = |why: &str| invalid("instance", why);
        if text.len() > 512 {
            return Err(bad("too long"));
        }
        let (mut boot, mut machine, mut vm, mut host) = (None, None, None, None);
        for part in text.split(';') {
            match part.split_once('=') {
                Some(("boot", v)) => boot = Uuid::parse_str(v).ok(),
                Some(("machine", v)) => machine = Some(v.to_ascii_lowercase()),
                Some(("vm", v)) => {
                    vm = Some(Uuid::parse_str(v).map_err(|_| bad("vm is not a UUID"))?);
                }
                Some(("host", v)) => host = Some(v.to_owned()),
                // A newer agent may send more.
                Some(_) => {}
                None => return Err(bad("not a list of values")),
            }
        }
        let me = Self {
            boot_id: boot.ok_or_else(|| bad("boot is not a UUID"))?,
            machine_id: machine.unwrap_or_default(),
            vm_uuid: vm.and_then(usable_vm_uuid),
            hostname: host,
        };
        me.validate()?;
        Ok(me)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !valid_machine_id(&self.machine_id) {
            return Err(invalid("instance", "machine must be 32 hex characters"));
        }
        if self.hostname.as_deref().is_some_and(|n| !plain_hostname(n)) {
            return Err(invalid("instance", "host is not a host name"));
        }
        Ok(())
    }
}

/// Identity signs in the inventory. Agents before 0.11 leave them out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentity {
    pub boot_id: Option<Uuid>,
    pub vm_uuid: Option<Uuid>,
    /// `kvm`, `vmware`, `hyperv`, `xen`, `virtualbox`, `amazon`, `google`,
    /// `container`, `other`, or `none` on a physical machine.
    pub hypervisor: Option<String>,
    /// From `/etc/hostname`; the running name is in `HostFacts::hostname`.
    pub static_hostname: Option<String>,
    /// Of the network cards, not of bridges and containers.
    #[serde(default)]
    pub mac_addresses: Vec<String>,
}

impl HostIdentity {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(h) = &self.hypervisor {
            check_text("identity.hypervisor", h, 32)?;
        }
        if let Some(h) = &self.static_hostname {
            check_text("identity.static_hostname", h, 253)?;
        }
        if self.mac_addresses.len() > MAX_MAC_ADDRESSES {
            return Err(invalid("identity.mac_addresses", "too many entries"));
        }
        if !self.mac_addresses.iter().all(|m| valid_mac(m)) {
            return Err(invalid("identity.mac_addresses", "not a MAC address"));
        }
        Ok(())
    }
}

/// Asks to continue a host that this machine was enrolled as before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousIdentity {
    pub agent_id: Uuid,
    pub certificate_pem: String,
    /// A request signed with the key of that certificate, whose name is
    /// [`proof_binding`]: it is of no use with another token or key.
    pub proof_pem: String,
}

/// Text that ties a proof to one enrollment.
pub fn proof_binding(token: &str, csr_pem: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"invoker-previous-identity\0");
    h.update(token.as_bytes());
    h.update(b"\0");
    h.update(csr_pem.as_bytes());
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instance() -> Instance {
        Instance {
            boot_id: Uuid::from_u128(7),
            machine_id: "0123456789abcdef0123456789abcdef".into(),
            vm_uuid: Some(Uuid::from_u128(0x4c4c4544_0031_4410_8051_b7c04f4e3232)),
            hostname: Some("web-01.example.com".into()),
        }
    }

    #[test]
    fn the_header_round_trips() {
        let i = instance();
        assert_eq!(Instance::from_header(&i.to_header()), Ok(i.clone()));
        let bare = Instance {
            vm_uuid: None,
            hostname: None,
            ..i.clone()
        };
        assert_eq!(Instance::from_header(&bare.to_header()), Ok(bare));
        // A name that does not fit a header is left out, the rest is sent.
        let odd = Instance {
            hostname: Some("wëb;boot=x".into()),
            ..i
        };
        let sent = Instance::from_header(&odd.to_header()).expect("header");
        assert_eq!((sent.hostname, sent.boot_id), (None, odd.boot_id));
    }

    #[test]
    fn a_bad_header_is_refused() {
        for bad in [
            "",
            "boot=x;machine=0123456789abcdef0123456789abcdef",
            "boot=00000000-0000-0000-0000-000000000007",
            "boot=00000000-0000-0000-0000-000000000007;machine=../../etc/passwd",
            "boot=00000000-0000-0000-0000-000000000007;machine=0123456789abcdef0123456789abcdef;host=a b",
            "boot=00000000-0000-0000-0000-000000000007;machine=0123456789abcdef0123456789abcdef;vm=1",
        ] {
            assert!(Instance::from_header(bad).is_err(), "{bad}");
        }
        let long = format!("{};x={}", instance().to_header(), "a".repeat(600));
        assert!(Instance::from_header(&long).is_err());
    }

    #[test]
    fn firmware_placeholders_are_no_uuid() {
        for id in [Uuid::nil(), Uuid::max(), Uuid::from_u128(PLACEHOLDERS[0])] {
            assert_eq!(usable_vm_uuid(id), None, "{id}");
        }
        let real = instance().vm_uuid.expect("uuid");
        assert_eq!(usable_vm_uuid(real), Some(real));
    }

    #[test]
    fn mac_addresses_are_checked() {
        let with = |m: &str| HostIdentity {
            mac_addresses: vec![m.into()],
            ..Default::default()
        };
        assert!(with("bc:24:11:0a:0b:0c").validate().is_ok());
        for bad in ["bc:24:11:0a:0b", "bc:24:11:0a:0b:0g", "bc24110a0b0c", ""] {
            assert!(with(bad).validate().is_err(), "{bad}");
        }
    }
}
