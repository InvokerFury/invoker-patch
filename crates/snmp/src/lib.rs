//! Reads network devices over SNMP: what they are, and the state, traffic and
//! errors of their ports. Only the standard tables (SNMPv2-MIB, IF-MIB) are
//! read, and nothing is ever written.
//!
//! What a device answers is untrusted: texts are cut and cleaned, the number
//! of ports is limited, and figures are only figures.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use async_snmp::client::{OidOrdering, ResponseShapePolicy};
use async_snmp::{
    Auth, AuthProtocol, Client, Error, ErrorKind, Oid, PrivProtocol, Retry, UdpHandle, UsmConfig,
    Value, WalkOptions,
};
use invoker_egress::{Reach, resolve};
use serde::{Deserialize, Serialize};

/// Ports of one device. Further ones are left out, and the device says so.
pub const MAX_PORTS: usize = 512;
const ANSWER: Duration = Duration::from_secs(3);
/// Further tries of one request: a datagram can get lost.
const AGAIN: u32 = 2;
/// Rows for each request. A device sends fewer when its answer gets too long.
const ROWS: u32 = 20;
/// Addresses of one name that are tried.
const ADDRESSES: usize = 3;
/// Bytes of a community, user or password.
const MAX_SECRET: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Digest {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Cipher {
    Aes128,
    /// With keys made longer as in the draft of Blumenthal.
    Aes256,
    /// With keys made longer as Cisco does.
    Aes256Cisco,
}

/// How to log in. Passwords and communities are kept apart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "version", rename_all = "snake_case", deny_unknown_fields)]
pub enum Login {
    /// The community and everything else travels unencrypted.
    V2c,
    V3 {
        user: String,
        digest: Digest,
        /// Without it, what the device says travels unencrypted.
        cipher: Option<Cipher>,
    },
}

/// Where a device is and how to log in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SnmpAccess)]
pub struct Access {
    /// Host name or IP address.
    pub host: String,
    #[serde(default = "usual_port")]
    pub port: u16,
    pub login: Login,
}

const fn usual_port() -> u16 {
    161
}

/// The community, or the passwords of the user. Not shown in logs.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default, deny_unknown_fields)]
#[schema(as = SnmpSecret)]
pub struct Secret {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub community: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// For the encryption.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher_password: Option<String>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Encryption context that binds a sealed secret to its device.
pub fn secret_context(device: impl fmt::Display) -> String {
    format!("snmp_device:{device}")
}

impl Access {
    /// Check what a person entered and bring it into its usual form.
    pub fn parse(mut self) -> Result<Self, String> {
        self.host = invoker_external_checks::host_name(&self.host)?;
        if self.port == 0 {
            return Err("port must be 1 to 65535".into());
        }
        if let Login::V3 { user, .. } = &mut self.login {
            *user = user.trim().to_owned();
            if user.is_empty() || user.len() > 32 || user.chars().any(char::is_control) {
                return Err("the user must have 1 to 32 printable characters".into());
            }
        }
        Ok(self)
    }
}

impl Secret {
    /// Whether it is what this login needs, and nothing else.
    pub fn check(&self, login: &Login) -> Result<(), String> {
        let valid = |s: &str| s.len() <= MAX_SECRET && !s.chars().any(char::is_control);
        match (
            login,
            &self.community,
            &self.password,
            &self.cipher_password,
        ) {
            (Login::V2c, Some(c), None, None) if !c.is_empty() && valid(c) => Ok(()),
            (Login::V2c, ..) => Err(format!(
                "version 2c needs a community of 1 to {MAX_SECRET} printable characters and no password"
            )),
            (Login::V3 { cipher, .. }, None, Some(p), c) if cipher.is_some() == c.is_some() => {
                // RFC 3414 asks for eight, and devices refuse shorter ones.
                if [Some(p), c.as_ref()]
                    .into_iter()
                    .flatten()
                    .all(|p| p.len() >= 8 && valid(p))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "each password must have 8 to {MAX_SECRET} printable characters"
                    ))
                }
            }
            (Login::V3 { .. }, ..) => {
                Err("version 3 needs a password, and a second one exactly when it encrypts".into())
            }
        }
    }

    fn auth(&self, login: &Login) -> Result<Auth, String> {
        self.check(login)?;
        let text = |s: &Option<String>| s.clone().unwrap_or_default();
        let Login::V3 {
            user,
            digest,
            cipher,
        } = login
        else {
            return Ok(Auth::v2c(text(&self.community).into_bytes()));
        };
        let digest = match digest {
            Digest::Sha1 => AuthProtocol::Sha1,
            Digest::Sha256 => AuthProtocol::Sha256,
            Digest::Sha512 => AuthProtocol::Sha512,
        };
        let usm = UsmConfig::new(user.clone());
        let made = match cipher {
            None => usm.auth(digest, text(&self.password)),
            Some(c) => {
                let c = match c {
                    Cipher::Aes128 => PrivProtocol::Aes128,
                    Cipher::Aes256 => PrivProtocol::Aes256Blumenthal,
                    Cipher::Aes256Cisco => PrivProtocol::Aes256Reeder,
                };
                usm.auth_priv(digest, text(&self.password), c, text(&self.cipher_password))
            }
        };
        made.map(Into::into)
            .map_err(|_| "the login of this device is not usable".into())
    }
}

/// What a device said.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reading {
    pub name: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    /// Hundredths of a second since it started. Starts again after 497 days.
    pub uptime: Option<u32>,
    /// By their number, each with a name of its own.
    pub ports: Vec<Port>,
    /// It has more ports than are read.
    pub more_ports: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Port {
    pub index: u32,
    pub name: String,
    /// What the administrator of the device wrote about it.
    pub alias: Option<String>,
    pub speed_mbps: Option<u32>,
    /// Not turned off by its administrator.
    pub enabled: bool,
    /// One of [`STATES`].
    pub state: &'static str,
    pub counters: Counters,
}

/// Counted since some time that only the device knows. `None`: not counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Bytes and packets start again after 32 bits, not 64.
    #[serde(default)]
    pub narrow: bool,
    pub in_bytes: Option<u64>,
    pub out_bytes: Option<u64>,
    /// To one receiver. Others are not counted everywhere.
    pub in_packets: Option<u64>,
    pub out_packets: Option<u64>,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
}

/// `ifOperStatus` from 1 to 7.
pub const STATES: [&str; 7] = [
    "up",
    "down",
    "testing",
    "unknown",
    "dormant",
    "absent",
    "lower_down",
];

const SYSTEM: [u32; 7] = [1, 3, 6, 1, 2, 1, 1];
const IF_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 2, 2, 1];
const IF_X_ENTRY: [u32; 10] = [1, 3, 6, 1, 2, 1, 31, 1, 1, 1];

/// Text of a device: one line, without what could change how it is shown.
fn text(v: &Value, max: usize) -> Option<String> {
    let s = String::from_utf8_lossy(v.as_bytes()?);
    let clean: String = s
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'))
        .take(max)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

type Device = Client<UdpHandle>;
type Fail = Box<Error>;
/// Values of one column by the number of the port.
type Column = BTreeMap<u32, Value>;

/// Read one column. A device that does not have it goes on with the next one
/// or, against the standard, says something else before any row: then it is
/// empty. What fails later is an error, since a part of a table would look as
/// if the other ports were gone.
async fn column(d: &Device, table: &[u32], number: u32) -> Result<Column, Fail> {
    let root = Oid::from(table).child(number);
    let mut rows = Column::new();
    let mut walk = d.walk(root.clone())?;
    let mut read = 0;
    // One more than wanted tells that there are more.
    while read <= MAX_PORTS
        && let Some(row) = walk.next().await
    {
        let row = match row {
            Ok(r) => r,
            Err(e)
                if read == 0
                    && matches!(e.kind(), ErrorKind::ResponseShape | ErrorKind::WalkAborted) =>
            {
                break;
            }
            Err(e) => return Err(e),
        };
        read += 1;
        if let Some(rest) = row.oid.strip_prefix(&root)
            && let [index] = rest.arcs()
        {
            rows.insert(*index, row.value);
        }
    }
    Ok(rows)
}

/// Why nothing was read, in words for the person who looks after it.
fn reason(e: &Error, login: &Login) -> String {
    match (e.kind(), login) {
        (ErrorKind::Timeout, Login::V2c) => {
            "no answer: the address or community is wrong, or SNMP is blocked".into()
        }
        // Many devices are silent about a wrong user or password.
        (ErrorKind::Timeout, _) => "no answer: the address, the user, a password or the protection is wrong, or SNMP is blocked".into(),
        (ErrorKind::Auth | ErrorKind::Report | ErrorKind::Privacy, _) => {
            "the device refused the user or password, or how they are protected".into()
        }
        (ErrorKind::Network, _) => "the device cannot be reached".into(),
        (ErrorKind::Snmp, _) => "the device does not allow this login to read".into(),
        // Encrypted in another way than expected looks like this.
        (ErrorKind::Decode, Login::V3 { .. }) => {
            "the answer cannot be read: check how the login is protected".into()
        }
        _ => "the device gave an answer that is not valid".into(),
    }
}

/// Read a device. `Err` says why that was not possible.
pub async fn read(access: &Access, secret: &Secret, reach: Reach) -> Result<Reading, String> {
    let login = &access.login;
    let at = resolve(reach, &access.host, access.port)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => e.to_string(),
            _ => "the name of the device is not known".into(),
        })?;
    let auth = secret.auth(login)?;
    let mut why = "the name of the device is not known".to_owned();
    // A name can have an IPv6 address on which SNMP does not listen.
    for at in at.into_iter().take(ADDRESSES) {
        match from(at, auth.clone()).await {
            Ok(r) => return Ok(r),
            Err(e) => {
                why = reason(&e, login);
                if !matches!(e.kind(), ErrorKind::Timeout | ErrorKind::Network) {
                    break;
                }
            }
        }
    }
    Err(why)
}

async fn from(at: SocketAddr, auth: Auth) -> Result<Reading, Fail> {
    let again =
        Retry::fixed(AGAIN, Duration::ZERO).map_err(|e| Error::Config(e.to_string().into()))?;
    let device = Client::builder(at, auth)
        .strict_source(true)
        .response_shape_policy(ResponseShapePolicy::Strict)
        .request_timeout(ANSWER)
        .retry(again)
        .walk_options(WalkOptions {
            max_repetitions: ROWS,
            // Some devices do not sort their ports.
            ordering: OidOrdering::AllowNonIncreasing,
            result_limit: Some(MAX_PORTS + 1),
            ..WalkOptions::default()
        })
        .connect()
        .await?;
    all(&device).await
}

async fn all(d: &Device) -> Result<Reading, Fail> {
    let system = |n: u32| Oid::from(SYSTEM.as_slice()).child(n).child(0);
    let got = d
        .get_many(&[system(1), system(3), system(5), system(6)])
        .await?;
    let of = |n: u32| {
        let oid = system(n);
        got.varbinds.iter().find(|v| v.oid == oid).map(|v| &v.value)
    };
    let mut r = Reading {
        description: of(1).and_then(|v| text(v, 300)),
        uptime: of(3).and_then(Value::as_u32),
        name: of(5).and_then(|v| text(v, 100)),
        location: of(6).and_then(|v| text(v, 200)),
        ..Reading::default()
    };
    let mut state = column(d, &IF_ENTRY, 8).await?;
    r.more_ports = state.len() > MAX_PORTS;
    while state.len() > MAX_PORTS {
        state.pop_last();
    }
    if state.is_empty() {
        return Ok(r);
    }
    // A few at a time: one after the other takes too long on a large device
    // that answers slowly, and all at once is too much for a small one.
    let old = |n| column(d, &IF_ENTRY, n);
    let new = |n| column(d, &IF_X_ENTRY, n);
    let (descr, admin, names, alias) = tokio::try_join!(old(2), old(7), new(1), new(18))?;
    let (speed, old_speed, in_errors, out_errors) =
        tokio::try_join!(new(15), old(5), old(14), old(20))?;
    let (in_bytes, out_bytes, in_packets, out_packets) =
        tokio::try_join!(new(6), new(10), new(7), new(11))?;
    let (in_discards, out_discards) = tokio::try_join!(old(13), old(19))?;
    // Some devices have the 64 bit counters only for their fast ports.
    let wide = [&in_bytes, &out_bytes, &in_packets, &out_packets];
    let missing = |i: &u32| wide.iter().any(|c| !c.contains_key(i));
    let narrow = if state.keys().any(missing) {
        let (a, b, c, d) = tokio::try_join!(old(10), old(16), old(11), old(17))?;
        [a, b, c, d]
    } else {
        <[Column; 4]>::default()
    };

    let mut used = HashSet::new();
    for (index, v) in &state {
        let line = |c: &Column, max| c.get(index).and_then(|v| text(v, max));
        let count = |c: &Column| c.get(index).and_then(Value::as_u64);
        let mut name = line(&names, 100)
            .or_else(|| line(&descr, 100))
            .unwrap_or_else(|| format!("port {index}"));
        // The name is what a port is known by, also after a restart that
        // gives it another number.
        while !used.insert(name.clone()) {
            name = format!("{name} ({index})");
        }
        let is_narrow = missing(index);
        let traffic = |i: usize| count(if is_narrow { &narrow[i] } else { wide[i] });
        let known = v
            .as_i32()
            .and_then(|n| usize::try_from(n.checked_sub(1)?).ok());
        r.ports.push(Port {
            index: *index,
            name,
            alias: line(&alias, 200),
            speed_mbps: speed_mbps(speed.get(index), old_speed.get(index)),
            enabled: admin.get(index).and_then(Value::as_i32) != Some(2),
            state: known
                .and_then(|n| STATES.get(n))
                .copied()
                .unwrap_or("unknown"),
            counters: Counters {
                narrow: is_narrow,
                in_bytes: traffic(0),
                out_bytes: traffic(1),
                in_packets: traffic(2),
                out_packets: traffic(3),
                in_errors: count(&in_errors),
                out_errors: count(&out_errors),
                in_discards: count(&in_discards),
                out_discards: count(&out_discards),
            },
        });
    }
    Ok(r)
}

/// Megabits per second. The old column ends at 4.3 Gbit/s.
fn speed_mbps(new: Option<&Value>, old: Option<&Value>) -> Option<u32> {
    let new = new.and_then(Value::as_u32).filter(|s| *s > 0);
    let old = || {
        old.and_then(Value::as_u32)
            .filter(|s| *s < u32::MAX)
            .map(|s| s / 1_000_000)
            .filter(|s| *s > 0)
    };
    new.or_else(old)
}

/// What happened on a port between two readings. `None`: not known.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Traffic {
    /// Received and sent.
    pub bytes: Option<(u64, u64)>,
    pub errors: Option<u64>,
    pub discards: Option<u64>,
    /// Share of the packets that had errors, in percent.
    pub error_percent: Option<f64>,
}

/// More than any port carries, in bytes per second.
const TOO_FAST: f64 = 1e12;

impl Counters {
    /// The difference to an earlier reading, `secs` before, without a restart
    /// in between. What a counter cannot tell for sure is left out.
    pub fn since(&self, before: &Counters, secs: f64, speed_mbps: Option<u32>) -> Traffic {
        if secs < 1.0 || self.narrow != before.narrow {
            return Traffic::default();
        }
        // How often a 32 bit counter can start again in this time.
        let full = speed_mbps.map(|s| f64::from(s) * 125_000.0 * secs / 2f64.powi(32));
        let diff = |now: Option<u64>, then: Option<u64>| {
            let (now, then) = (now?, then?);
            if self.narrow {
                Some(now.wrapping_sub(then) & u64::from(u32::MAX))
            } else {
                now.checked_sub(then)
            }
        };
        let bytes = diff(self.in_bytes, before.in_bytes)
            .zip(diff(self.out_bytes, before.out_bytes))
            .filter(|_| !self.narrow || full.is_some_and(|f| f < 1.0))
            .filter(|(i, o)| (*i.max(o) as f64) < TOO_FAST * secs);
        let packets = diff(self.in_packets, before.in_packets)
            .zip(diff(self.out_packets, before.out_packets))
            .map(|(i, o)| i.saturating_add(o));
        // Of these a device may count only one direction.
        let both = |now: [Option<u64>; 2], then: [Option<u64>; 2]| {
            let mut sum = None;
            for (n, t) in now.into_iter().zip(then) {
                if let (Some(n), Some(t)) = (n, t) {
                    sum = Some(n.checked_sub(t)?.saturating_add(sum.unwrap_or(0)));
                }
            }
            sum
        };
        let errors = both(
            [self.in_errors, self.out_errors],
            [before.in_errors, before.out_errors],
        );
        Traffic {
            bytes,
            errors,
            discards: both(
                [self.in_discards, self.out_discards],
                [before.in_discards, before.out_discards],
            ),
            error_percent: errors.zip(packets).map(|(e, p)| {
                let all = p.saturating_add(e);
                if all == 0 {
                    0.0
                } else {
                    100.0 * e as f64 / all as f64
                }
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v3(cipher: Option<Cipher>) -> Login {
        Login::V3 {
            user: "monitor".into(),
            digest: Digest::Sha256,
            cipher,
        }
    }

    #[test]
    fn a_login_needs_exactly_its_secrets() {
        let s = |c: Option<&str>, p: Option<&str>, e: Option<&str>| Secret {
            community: c.map(Into::into),
            password: p.map(Into::into),
            cipher_password: e.map(Into::into),
        };
        let long = "x".repeat(129);
        for (login, secret, ok) in [
            (Login::V2c, s(Some("public"), None, None), true),
            (Login::V2c, s(Some(""), None, None), false),
            (Login::V2c, s(Some("a\nb"), None, None), false),
            (Login::V2c, s(Some(&long), None, None), false),
            (Login::V2c, s(Some("public"), Some("password"), None), false),
            (v3(None), s(None, Some("password"), None), true),
            (v3(None), s(None, Some("short"), None), false),
            (v3(None), s(Some("public"), None, None), false),
            (v3(None), s(None, Some("password"), Some("password")), false),
            (
                v3(Some(Cipher::Aes128)),
                s(None, Some("password"), None),
                false,
            ),
            (
                v3(Some(Cipher::Aes256)),
                s(None, Some("password"), Some("password")),
                true,
            ),
        ] {
            assert_eq!(secret.check(&login).is_ok(), ok, "{login:?}");
            assert_eq!(secret.auth(&login).is_ok(), ok, "{login:?}");
        }
        let shown = format!("{:?}", s(Some("public"), Some("password"), None));
        assert!(!shown.contains("public") && !shown.contains("password"));
    }

    #[test]
    fn an_address_is_kept_in_one_form() {
        let a = |host: &str, port, login| {
            Access {
                host: host.into(),
                port,
                login,
            }
            .parse()
        };
        assert_eq!(
            a(" SW1.Example.com ", 161, Login::V2c).expect("valid").host,
            "sw1.example.com"
        );
        assert!(a("sw1/../x", 161, Login::V2c).is_err());
        assert!(a("sw1", 0, Login::V2c).is_err());
        let nobody = Login::V3 {
            user: " ".into(),
            digest: Digest::Sha1,
            cipher: None,
        };
        assert!(a("sw1", 161, nobody).is_err());
    }

    #[test]
    fn text_of_a_device_is_one_clean_line() {
        let v = |b: &'static [u8]| Value::OctetString(b.into());
        assert_eq!(
            text(&v(b" Core\r\nswitch\x1b[31m\0 "), 100).as_deref(),
            Some("Core  switch[31m")
        );
        assert_eq!(
            text(&v("a\u{202e}b\u{200b}c".as_bytes()), 100).as_deref(),
            Some("abc")
        );
        assert_eq!(
            text(&v(b"\xff\xfeabc"), 4).as_deref(),
            Some("\u{fffd}\u{fffd}ab")
        );
        assert_eq!(text(&v(b"  "), 100), None);
        assert_eq!(text(&Value::Integer(1), 100), None);
    }

    #[test]
    fn traffic_is_a_difference_that_can_be_true() {
        let c = |bytes, packets, errors| Counters {
            in_bytes: Some(bytes),
            out_bytes: Some(bytes),
            in_packets: Some(packets),
            out_packets: Some(0),
            in_errors: Some(errors),
            ..Counters::default()
        };
        let bytes = |a: Counters, b: Counters, secs, speed| a.since(&b, secs, speed).bytes;
        let t = c(1_000_000, 990, 10).since(&c(0, 0, 0), 300.0, Some(100));
        assert_eq!(t.bytes, Some((1_000_000, 1_000_000)));
        assert_eq!(
            (t.errors, t.discards, t.error_percent),
            (Some(10), None, Some(1.0))
        );
        // A configured speed says little about what a port can do.
        assert!(bytes(c(1 << 34, 0, 0), c(0, 0, 0), 300.0, Some(10)).is_some());
        // Started again, more than any port carries, no time, not counted.
        assert_eq!(bytes(c(5, 0, 0), c(6, 0, 0), 300.0, None), None);
        assert_eq!(bytes(c(u64::MAX, 0, 0), c(0, 0, 0), 300.0, None), None);
        assert_eq!(bytes(c(5, 0, 0), c(5, 0, 0), 0.0, None), None);
        let nothing = Counters::default();
        assert_eq!(nothing.since(&nothing, 300.0, None), Traffic::default());
        // Without packets there is no share of them.
        let errors = |n| Counters {
            in_errors: Some(n),
            ..Counters::default()
        };
        let t = errors(500).since(&errors(0), 300.0, None);
        assert_eq!((t.errors, t.error_percent), (Some(500), None));

        // 32 bits: one new start can be told, but not how many there were.
        let n = |bytes| Counters {
            narrow: true,
            ..c(bytes, 0, 0)
        };
        let end = u64::from(u32::MAX);
        assert_eq!(bytes(n(9), n(end), 300.0, Some(100)), Some((10, 10)));
        assert_eq!(bytes(n(end), n(9), 300.0, Some(1000)), None);
        assert_eq!(bytes(n(10), n(9), 300.0, None), None);
        assert_eq!(bytes(n(10), c(9, 0, 0), 300.0, Some(100)), None);
    }
}
