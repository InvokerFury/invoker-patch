//! Asks time servers how far the clock of this machine is off (SNTP,
//! RFC 4330). It only compares. Plain NTP is not protected against forged
//! answers, so nothing here sets a clock.

use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::net::UdpSocket;

/// Most servers that are asked.
pub const MAX_SERVERS: usize = 4;
const TIMEOUT: Duration = Duration::from_secs(5);
/// Seconds from 1900, where NTP begins, to 1970.
const EPOCH: u64 = 2_208_988_800;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Answer {
    pub server: String,
    /// Milliseconds that the clock here is ahead; negative: behind.
    pub offset_ms: Option<f64>,
    /// Time on the way, both directions.
    pub delay_ms: Option<f64>,
    /// 1 is connected to a reference clock.
    pub stratum: Option<u8>,
    pub error: Option<String>,
}

/// Seconds and fractions since 1900 as 32.32 bits. Wraps in 2036, which
/// wrapping differences survive.
fn stamp(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let fraction = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
    (d.as_secs().wrapping_add(EPOCH) << 32) | fraction
}

fn millis(units: i64) -> f64 {
    units as f64 / 4_294_967_296.0 * 1000.0
}

/// Offset, delay and stratum from an answer that arrived between `sent`
/// and `received`.
fn read(
    packet: &[u8],
    cookie: [u8; 8],
    sent: u64,
    received: u64,
) -> Result<(f64, f64, u8), String> {
    let Some(p) = packet.first_chunk::<48>() else {
        return Err("the answer is not NTP".into());
    };
    let at = |i: usize| {
        let mut b = [0; 8];
        b.copy_from_slice(&p[i..i + 8]);
        b
    };
    if p[0] & 7 != 4 || at(24) != cookie {
        return Err("the answer does not belong to the question".into());
    }
    let stratum = p[1];
    if stratum == 0 {
        return Err("the server refuses to answer so often, or to this address".into());
    }
    let (arrived, left) = (u64::from_be_bytes(at(32)), u64::from_be_bytes(at(40)));
    if p[0] >> 6 == 3 || stratum > 15 || arrived == 0 || left == 0 {
        return Err("the server does not know the right time itself".into());
    }
    let there = millis(arrived.wrapping_sub(sent) as i64);
    let back = millis(left.wrapping_sub(received) as i64);
    let delay =
        millis(received.wrapping_sub(sent) as i64) - millis(left.wrapping_sub(arrived) as i64);
    // Positive when the clock here is ahead.
    Ok((-(there + back) / 2.0, delay.max(0.0), stratum))
}

/// A name or an address, with 123 as the port when none is given.
fn split(server: &str) -> Option<(&str, u16)> {
    if let Some(rest) = server.strip_prefix('[') {
        let (host, port) = rest.split_once(']')?;
        let port = match port.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if port.is_empty() => 123,
            None => return None,
        };
        return Some((host, port));
    }
    match server.split_once(':') {
        // An IPv6 address without brackets.
        Some((_, rest)) if rest.contains(':') => Some((server, 123)),
        Some((host, port)) => Some((host, port.parse().ok()?)),
        None => Some((server, 123)),
    }
}

/// Whether this can be the name or the address of a time server.
pub fn valid(server: &str) -> bool {
    let Some((host, port)) = split(server) else {
        return false;
    };
    let name = |h: &str| {
        h.len() <= 253
            && h.split('.').all(|l| {
                (1..=63).contains(&l.len())
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
    };
    port > 0
        && if host.contains(':') {
            host.parse::<std::net::Ipv6Addr>().is_ok()
        } else {
            !server.starts_with('[') && name(host)
        }
}

async fn exchange(server: &str) -> Result<(f64, f64, u8), String> {
    let (host, port) = split(server).ok_or("this is not the address of a server")?;
    let addr = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "the name cannot be looked up".to_owned())?
        .next()
        .ok_or("the name has no address")?;
    let local = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let failed = |e: std::io::Error| match e.kind() {
        ErrorKind::ConnectionRefused => "the server refused the connection".to_owned(),
        _ => e.to_string(),
    };
    let socket = UdpSocket::bind(local).await.map_err(failed)?;
    // Only answers of this address are read.
    socket.connect(addr).await.map_err(failed)?;
    // Instead of the time: a number that only the server can repeat.
    let cookie = uuid::Uuid::new_v4().as_u128().to_be_bytes();
    let cookie: [u8; 8] = std::array::from_fn(|i| cookie[i] ^ cookie[i + 8]);
    let mut question = [0u8; 48];
    question[0] = 0x23; // version 4, client
    question[40..].copy_from_slice(&cookie);
    // The way there and back is measured with a clock that never jumps.
    let started = std::time::Instant::now();
    let sent = SystemTime::now();
    socket.send(&question).await.map_err(failed)?;
    let mut answer = [0u8; 512];
    let n = socket.recv(&mut answer).await.map_err(failed)?;
    let received = sent + started.elapsed();
    read(&answer[..n], cookie, stamp(sent), stamp(received))
}

async fn ask_one(server: String) -> Answer {
    let result = tokio::time::timeout(TIMEOUT, exchange(&server))
        .await
        .unwrap_or_else(|_| Err("no answer within 5 seconds; is UDP port 123 open?".into()));
    let (measured, error) = match result {
        Ok(m) => (Some(m), None),
        Err(e) => (None, Some(e)),
    };
    Answer {
        server,
        offset_ms: measured.map(|m| m.0),
        delay_ms: measured.map(|m| m.1),
        stratum: measured.map(|m| m.2),
        error,
    }
}

/// Ask the first [`MAX_SERVERS`] servers at the same time.
pub async fn ask(servers: &[String]) -> Vec<Answer> {
    let asked: Vec<_> = servers
        .iter()
        .take(MAX_SERVERS)
        .map(|s| tokio::spawn(ask_one(s.clone())))
        .collect();
    let mut out = vec![];
    for a in asked {
        out.extend(a.await);
    }
    out
}

/// The middle of the offsets, so that one wrong server among three does not
/// count. Of two, the one that answered faster.
pub fn offset(answers: &[Answer]) -> Option<f64> {
    let mut good: Vec<(f64, f64)> = answers
        .iter()
        .filter_map(|a| a.offset_ms.zip(a.delay_ms))
        .collect();
    if good.len() == 2 {
        good.sort_by(|a, b| a.1.total_cmp(&b.1));
        return Some(good[0].0);
    }
    good.sort_by(|a, b| a.0.total_cmp(&b.0));
    good.get(good.len() / 2).map(|g| g.0)
}

// ------------------------------------------------- servers of the system

/// The time servers that this machine is set to use: those of chrony, ntpd
/// or systemd-timesyncd, whichever has any. `root` is `/`.
pub fn of_system(root: &Path) -> Vec<String> {
    let text = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_default();
    let dir = |p: &str, ends: &str| {
        let mut files: Vec<_> = std::fs::read_dir(root.join(p))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|f| f.to_string_lossy().ends_with(ends))
            .collect();
        files.sort();
        files
            .iter()
            .map(|f| std::fs::read_to_string(f).unwrap_or_default() + "\n")
            .collect::<String>()
    };
    let chrony = [
        text("etc/chrony.conf"),
        text("etc/chrony/chrony.conf"),
        dir("etc/chrony.d", ".conf"),
        dir("etc/chrony/conf.d", ".conf"),
        dir("etc/chrony/sources.d", ".sources"),
        dir("run/chrony-dhcp", ".sources"),
        text("etc/ntp.conf"),
        text("etc/ntpsec/ntp.conf"),
    ];
    let mut found: Vec<String> = chrony.join("\n").lines().filter_map(directive).collect();
    if found.is_empty() {
        let timesyncd = [
            text("etc/systemd/timesyncd.conf"),
            dir("etc/systemd/timesyncd.conf.d", ".conf"),
            dir("run/systemd/timesyncd.conf.d", ".conf"),
            dir("usr/lib/systemd/timesyncd.conf.d", ".conf"),
            text("run/systemd/netif/state"),
        ]
        .join("\n");
        found = setting(&timesyncd, "NTP=");
        if found.is_empty() {
            found = setting(&timesyncd, "FallbackNTP=");
        }
        // Distributions write their built-in servers as a comment.
        if found.is_empty() {
            found = setting(&timesyncd, "#FallbackNTP=");
        }
    }
    found.retain(|s| valid(s));
    let mut seen = std::collections::HashSet::new();
    found.retain(|s| seen.insert(s.clone()));
    found
}

/// `server time.example.com iburst`, and the same with `pool` and `peer`.
fn directive(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    let kind = words.next()?.to_ascii_lowercase();
    let server = words.next()?;
    // 127.127.x.x is a clock driver of ntpd, not a server.
    (matches!(kind.as_str(), "server" | "pool" | "peer") && !server.starts_with("127.127."))
        .then(|| server.to_owned())
}

fn setting(text: &str, key: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(key))
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1 << 32;

    fn packet(first: u8, stratum: u8, cookie: [u8; 8], arrived: u64, left: u64) -> [u8; 48] {
        let mut p = [0; 48];
        p[0] = first;
        p[1] = stratum;
        p[24..32].copy_from_slice(&cookie);
        p[32..40].copy_from_slice(&arrived.to_be_bytes());
        p[40..].copy_from_slice(&left.to_be_bytes());
        p
    }

    #[test]
    fn offset_and_delay() {
        let c = *b"12345678";
        // Ten seconds behind; one second each way, one second in the server.
        let sent = 1000 * SEC;
        let p = packet(0x24, 2, c, 1011 * SEC, 1012 * SEC);
        assert_eq!(read(&p, c, sent, 1003 * SEC), Ok((-10_000.0, 2000.0, 2)));
        // Across the end of the 32 bits in 2036.
        let p = packet(0x24, 2, c, SEC, SEC);
        let (off, ..) = read(&p, c, 0u64.wrapping_sub(SEC), 0u64.wrapping_sub(SEC)).expect("read");
        assert_eq!(off, -2000.0);
    }

    #[test]
    fn bad_answers_are_refused() {
        let c = *b"12345678";
        for bad in [
            packet(0x24, 2, *b"other...", SEC, SEC),
            packet(0x23, 2, c, SEC, SEC),
            packet(0x24, 0, c, SEC, SEC),
            packet(0xe4, 2, c, SEC, SEC),
            packet(0x24, 16, c, SEC, SEC),
            packet(0x24, 2, c, 0, 0),
        ] {
            assert!(read(&bad, c, SEC, SEC).is_err(), "{bad:?}");
        }
        assert!(read(&[0x24; 47], c, SEC, SEC).is_err());
    }

    #[test]
    fn names_are_checked() {
        for ok in [
            "pool.ntp.org",
            "10.0.0.1",
            "ntp:1123",
            "::1",
            "[::1]:123",
            "[fe80::1]",
        ] {
            assert!(valid(ok), "{ok}");
        }
        for bad in [
            "", " ", "a b", "http://x", "x:0", "x:99999", "-x", "a..b", "[x]", "[::1", "x/y",
            "é.org",
        ] {
            assert!(!valid(bad), "{bad}");
        }
    }

    #[test]
    fn one_wrong_server_does_not_count() {
        let a = |offset: f64, delay: f64| Answer {
            server: "x".into(),
            offset_ms: Some(offset),
            delay_ms: Some(delay),
            stratum: Some(2),
            error: None,
        };
        assert_eq!(
            offset(&[a(1.0, 1.0), a(90_000.0, 1.0), a(2.0, 1.0)]),
            Some(2.0)
        );
        assert_eq!(offset(&[a(90_000.0, 9.0), a(2.0, 1.0)]), Some(2.0));
        assert_eq!(offset(&[]), None);
    }

    #[test]
    fn servers_of_the_system() {
        let root = std::env::temp_dir().join(format!("ntp-{}", uuid::Uuid::new_v4()));
        let put = |p: &str, text: &str| {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().expect("parent")).expect("dir");
            std::fs::write(f, text).expect("write");
        };
        assert!(of_system(&root).is_empty());
        put(
            "etc/systemd/timesyncd.conf",
            "[Time]\n#NTP=\n#FallbackNTP=ntp.ubuntu.com\n",
        );
        assert_eq!(of_system(&root), ["ntp.ubuntu.com"]);
        put(
            "etc/systemd/timesyncd.conf.d/own.conf",
            "[Time]\nNTP=10.0.0.1 10.0.0.2\n",
        );
        assert_eq!(of_system(&root), ["10.0.0.1", "10.0.0.2"]);
        put(
            "etc/chrony.conf",
            "# server no.example\npool 2.rocky.pool.ntp.org iburst\nserver 127.127.1.0\nserver a;b\n",
        );
        assert_eq!(of_system(&root), ["2.rocky.pool.ntp.org"]);
        std::fs::remove_dir_all(root).expect("remove");
    }

    #[tokio::test]
    async fn asks_a_server() {
        let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let at = s.local_addr().expect("addr").to_string();
        tokio::spawn(async move {
            let mut q = [0; 48];
            let (_, from) = s.recv_from(&mut q).await.expect("recv");
            let cookie = std::array::from_fn(|i| q[40 + i]);
            // This machine is an hour ahead of that server.
            let now = stamp(SystemTime::now()) - 3600 * SEC;
            s.send_to(&packet(0x24, 1, cookie, now, now), from)
                .await
                .expect("send");
        });
        let a = ask(&[at, "no.such.name.invalid".into()]).await;
        let off = a[0].offset_ms.expect("offset");
        assert!((off - 3_600_000.0).abs() < 1000.0, "{off}");
        assert!(a[1].error.is_some());
    }
}
