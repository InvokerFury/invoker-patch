//! Syslog messages: RFC 5424, RFC 3164 and what firewalls send instead.

use std::sync::LazyLock;

use regex::Regex;
use time::{OffsetDateTime, UtcOffset};

use crate::{Category, Outcome, SecurityEvent, Severity, ip, port, times};

/// Longest message that is read.
pub const MAX_MESSAGE: usize = 16 * 1024;

#[derive(Debug, Default)]
struct Header<'a> {
    level: Option<u8>,
    facility: Option<u8>,
    at: Option<OffsetDateTime>,
    host: Option<&'a str>,
    program: Option<&'a str>,
    message: &'a str,
}

/// `local` is the offset for times without one, `now` completes times
/// without a year. `None` for an empty message.
pub fn parse(line: &str, local: UtcOffset, now: OffsetDateTime) -> Option<SecurityEvent> {
    let line = line.trim_matches(|c: char| c.is_whitespace() || c == '\0' || c == '\u{FEFF}');
    if line.is_empty() {
        return None;
    }
    let h = header(line, local, now);
    let mut e = SecurityEvent {
        occurred_at: h.at,
        host: h.host.map(str::to_owned),
        severity: h.level.map_or(Severity::Info, Severity::from_syslog),
        category: match h.facility {
            Some(4 | 10) => Category::Authentication,
            Some(0 | 3 | 9) => Category::System,
            _ => Category::Other,
        },
        title: match h.program {
            Some(p) if !h.message.is_empty() => format!("{p}: {}", h.message),
            Some(p) => p.to_owned(),
            None => h.message.to_owned(),
        },
        raw: line.to_owned(),
        ..SecurityEvent::default()
    };
    details(&mut e, h.program.unwrap_or_default(), h.message, local);
    Some(e.finish())
}

fn header<'a>(line: &'a str, local: UtcOffset, now: OffsetDateTime) -> Header<'a> {
    let mut h = Header::default();
    let mut rest = line;
    if let Some((pri, after)) = line.strip_prefix('<').and_then(|l| l.split_once('>'))
        && pri.len() <= 3
        && let Ok(n) = pri.parse::<u8>()
        && n <= 191
    {
        (h.level, h.facility) = (Some(n & 7), Some(n >> 3));
        rest = after;
        if let Some(new) = rest.strip_prefix("1 ")
            && rfc5424(&mut h, new).is_some()
        {
            return h;
        }
    }
    // A firewall that writes only pairs has no header.
    if !starts_with_pair(rest) {
        rest = rfc3164(&mut h, rest, local, now);
    }
    h.message = rest.trim();
    h
}

/// `TIMESTAMP HOST APP PROCID MSGID [data] message`
fn rfc5424<'a>(h: &mut Header<'a>, s: &'a str) -> Option<()> {
    let mut parts = s.splitn(6, ' ');
    let mut next = || parts.next().map(|p| (p != "-").then_some(p));
    let (at, host, app, _pid, _id) = (next()?, next()?, next()?, next()?, next()?);
    let rest = parts.next().unwrap_or_default();
    let message = if let Some(m) = rest.strip_prefix('-') {
        m
    } else if rest.starts_with('[') {
        after_data(rest)?
    } else {
        return None;
    };
    h.at = at.and_then(|t| times::parse(t, UtcOffset::UTC));
    h.host = host;
    h.program = app;
    h.message = message.trim_start_matches([' ', '\u{FEFF}']);
    Some(())
}

/// What follows `[id a="b \] c"][id2]`.
fn after_data(s: &str) -> Option<&str> {
    let (mut quoted, mut escaped, mut inside) = (false, false, false);
    for (i, c) in s.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' if inside => quoted = !quoted,
            '[' if !inside => inside = true,
            ']' if !quoted => inside = false,
            _ if !inside => return Some(&s[i..]),
            _ => {}
        }
    }
    (!inside).then_some("")
}

/// `Oct 11 22:14:15 host program[pid]: message`, or the same with a time
/// like RFC 3339. Returns the message.
fn rfc3164<'a>(h: &mut Header<'a>, s: &'a str, local: UtcOffset, now: OffsetDateTime) -> &'a str {
    let after_time = times::bsd(s, local, now).or_else(|| {
        let (first, rest) = s.split_once(' ')?;
        Some((times::parse(first, local)?, rest))
    });
    let Some((at, rest)) = after_time else {
        return program(h, s);
    };
    h.at = Some(at);
    let rest = rest.trim_start();
    // Without a host, the program comes first.
    if let Some((first, after)) = rest.split_once(' ')
        && !first.ends_with(':')
        && is_host(first)
    {
        h.host = Some(first);
        return program(h, after);
    }
    program(h, rest)
}

fn is_host(s: &str) -> bool {
    s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn program<'a>(h: &mut Header<'a>, s: &'a str) -> &'a str {
    if let Some((tag, message)) = s
        .split_once(": ")
        .or_else(|| s.strip_suffix(':').map(|t| (t, "")))
    {
        let name = tag.split_once('[').map_or(tag, |(n, _)| n);
        let ok = |b: u8| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b'@' | b'(' | b')')
        };
        if !name.is_empty() && tag.len() <= 64 && name.bytes().all(ok) {
            h.program = Some(name);
            return message;
        }
    }
    s
}

struct Patterns {
    failed: Regex,
    accepted: Regex,
    invalid: Regex,
    pam: Regex,
    sudo: Regex,
}

/// An SSH client chooses the user name, so what follows it is matched up to
/// the end of the line: a name cannot stand in for the address.
static PATTERNS: LazyLock<Option<Patterns>> = LazyLock::new(|| {
    let r = |s| Regex::new(s).ok();
    Some(Patterns {
        failed: r(
            r"^Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh2)?$",
        )?,
        accepted: r(
            r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh2)?(?:: .*)?$",
        )?,
        invalid: r(r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port (?P<port>\d+))?$")?,
        pam: r(
            r"^(?:pam_\w+\([^)]*\): )?authentication failure; .*?\brhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?$",
        )?,
        sudo: r(
            r"^\s*(?P<user>\S+) : (?P<problem>[^;=]* ; )?(?:TTY=[^;]* ; )?PWD=.* ; USER=\S+ ; (?:.* )?COMMAND=",
        )?,
    })
});

/// rsyslog can fold the same message into
/// `message repeated 2 times: [ the message]`.
fn once(message: &str) -> &str {
    message
        .strip_prefix("message repeated ")
        .and_then(|m| m.split_once(" times: ["))
        .filter(|(n, _)| n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(_, m)| m.strip_suffix(']'))
        .map_or(message, str::trim)
}

fn details(e: &mut SecurityEvent, program: &str, message: &str, local: UtcOffset) {
    let name = program.rsplit('/').next().unwrap_or(program);
    if let Some(p) = PATTERNS.as_ref() {
        let message = once(message);
        let found = match name {
            "sshd" | "sshd-session" => [
                (&p.failed, Outcome::Failure, Severity::Low),
                (&p.accepted, Outcome::Success, Severity::Info),
                (&p.invalid, Outcome::Failure, Severity::Low),
                (&p.pam, Outcome::Failure, Severity::Low),
            ]
            .into_iter()
            .find_map(|(r, o, s)| Some((r.captures(message)?, o, s, Category::Authentication))),
            "sudo" => p.sudo.captures(message).map(|c| {
                if c.name("problem").is_some() {
                    (c, Outcome::Failure, Severity::Medium, Category::Privilege)
                } else {
                    (c, Outcome::Success, Severity::Info, Category::Privilege)
                }
            }),
            _ => None,
        };
        if let Some((c, outcome, severity, category)) = found {
            let get = |n: &str| c.name(n).map(|m| m.as_str().to_owned());
            (e.outcome, e.severity, e.category) = (Some(outcome), severity, category);
            e.username = get("user");
            e.source_ip = ip(get("ip"));
            e.source_port = port(get("port"));
            return;
        }
    }
    // Only programs that write nothing but pairs: elsewhere a pair can be
    // part of what a stranger sent.
    let netfilter = name == "kernel" && message.contains(" SRC=") && message.contains(" PROTO=");
    if netfilter {
        let get = |k| {
            pairs(message)
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_owned())
        };
        e.category = Category::Network;
        e.source_ip = ip(get("SRC"));
        e.destination_ip = ip(get("DST"));
        e.source_port = port(get("SPT"));
        e.destination_port = port(get("DPT"));
        // The prefix that the rule writes; UFW says what it did.
        if message.contains("[UFW BLOCK]") {
            e.outcome = Some(Outcome::Blocked);
        } else if message.contains("[UFW ALLOW]") {
            e.outcome = Some(Outcome::Allowed);
        }
    } else if starts_with_pair(message) {
        from_pairs(e, message, local);
    }
}

/// Firewalls such as FortiGate, and records of auditd.
fn from_pairs(e: &mut SecurityEvent, message: &str, local: UtcOffset) {
    let all: Vec<(&str, &str)> = pairs(message).take(200).collect();
    let get = |names: &[&str]| {
        names.iter().find_map(|n| {
            all.iter()
                .find(|(k, v)| k == n && !v.is_empty() && *v != "N/A" && *v != "?")
                .map(|(_, v)| (*v).to_owned())
        })
    };
    let audit = get(&["type"]).filter(|_| message.contains("msg=audit("));
    e.source_ip = ip(get(&["srcip", "src_ip", "src", "remip", "addr"]));
    e.destination_ip = ip(get(&["dstip", "dst_ip", "dst"]));
    e.source_port = port(get(&["srcport", "src_port", "spt"]));
    e.destination_port = port(get(&["dstport", "dst_port", "dpt"]));
    e.username = get(&["user", "usrname", "username", "acct"]);
    // `hostname` is not the sender: for auditd it is the machine that logs in,
    // for a web filter the site that somebody opened.
    e.host = e.host.take().or_else(|| match all.first() {
        Some(("node", n)) if audit.is_some() => Some((*n).to_owned()),
        _ => get(&["devname"]),
    });
    if let Some(kind) = audit {
        // auditd puts its own pairs in quotes, after those of the kernel.
        let inner = message.split_once("msg='").map_or("", |(_, m)| m);
        let inner = |k: &str| {
            pairs(inner)
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.trim_end_matches('\'').to_owned())
        };
        e.username = inner("acct").or(e.username.take()).filter(|u| u != "?");
        e.source_ip = ip(inner("addr"));
        // The enriched format goes on right after the quote.
        let result = inner("res").unwrap_or_default();
        e.outcome = match result.split(|c: char| !c.is_ascii_alphabetic()).next() {
            Some("success") => Some(Outcome::Success),
            Some("failed") => Some(Outcome::Failure),
            _ => None,
        };
        e.category = match kind.as_str() {
            k if k.starts_with("USER_CMD") => Category::Privilege,
            k if k.starts_with("USER_") || k.starts_with("CRED_") => Category::Authentication,
            k if k.contains("CONFIG") || k.contains("POLICY") => Category::Configuration,
            "EXECVE" | "SYSCALL" => Category::Process,
            "PATH" => Category::File,
            _ => Category::System,
        };
        if e.outcome == Some(Outcome::Failure) {
            e.severity = Severity::Low;
        }
        // `audit(1798254245.123:456)`: the number joins the records of one event.
        if let Some((time, serial)) = message
            .split_once("msg=audit(")
            .and_then(|(_, r)| r.split_once(')'))
            .and_then(|(id, _)| id.split_once(':'))
        {
            e.occurred_at = times::parse(time, UtcOffset::UTC).or(e.occurred_at);
            e.correlation_id = Some(serial.to_owned());
        }
        e.title = format!(
            "auditd: {kind}{}",
            inner("op").map(|o| format!(" {o}")).unwrap_or_default()
        );
        return;
    }
    if let (Some(d), Some(t)) = (get(&["date"]), get(&["time"])) {
        let tz = get(&["tz"])
            .and_then(|z| times::parse_offset(&z))
            .unwrap_or(local);
        e.occurred_at = times::parse(&format!("{d} {t}"), tz).or(e.occurred_at);
    }
    e.rule_id = get(&["attackid", "logid"]);
    e.correlation_id = get(&["sessionid"]);
    if let Some(s) =
        get(&["severity", "crlevel", "level", "pri"]).and_then(|s| Severity::from_word(&s))
    {
        e.severity = s;
    }
    // `action="login" status="failed"`: the first that says how it ended.
    e.outcome =
        ["action", "status"]
            .iter()
            .find_map(|k| match get(&[k])?.to_ascii_lowercase().as_str() {
                "deny" | "denied" | "blocked" | "block" | "dropped" | "drop" | "reset" => {
                    Some(Outcome::Blocked)
                }
                "accept" | "allow" | "allowed" | "passthrough" | "detected" => {
                    Some(Outcome::Allowed)
                }
                "failed" | "failure" => Some(Outcome::Failure),
                "success" => Some(Outcome::Success),
                _ => None,
            });
    e.category = match get(&["subtype"]).as_deref() {
        Some("virus") => Category::Malware,
        Some("waf" | "webfilter") => Category::Web,
        Some("user" | "vpn") => Category::Authentication,
        Some("system") => Category::System,
        _ if e.source_ip.is_some() => Category::Network,
        _ => e.category,
    };
    if let Some(t) = get(&["attack", "virus", "logdesc", "msg", "message"]) {
        e.title = t;
    } else if let (Some(s), Some(d)) = (e.source_ip, e.destination_ip) {
        let what = get(&["action"]).unwrap_or_else(|| "traffic".into());
        let port = e
            .destination_port
            .map(|p| format!(" port {p}"))
            .unwrap_or_default();
        e.title = format!("{what}: {s} to {d}{port}");
    }
}

fn starts_with_pair(s: &str) -> bool {
    pairs(s)
        .next()
        .is_some_and(|(k, _)| s.trim_start().starts_with(k))
}

/// `key=value key="two words"`. Words without `=` are skipped.
fn pairs(s: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = s;
    std::iter::from_fn(move || {
        loop {
            rest = rest.trim_start_matches([' ', ',', '\t']);
            if rest.is_empty() {
                return None;
            }
            let end = rest.find(['=', ' ', ',', '\t']).unwrap_or(rest.len());
            let (key, after) = rest.split_at(end);
            let Some(value) = after.strip_prefix('=') else {
                rest = after;
                continue;
            };
            let value = if let Some(v) = value.strip_prefix('"') {
                let mut escaped = false;
                let close = v
                    .char_indices()
                    .find(|(_, c)| {
                        let end = *c == '"' && !escaped;
                        escaped = *c == '\\' && !escaped;
                        end
                    })
                    .map_or(v.len(), |(i, _)| i);
                rest = v.get(close + 1..).unwrap_or_default();
                &v[..close]
            } else {
                let close = value.find([' ', '\t']).unwrap_or(value.len());
                rest = &value[close..];
                value[..close].trim_end_matches(',')
            };
            if !key.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Some((key, value));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-26 10:00:00 UTC);

    fn read(s: &str) -> SecurityEvent {
        parse(s, UtcOffset::UTC, NOW).expect("event")
    }
    fn addr(i: Option<std::net::IpAddr>) -> String {
        i.map(|i| i.to_string()).unwrap_or_default()
    }

    #[test]
    fn ssh_logins() {
        let e = read(
            "<38>Dec 26 09:59:58 web-1 sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 51022 ssh2",
        );
        assert_eq!(e.occurred_at, Some(datetime!(2026-12-26 09:59:58 UTC)));
        assert_eq!(
            (e.host.as_deref(), e.username.as_deref()),
            (Some("web-1"), Some("admin"))
        );
        assert_eq!(
            (addr(e.source_ip).as_str(), e.source_port),
            ("203.0.113.9", Some(51022))
        );
        assert_eq!(
            (e.category, e.outcome, e.severity),
            (
                Category::Authentication,
                Some(Outcome::Failure),
                Severity::Low
            )
        );
        assert!(e.title.starts_with("sshd: Failed password"));

        let e = read(
            "<86>1 2026-12-26T16:59:58.123+07:00 web-1 sshd 99 - - Accepted publickey for ana from 10.0.0.7 port 40000 ssh2: ED25519 SHA256:abc",
        );
        assert_eq!(e.occurred_at, Some(datetime!(2026-12-26 09:59:58.123 UTC)));
        assert_eq!(
            (e.username.as_deref(), e.outcome),
            (Some("ana"), Some(Outcome::Success))
        );

        let e = read(
            "<38>Dec 26 09:59:58 web-1 sshd-session[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root",
        );
        assert_eq!(
            (addr(e.source_ip).as_str(), e.username.as_deref()),
            ("203.0.113.9", Some("root"))
        );
    }

    /// The user name is up to whoever connects.
    #[test]
    fn a_user_name_does_not_replace_the_address() {
        let e = read(
            "<38>Dec 26 09:59:58 web-1 sshd[1]: Failed password for invalid user x from 10.0.0.1 port 1 ssh2 from 203.0.113.9 port 2 ssh2",
        );
        assert_eq!(
            (addr(e.source_ip).as_str(), e.source_port),
            ("203.0.113.9", Some(2))
        );
        let e = read(
            "<38>Dec 26 09:59:58 web-1 sshd[1]: Invalid user a srcip=1.1.1.1 from 203.0.113.9 port 2",
        );
        assert_eq!(addr(e.source_ip), "203.0.113.9");
        // Pairs in the text of another program say nothing.
        let e = read("<30>Dec 26 09:59:58 web-1 app[1]: request srcip=1.1.1.1 user=root");
        assert_eq!((e.source_ip, e.username), (None, None));
    }

    #[test]
    fn sudo() {
        let e = read(
            "<85>Dec 26 09:59:58 web-1 sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/mysql --password hunter2",
        );
        assert_eq!(
            (e.username.as_deref(), e.category, e.outcome),
            (Some("ana"), Category::Privilege, Some(Outcome::Success))
        );
        assert!(!e.raw.contains("hunter2") && !e.title.contains("hunter2"));
        let e = read(
            "<81>Dec 26 09:59:58 web-1 sudo:  bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
        );
        assert_eq!(
            (e.outcome, e.severity),
            (Some(Outcome::Failure), Severity::Medium)
        );
    }

    #[test]
    fn firewalls() {
        let e = read(
            "<4>Dec 26 09:59:58 web-1 kernel: [123.4] [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.9 DST=10.0.0.5 LEN=40 PROTO=TCP SPT=51000 DPT=23 WINDOW=1",
        );
        assert_eq!(
            (
                addr(e.source_ip).as_str(),
                addr(e.destination_ip).as_str(),
                e.destination_port
            ),
            ("203.0.113.9", "10.0.0.5", Some(23))
        );
        assert_eq!(
            (e.category, e.outcome),
            (Category::Network, Some(Outcome::Blocked))
        );

        let e = read(
            r#"<185>date=2026-12-26 time=16:59:58 devname="FGT-1" devid="FG1" logid="0419016384" type="utm" subtype="ips" level="alert" severity="critical" srcip=203.0.113.9 dstip=10.0.0.5 srcport=1 dstport=443 sessionid=77 action="dropped" attack="Test.Overflow" attackid=1234 tz="+0700" msg="a \"b\" srcip=9.9.9.9""#,
        );
        assert_eq!(e.occurred_at, Some(datetime!(2026-12-26 09:59:58 UTC)));
        assert_eq!(
            (e.host.as_deref(), e.title.as_str()),
            (Some("FGT-1"), "Test.Overflow")
        );
        assert_eq!(
            (e.severity, e.outcome, e.rule_id.as_deref()),
            (Severity::Critical, Some(Outcome::Blocked), Some("1234"))
        );
        assert_eq!(
            (addr(e.source_ip).as_str(), e.correlation_id.as_deref()),
            ("203.0.113.9", Some("77"))
        );
    }

    #[test]
    fn auditd() {
        let e = read(
            r#"<13>Dec 26 09:59:58 web-1 audispd: type=USER_LOGIN msg=audit(1798279198.500:42): pid=1 uid=0 auid=42 ses=4 msg='op=login acct="root" exe="/usr/sbin/sshd" hostname=? addr=203.0.113.9 terminal=ssh res=failed'"#,
        );
        assert_eq!(
            (e.username.as_deref(), addr(e.source_ip).as_str(), e.outcome),
            (Some("root"), "203.0.113.9", Some(Outcome::Failure))
        );
        assert_eq!(
            (e.correlation_id.as_deref(), e.title.as_str()),
            (Some("42"), "auditd: USER_LOGIN login")
        );
        assert_eq!(e.occurred_at, Some(datetime!(2026-12-26 09:59:58.5 UTC)));
    }

    /// What a sender or a relay changes must not hide a login.
    #[test]
    fn variants_of_logins() {
        let failed = |s: &str| {
            let e = read(s);
            assert_eq!(e.outcome, Some(Outcome::Failure), "{s}");
            e
        };
        for s in [
            "<38>Dec 26 09:59:58.123 web-1 sshd[1]: Failed password for root from 203.0.113.9 port 2 ssh2",
            "<38>Dec 26 09:59:58 web-1 sshd[1]: message repeated 2 times: [ Failed password for root from 203.0.113.9 port 2 ssh2]",
        ] {
            let e = failed(s);
            assert_eq!(
                (
                    e.host.as_deref(),
                    e.username.as_deref(),
                    addr(e.source_ip).as_str()
                ),
                (Some("web-1"), Some("root"), "203.0.113.9"),
                "{s}"
            );
        }
        let e = failed(
            r#"<185>date=2026-12-26 time=09:59:58 devname="FGT-1" type="event" subtype="system" logdesc="Admin login failed" user="admin" srcip=203.0.113.9 action="login" status="failed""#,
        );
        assert_eq!(e.username.as_deref(), Some("admin"));
        // The machine that logs in is not the one that reports it.
        let record = r#"type=USER_LOGIN msg=audit(1798279198.500:42): pid=1 msg='op=login acct="root" hostname=evil.example addr=203.0.113.9 terminal=ssh res=failed'"#;
        for (s, host) in [
            (format!("<13>{record}"), None),
            (format!("<13>node=web-1 {record}"), Some("web-1")),
            (
                format!("<13>{record}\u{1d}UID=\"root\" AUID=\"unset\""),
                None,
            ),
            (format!("<13>{record}#035UID=\"root\""), None),
        ] {
            assert_eq!(failed(&s).host.as_deref(), host, "{s}");
        }
        let e = read("<85>Dec 26 09:59:58 web-1 sudo:  ana : PWD=/ ; USER=root ; COMMAND=/bin/sh");
        assert_eq!(
            (e.username.as_deref(), e.category, e.outcome),
            (Some("ana"), Category::Privilege, Some(Outcome::Success))
        );
    }

    #[test]
    fn headers() {
        let e = read(
            "<165>1 2026-12-26T09:59:58Z host.example app 1 ID47 [a@1 x=\"y \\\" ] z\"][b@2] \u{FEFF}hello",
        );
        assert_eq!(
            (e.host.as_deref(), e.title.as_str()),
            (Some("host.example"), "app: hello")
        );
        // Local time of the sender.
        let jakarta = UtcOffset::from_hms(7, 0, 0).expect("offset");
        let e = parse("<13>Dec 26 16:59:58 web-1 app: x", jakarta, NOW).expect("event");
        assert_eq!(e.occurred_at, Some(datetime!(2026-12-26 09:59:58 UTC)));
        let e = read("<13>2026-12-26T16:59:58+07:00 web-1 app[7]: x");
        assert_eq!(
            (e.occurred_at, e.host.as_deref()),
            (Some(datetime!(2026-12-26 09:59:58 UTC)), Some("web-1"))
        );
        assert_eq!(read("<13>app: only a program").title, "app: only a program");
        assert_eq!(read("just text").title, "just text");
        assert_eq!(
            read("<11>Dec 26 09:59:58 web-1 app: x").severity,
            Severity::Medium
        );
    }

    /// Whatever arrives, nothing panics and everything has its limits.
    #[test]
    fn broken_messages() {
        assert_eq!(parse(" \0\n", UtcOffset::UTC, NOW), None);
        let mut state = 7u32;
        let words = [
            "<",
            ">",
            "13",
            "999",
            "1 ",
            "[",
            "]",
            "\"",
            "\\",
            "=",
            " ",
            ":",
            "é",
            "\u{202E}",
            "\0",
            "Dec 26 09:59:58",
            "2026-12-26T",
            "sshd[1]: ",
            "Failed password for ",
            " from ",
            " port ",
            "kernel: ",
            " SRC=",
            " PROTO=",
            "type=X msg=audit(",
            ")",
            "msg='",
            "date=",
            "time=",
            "sudo: ",
            " : TTY= ; PWD= ; USER=x ; COMMAND=",
            "-",
            "+0700",
        ];
        for _ in 0..20_000 {
            let mut s = String::new();
            for _ in 0..12 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                s.push_str(words[(state >> 16) as usize % words.len()]);
            }
            if let Some(e) = parse(&s, UtcOffset::UTC, NOW) {
                assert!(
                    !e.title.is_empty() && !e.title.contains(['\0', '\n', '\u{202E}']),
                    "{s:?}"
                );
            }
        }
        let long = format!(
            "<13>Dec 26 09:59:58 web-1 sshd: Failed password for {} from 1.1.1.1 port 1",
            " from ".repeat(20_000)
        );
        let started = std::time::Instant::now();
        read(&long);
        assert!(started.elapsed().as_millis() < 2000);
    }
}
