//! Checks of what is not a host with an agent: a website, a TCP port, a
//! certificate and the registration of a domain. The server makes them
//! itself, see `docs/operations/external-checks.md`.
//!
//! [`Target::parse`] is what a person may enter, [`run`] makes one check. Of
//! an answer only the status, the certificate or the end of the registration
//! is used; nothing else is kept.

mod domain;
pub mod ntp;
mod tls;

use std::time::{Duration, Instant};

use invoker_egress::Reach;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub use domain::{Registries, end_in_whois};

/// One attempt to reach a website, port or certificate.
const ATTEMPT: Duration = Duration::from_secs(15);

const DAY: i64 = 86_400;

/// What is checked. Values are in one form after [`Target::parse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A GET request to `url` is answered with `status`, or 200 to 399.
    Website {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        /// Accept a certificate that browsers do not trust.
        #[serde(default)]
        any_certificate: bool,
    },
    /// A program accepts connections.
    Port { host: String, port: u16 },
    /// The certificate lasts longer than `days`, and browsers trust it.
    Certificate {
        host: String,
        port: u16,
        days: u16,
        #[serde(default)]
        any_certificate: bool,
    },
    /// The registration lasts longer than `days`.
    Domain { domain: String, days: u16 },
}

/// A host name or IP address that a person entered, in its usual form.
pub fn host_name(s: &str) -> Result<String, String> {
    let bad = || format!("{s:?} is not a host name or IP address");
    let s = s.trim();
    // The parser of addresses leaves out line ends and tabs.
    if s.chars().any(char::is_control) {
        return Err(bad());
    }
    let bracketed = if s.contains(':') && !s.starts_with('[') {
        format!("[{s}]")
    } else {
        s.to_owned()
    };
    // Also turns other spellings of an address, and names with other
    // letters, into the usual one.
    let url = Url::parse(&format!("https://{bracketed}/")).map_err(|_| bad())?;
    let host = url.host_str().unwrap_or_default();
    let rest = url.port().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some();
    if rest || !valid_host(host) {
        return Err(bad());
    }
    Ok(host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_owned())
}

fn valid_host(host: &str) -> bool {
    host.starts_with('[')
        || (!host.is_empty()
            && host.len() <= 253
            // One dot may end a name. Without this, `81..` would become `81`,
            // another address.
            && !host.strip_suffix('.').unwrap_or(host).split('.').any(str::is_empty)
            && host.bytes().any(|b| b.is_ascii_alphanumeric())
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
}

impl Target {
    /// Read and check what a person entered.
    pub fn parse(v: serde_json::Value) -> Result<Self, String> {
        let t: Target = serde_json::from_value(v).map_err(|e| e.to_string())?;
        let days_ok = |d: u16| {
            (d <= 365)
                .then_some(d)
                .ok_or("days must be between 0 and 365")
        };
        let port_ok = |p: u16| (p > 0).then_some(p).ok_or("port must be 1 to 65535");
        Ok(match t {
            Target::Website {
                url,
                status,
                any_certificate,
            } => {
                let mut u = Url::parse(url.trim())
                    .map_err(|_| "the address must look like https://www.example.com/")?;
                if !matches!(u.scheme(), "http" | "https") {
                    return Err("the address must start with http:// or https://".into());
                }
                if !u.username().is_empty() || u.password().is_some() {
                    return Err("the address must not contain a user or password".into());
                }
                if !valid_host(u.host_str().unwrap_or_default()) {
                    return Err("the address has no valid host name".into());
                }
                u.set_fragment(None);
                if u.as_str().len() > 1000 {
                    return Err("the address is too long".into());
                }
                if status.is_some_and(|s| !(100..=599).contains(&s)) {
                    return Err("status must be 100 to 599".into());
                }
                Target::Website {
                    url: u.into(),
                    status,
                    any_certificate,
                }
            }
            Target::Port { host, port } => Target::Port {
                host: host_name(&host)?,
                port: port_ok(port)?,
            },
            Target::Certificate {
                host,
                port,
                days,
                any_certificate,
            } => Target::Certificate {
                host: host_name(&host)?,
                port: port_ok(port)?,
                days: days_ok(days)?,
                any_certificate,
            },
            Target::Domain { domain, days } => {
                let name = host_name(&domain)?;
                let labels: Vec<&str> = name.split('.').collect();
                let top = labels.last().copied().unwrap_or_default();
                if labels.len() < 2
                    || labels.iter().any(|l| l.is_empty() || l.starts_with('-'))
                    || !top.starts_with(|c: char| c.is_ascii_alphabetic())
                    || name.contains(':')
                {
                    return Err(format!("{domain:?} is not a domain such as example.com"));
                }
                Target::Domain {
                    domain: name,
                    days: days_ok(days)?,
                }
            }
        })
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Target::Website { .. } => "website",
            Target::Port { .. } => "port",
            Target::Certificate { .. } => "certificate",
            Target::Domain { .. } => "domain",
        }
    }

    /// Seconds between two checks: the shortest allowed, and the usual one.
    /// Registries limit how often somebody may ask.
    pub fn intervals(&self) -> (i32, i32) {
        match self {
            Target::Website { .. } | Target::Port { .. } => (60, 300),
            Target::Certificate { .. } => (3600, 21_600),
            Target::Domain { .. } => (21_600, 86_400),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Ok,
    Failing(String),
    /// Nothing can be said about it, for example because a registry does not
    /// answer. That is no problem of the target.
    Unknown(String),
}

/// What one check found.
#[derive(Clone, Debug)]
pub struct Found {
    pub state: State,
    /// End of the certificate or registration.
    pub expires_at: Option<OffsetDateTime>,
    /// Until the first answer, for websites and ports.
    pub response_ms: Option<i32>,
}

impl From<State> for Found {
    fn from(state: State) -> Self {
        Self {
            state,
            expires_at: None,
            response_ms: None,
        }
    }
}

const REGISTRATION: &str = "the registration";

/// Ok while `end` is more than `days` away.
fn lasts(what: &str, end: OffsetDateTime, days: u16) -> State {
    let left = end.unix_timestamp() - OffsetDateTime::now_utc().unix_timestamp();
    if left <= 0 {
        State::Failing(format!("{what} expired on {}", end.date()))
    } else if left <= i64::from(days) * DAY {
        State::Failing(format!("{what} expires on {}", end.date()))
    } else {
        State::Ok
    }
}

/// What to say of a target that could not be checked at all. `known` as in
/// [`run`].
pub fn unanswered(target: &Target, known: Option<OffsetDateTime>, why: String) -> Found {
    let state = match (target, known) {
        (Target::Domain { days, .. }, Some(end)) => lasts(REGISTRATION, end, *days),
        _ => State::Ok,
    };
    Found {
        state: match state {
            State::Failing(_) => state,
            _ => State::Unknown(why),
        },
        expires_at: known,
        response_ms: None,
    }
}

/// Make one check. `known` is the end of the registration found earlier: it
/// counts while the registry cannot be asked.
pub async fn run(
    target: &Target,
    reach: Reach,
    registries: &Registries,
    known: Option<OffsetDateTime>,
) -> Found {
    let started = Instant::now();
    let took = || i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
    let late = || State::Failing(format!("no answer within {} seconds", ATTEMPT.as_secs()));
    match target {
        Target::Website {
            url,
            status,
            any_certificate,
        } => match tokio::time::timeout(ATTEMPT, website(url, *any_certificate, reach)).await {
            Err(_) => late().into(),
            Ok(Err(e)) => State::Failing(e).into(),
            Ok(Ok(got)) => Found {
                state: if status.map_or((200..400).contains(&got), |s| s == got) {
                    State::Ok
                } else {
                    State::Failing(format!("answered with status {got}"))
                },
                expires_at: None,
                response_ms: Some(took()),
            },
        },
        Target::Port { host, port } => {
            match tokio::time::timeout(ATTEMPT, invoker_egress::connect(reach, host, *port)).await {
                Err(_) => late().into(),
                Ok(Err(e)) => State::Failing(io_reason(&e)).into(),
                Ok(Ok(_)) => Found {
                    state: State::Ok,
                    expires_at: None,
                    response_ms: Some(took()),
                },
            }
        }
        Target::Certificate {
            host,
            port,
            days,
            any_certificate,
        } => match tokio::time::timeout(
            ATTEMPT,
            tls::certificate(reach, host, *port, !any_certificate),
        )
        .await
        {
            Err(_) => late().into(),
            Ok(Err(e)) => State::Failing(e).into(),
            Ok(Ok(c)) => {
                let state = match (lasts("the certificate", c.end, *days), c.distrusted) {
                    (State::Ok, Some(why)) => State::Failing(why),
                    (s, _) => s,
                };
                Found {
                    state,
                    expires_at: Some(c.end),
                    response_ms: None,
                }
            }
        },
        Target::Domain { domain, days } => match registries.expiry(domain).await {
            Ok(Some(end)) => Found {
                state: lasts(REGISTRATION, end, *days),
                expires_at: Some(end),
                response_ms: None,
            },
            Ok(None) => State::Failing(
                "the registry does not know this domain; enter it as registered, without www"
                    .into(),
            )
            .into(),
            Err(why) => unanswered(target, known, why),
        },
    }
}

fn io_reason(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "the connection was refused".into(),
        ConnectionReset | UnexpectedEof => "the connection was closed".into(),
        TimedOut => "no answer".into(),
        HostUnreachable | NetworkUnreachable => "the address cannot be reached".into(),
        // The standard library has no kind for it.
        _ if e.to_string().starts_with("failed to lookup address") => {
            "the name was not found in DNS".into()
        }
        _ => e.to_string(),
    }
}

async fn website(url: &str, any_certificate: bool, reach: Reach) -> Result<u16, String> {
    let url = Url::parse(url).map_err(|e| e.to_string())?;
    if reach == Reach::Public {
        // A name that only a proxy could look up may be an internal one.
        let port = url.port_or_known_default().unwrap_or(443);
        invoker_egress::resolve(reach, url.host_str().unwrap_or_default(), port)
            .await
            .map_err(|e| io_reason(&e))?;
    }
    let http = client(reach, |b| {
        b.redirect(reqwest::redirect::Policy::none())
            .tls_danger_accept_invalid_certs(any_certificate)
    })?;
    match http.get(url).send().await {
        // The body is not read.
        Ok(r) => Ok(r.status().as_u16()),
        Err(e) => Err(http_reason(&e)),
    }
}

fn client(
    reach: Reach,
    set: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
) -> Result<reqwest::Client, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut b = reqwest::Client::builder()
        .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
        .timeout(ATTEMPT)
        .proxy(invoker_egress::proxy())
        .tls_backend_rustls();
    if reach == Reach::Public {
        b = b.dns_resolver(std::sync::Arc::new(invoker_egress::PublicDns));
    }
    set(b).build().map_err(|e| e.to_string())
}

/// The cause, without the address, which may hold a token.
fn http_reason(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        return "no answer in time".into();
    }
    root_cause(e).unwrap_or_else(|| "the request failed".into())
}

/// The innermost error that says something to people.
fn root_cause(e: &(dyn std::error::Error + 'static)) -> Option<String> {
    if let Some(t) = e.downcast_ref::<rustls::Error>() {
        return Some(tls::reason(t));
    }
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        // It hides the error that it wraps from `source`.
        return match io.get_ref() {
            Some(inner) => root_cause(inner),
            None => Some(io_reason(io)),
        };
    }
    match e.source() {
        Some(inner) => root_cause(inner),
        None if e.is::<reqwest::Error>() => None,
        None => Some(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn parse(v: serde_json::Value) -> Result<Target, String> {
        Target::parse(v)
    }

    #[test]
    fn targets_are_checked_and_brought_into_one_form() {
        let host = |h: &str| match parse(json!({"kind": "port", "host": h, "port": 22})) {
            Ok(Target::Port { host, .. }) => Some(host),
            _ => None,
        };
        assert_eq!(
            host(" WWW.Example.COM. ").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(host("::1").as_deref(), Some("::1"));
        assert_eq!(host("[2001:db8::1]").as_deref(), Some("2001:db8::1"));
        assert_eq!(host("0x7f.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(
            host("bücher.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
        for bad in [
            "", " ", ".", "81..", "a..b", ".a", "-", "a b", "a/b", "a?b", "a#b", "u@h", "u:p@h",
            "h:22", "a\r\nb", "$(id)", "*.x",
        ] {
            assert_eq!(host(bad), None, "{bad}");
        }
        let domain = |d: &str| parse(json!({"kind": "domain", "domain": d, "days": 30})).is_ok();
        assert!(domain("example.co.id") && domain("Bücher.example"));
        for bad in [
            "localhost",
            "10.0.0.1",
            "::1",
            "a..b",
            "x.-y",
            "example.com/x",
        ] {
            assert!(!domain(bad), "{bad}");
        }
        for bad in [
            json!({"kind": "website", "url": "ftp://x/"}),
            json!({"kind": "website", "url": "file:///etc/passwd"}),
            json!({"kind": "website", "url": "https://u:p@x/"}),
            json!({"kind": "website", "url": "https://./"}),
            json!({"kind": "website", "url": "https://x/", "status": 99}),
            json!({"kind": "website", "url": "https://x/", "command": "id"}),
            json!({"kind": "port", "host": "x", "port": 0}),
            json!({"kind": "certificate", "host": "x", "port": 443, "days": 366}),
            json!({"kind": "command", "run": "id"}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    async fn web(reply: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("address").port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = [0; 2000];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        port
    }

    async fn check(t: serde_json::Value, reach: Reach) -> Found {
        let t = Target::parse(t).expect("target");
        run(&t, reach, &Registries::default(), None).await
    }

    #[tokio::test]
    async fn a_website_works_with_the_right_status() {
        let port = web("HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
        let site = |status: Option<u16>| json!({"kind": "website", "url": format!("http://127.0.0.1:{port}/?token=geheim"), "status": status});
        let f = check(site(None), Reach::Anywhere).await;
        assert_eq!(f.state, State::Ok, "the redirect is not followed");
        assert!(f.response_ms.is_some());
        let f = check(site(Some(200)), Reach::Anywhere).await;
        assert_eq!(f.state, State::Failing("answered with status 302".into()));
        // The operator's network is closed to other customers.
        let State::Failing(why) = check(site(None), Reach::Public).await.state else {
            panic!("reached")
        };
        assert!(why.contains("private network"), "{why}");

        let port = web("SSH-2.0-x\r\n").await;
        let f = check(
            json!({"kind": "website", "url": format!("http://127.0.0.1:{port}/?token=geheim")}),
            Reach::Anywhere,
        )
        .await;
        let State::Failing(why) = f.state else {
            panic!("not HTTP")
        };
        assert!(!why.contains("geheim"), "{why}");
    }

    #[tokio::test]
    async fn a_port_is_open_or_not() {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let t =
            json!({"kind": "port", "host": "127.0.0.1", "port": l.local_addr().expect("a").port()});
        assert_eq!(check(t.clone(), Reach::Anywhere).await.state, State::Ok);
        assert!(matches!(
            check(t.clone(), Reach::Public).await.state,
            State::Failing(_)
        ));
        drop(l);
        assert_eq!(
            check(t, Reach::Anywhere).await.state,
            State::Failing("the connection was refused".into())
        );
    }

    #[tokio::test]
    async fn a_certificate_is_judged_by_its_end_and_its_issuer() {
        let serve = async |days: i64| {
            let mut p =
                rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
            let now = OffsetDateTime::now_utc();
            p.not_before = now - time::Duration::days(100);
            p.not_after = now + time::Duration::days(days);
            let key = rcgen::KeyPair::generate().expect("key");
            let cert = p.self_signed(&key).expect("cert");
            #[allow(deprecated)]
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .expect("config");
            let tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = l.local_addr().expect("address").port();
            tokio::spawn(async move {
                while let Ok((s, _)) = l.accept().await {
                    if let Ok(mut s) = tls.accept(s).await {
                        let mut b = [0; 2000];
                        let _ = s.read(&mut b).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                            .await;
                        let _ = s.shutdown().await;
                    }
                }
            });
            port
        };
        let of = |port: u16, any: bool| json!({"kind": "certificate", "host": "localhost", "port": port, "days": 14, "any_certificate": any});
        let good = serve(60).await;
        let f = check(of(good, true), Reach::Anywhere).await;
        assert_eq!(f.state, State::Ok);
        assert!(f.expires_at.is_some());
        let f = check(of(good, false), Reach::Anywhere).await;
        let State::Failing(why) = f.state else {
            panic!("trusted")
        };
        assert!(why.contains("trust"), "{why}");
        assert!(f.expires_at.is_some(), "the end is known all the same");
        for (days, word) in [(5, "expires on"), (-5, "expired on")] {
            let State::Failing(why) = check(of(serve(days).await, true), Reach::Anywhere)
                .await
                .state
            else {
                panic!("ok")
            };
            assert!(why.contains(word), "{why}");
        }
        // The same for a website.
        let site = |any: bool| json!({"kind": "website", "url": format!("https://localhost:{good}/"), "any_certificate": any});
        assert_eq!(check(site(true), Reach::Anywhere).await.state, State::Ok);
        let State::Failing(why) = check(site(false), Reach::Anywhere).await.state else {
            panic!("trusted")
        };
        assert!(why.contains("trust"), "{why}");
        // No TLS at all.
        let f = check(of(web("hello").await, true), Reach::Anywhere).await;
        assert!(matches!(f.state, State::Failing(_)));
    }
}
