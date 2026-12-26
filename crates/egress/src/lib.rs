//! Which outbound HTTP connections go through a proxy.
//!
//! The setting belongs to the whole process: every client asks for it with
//! each request, so a change applies without a restart. Without a setting,
//! `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` count, as before.

mod reach;
mod tunnel;

use std::net::IpAddr;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use ipnet::IpNet;
use reqwest::Url;

pub use reach::{PublicDns, Reach, check, is_public, resolve};
pub use tunnel::connect;

/// Most destinations that can be reached directly.
pub const MAX_DIRECT: usize = 100;

/// A destination that is reached without the proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Direct {
    Any,
    Net(IpNet),
    /// The name and everything below it.
    Domain(String),
}

impl Direct {
    fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim().to_ascii_lowercase();
        if s == "*" {
            return Ok(Direct::Any);
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Direct::Net(net));
        }
        let bare = s.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(Direct::Net(ip.into()));
        }
        let name = s.trim_start_matches("*.").trim_matches('.');
        let ok = !name.is_empty()
            && name.len() <= 253
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if ok {
            Ok(Direct::Domain(name.to_owned()))
        } else {
            Err(format!(
                "{s:?} is not a host name, an IP address or a network such as 10.0.0.0/8"
            ))
        }
    }

    fn covers(&self, host: &str) -> bool {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        match self {
            Direct::Any => true,
            Direct::Net(net) => host.parse::<IpAddr>().is_ok_and(|ip| net.contains(&ip)),
            Direct::Domain(name) => {
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                host == *name
                    || host
                        .strip_suffix(name)
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        }
    }
}

/// A proxy and the destinations that do not use it.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    http: Option<Url>,
    https: Option<Url>,
    direct: Vec<Direct>,
}

/// Without the password.
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("https", &self.https.as_ref().map(address))
            .field("http", &self.http.as_ref().map(address))
            .field("direct", &self.direct)
            .finish()
    }
}

fn address(u: &Url) -> String {
    let port = u
        .port_or_known_default()
        .map_or(String::new(), |p| format!(":{p}"));
    format!("{}{port}", u.host_str().unwrap_or_default())
}

/// `http://proxy.example.com:3128`, optionally with user and password.
/// Errors never repeat the address, which may hold a password.
pub fn parse_url(s: &str) -> Result<Url, String> {
    let url = Url::parse(s.trim()).map_err(|e| format!("the proxy address is not valid: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("the proxy address must start with http:// or https://".into());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("the proxy address has no host".into());
    }
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        return Err("the proxy address is only a scheme, host and port".into());
    }
    Ok(url)
}

impl Proxy {
    /// One proxy for everything except `direct`.
    pub fn new(url: &str, login: Option<(&str, &str)>, direct: &[String]) -> Result<Self, String> {
        let mut url = parse_url(url)?;
        if let Some((user, password)) = login {
            // The rest is encoded by the URL, but not what looks encoded already.
            let raw = |s: &str| s.replace('%', "%25");
            url.set_username(&raw(user))
                .and_then(|()| url.set_password(Some(&raw(password))))
                .map_err(|()| "the proxy address cannot hold a login".to_owned())?;
        }
        if direct.len() > MAX_DIRECT {
            return Err(format!("at most {MAX_DIRECT} direct destinations"));
        }
        Ok(Self {
            http: Some(url.clone()),
            https: Some(url),
            direct: direct
                .iter()
                .map(|d| Direct::parse(d))
                .collect::<Result<_, _>>()?,
        })
    }

    fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let var = |name: &str| {
            get(name)
                .or_else(|| get(&name.to_lowercase()))
                .filter(|v| !v.trim().is_empty())
        };
        let url = |name: &str| {
            let v = var(name).or_else(|| var("ALL_PROXY"))?;
            let v = if v.contains("://") {
                v
            } else {
                format!("http://{v}")
            };
            let parsed = Url::parse(&v).ok().and_then(|mut u| {
                // Ignored, as other programs do.
                u.set_path("");
                u.set_query(None);
                parse_url(u.as_str()).ok()
            });
            if parsed.is_none() {
                tracing::warn!(
                    "{name} or ALL_PROXY is set but is not a proxy address that can be used"
                );
            }
            parsed
        };
        Self {
            http: url("HTTP_PROXY"),
            https: url("HTTPS_PROXY"),
            direct: var("NO_PROXY")
                .unwrap_or_default()
                .split(',')
                .filter_map(|d| Direct::parse(d).ok())
                .collect(),
        }
    }

    fn for_url(&self, url: &Url) -> Option<Url> {
        let proxy = match url.scheme() {
            "https" => self.https.as_ref(),
            _ => self.http.as_ref(),
        }?;
        let host = url.host_str()?;
        (!self.direct.iter().any(|d| d.covers(host))).then(|| proxy.clone())
    }

    /// For one client, whatever the process uses.
    pub fn into_reqwest(self) -> reqwest::Proxy {
        reqwest::Proxy::custom(move |url| self.for_url(url))
    }

    /// Host and port, for people.
    pub fn address(&self) -> Option<String> {
        self.https.as_ref().or(self.http.as_ref()).map(address)
    }
}

static ENVIRONMENT: LazyLock<Proxy> = LazyLock::new(|| Proxy::from_env(|k| std::env::var(k).ok()));
static CHOSEN: RwLock<Option<Arc<Proxy>>> = RwLock::new(None);

/// Use `proxy` from the next request on; `None` goes back to the environment.
/// True when that is a change.
pub fn set(proxy: Option<Proxy>) -> bool {
    let mut chosen = CHOSEN.write().unwrap_or_else(PoisonError::into_inner);
    if chosen.as_deref() == proxy.as_ref() {
        return false;
    }
    *chosen = proxy.map(Arc::new);
    true
}

fn pick(url: &Url) -> Option<Url> {
    let chosen = CHOSEN
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    match chosen {
        Some(p) => p.for_url(url),
        None => ENVIRONMENT.for_url(url),
    }
}

/// Host and port of the proxy that a request to `url` goes through.
pub fn route(url: &Url) -> Option<String> {
    pick(url).as_ref().map(address)
}

/// Whether `host` is that of the proxy in use.
fn is_proxy_host(host: &str) -> bool {
    let chosen = CHOSEN
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let proxy = chosen.as_deref().unwrap_or(&ENVIRONMENT);
    [&proxy.http, &proxy.https]
        .into_iter()
        .flatten()
        .any(|u| u.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host)))
}

/// The proxy that the environment names.
pub fn from_environment() -> Option<String> {
    ENVIRONMENT.address()
}

/// For `ClientBuilder::proxy`: follows the setting of this process.
pub fn proxy() -> reqwest::Proxy {
    reqwest::Proxy::custom(pick)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn url(s: &str) -> Url {
        Url::parse(s).expect("url")
    }

    fn direct(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn internal_destinations_stay_direct() {
        let p = Proxy::new(
            "http://proxy:3128",
            None,
            &direct(&["localhost", "10.0.0.0/8", ".corp.example", "*.lan", "::1"]),
        )
        .expect("proxy");
        for inside in [
            "http://localhost:8080",
            "https://10.2.3.4:55000",
            "https://zabbix.corp.example",
            "https://corp.example",
            "https://a.b.LAN./x",
            "http://[::1]:80",
        ] {
            assert_eq!(p.for_url(&url(inside)), None, "{inside}");
        }
        for outside in [
            "https://api.first.org",
            "https://notcorp.example",
            "https://11.0.0.1",
            "https://10.example.com",
        ] {
            assert!(p.for_url(&url(outside)).is_some(), "{outside}");
        }
    }

    #[test]
    fn bad_settings_are_refused_without_repeating_a_password() {
        for bad in [
            "proxy:3128",
            "socks5://proxy:1080",
            "http://",
            "http://proxy:3128/path",
            "http://u:hunter2@proxy:99999",
        ] {
            let e = parse_url(bad).expect_err(bad);
            assert!(!e.contains("hunter2"), "{e}");
        }
        for bad in ["", "a b", "10.0.0.0/40", "http://x"] {
            assert!(Direct::parse(bad).is_err(), "{bad}");
        }
        let p = Proxy::new("http://proxy:3128", Some(("u", "hunter2")), &[]).expect("proxy");
        assert!(!format!("{p:?}").contains("hunter2"));
        assert_eq!(p.address().as_deref(), Some("proxy:3128"));
    }

    #[test]
    fn the_environment_still_counts() {
        let p = Proxy::from_env(|k| match k {
            "https_proxy" => Some("proxy:3128/path".into()),
            "NO_PROXY" => Some("localhost, .corp.example,".into()),
            _ => None,
        });
        assert!(p.for_url(&url("https://api.first.org")).is_some());
        assert_eq!(p.for_url(&url("http://api.first.org")), None);
        assert_eq!(p.for_url(&url("https://x.corp.example")), None);
    }

    /// A proxy that answers every request itself and returns what it saw.
    async fn fake_proxy(answer: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let at = format!("http://{}", l.local_addr().expect("addr"));
        let seen = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut buf = vec![0; 4096];
            let n = s.read(&mut buf).await.expect("read");
            s.write_all(answer.as_bytes()).await.expect("write");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (at, seen)
    }

    /// One test, because the setting belongs to the process.
    #[tokio::test]
    async fn a_client_follows_the_setting() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .proxy(proxy())
            .build()
            .expect("client");
        let (at, seen) =
            fake_proxy("HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
        let p = Proxy::new(&at, Some(("svc", "p@ss:w/%41")), &[]).expect("proxy");
        assert!(set(Some(p.clone())));
        assert!(!set(Some(p)));
        let r = client.get("http://feed.invalid/a").send().await;
        assert_eq!(r.expect("answer").status(), 200);
        let seen = seen.await.expect("seen").to_lowercase();
        assert!(seen.starts_with("get http://feed.invalid/a"), "{seen}");
        // svc:p@ss:w/%41
        let login = "proxy-authorization: basic c3ZjOnBAc3M6dy8lNDE=".to_lowercase();
        assert!(seen.contains(&login), "{seen}");

        // The same client, after a change: HTTPS is tunnelled, never sent open.
        let (at, seen) = fake_proxy("HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n").await;
        set(Some(Proxy::new(&at, None, &[]).expect("proxy")));
        assert!(route(&url("https://feed.invalid/")).is_some());
        assert!(
            client
                .get("https://feed.invalid/secret")
                .send()
                .await
                .is_err()
        );
        let seen = seen.await.expect("seen");
        assert!(seen.starts_with("CONNECT feed.invalid:443"), "{seen}");
        assert!(!seen.contains("secret"), "{seen}");
        set(None);
    }
}
