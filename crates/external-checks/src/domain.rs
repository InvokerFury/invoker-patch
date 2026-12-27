//! When the registration of a domain ends. The registry is asked over RDAP
//! (RFC 9082, 9083), whose address comes from the list of IANA (RFC 9224).
//! Where there is none, or it gives no date, WHOIS is asked.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use invoker_egress::Reach;
use reqwest::Url;
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// How long the list of registries is used.
const LIST_AGE: Duration = Duration::from_secs(24 * 3600);
/// After a failure the list is not asked for again before this time.
const LIST_PAUSE: Duration = Duration::from_secs(300);
const WHOIS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LIST: usize = 4 * 1024 * 1024;
const MAX_ANSWER: usize = 1024 * 1024;
const MAX_WHOIS: u64 = 64 * 1024;

/// Where to ask, and the list once it was read.
pub struct Registries {
    /// The list of RDAP servers.
    pub list: String,
    /// Knows the WHOIS server of each top-level domain.
    pub whois: (String, u16),
    /// Only tests use an internal registry.
    pub reach: Reach,
    read: Mutex<Read>,
}

#[derive(Default)]
struct Read {
    list: Option<(Instant, HashMap<String, Url>)>,
    failed: Option<(Instant, String)>,
}

impl Default for Registries {
    fn default() -> Self {
        Self::at(
            "https://data.iana.org/rdap/dns.json",
            ("whois.iana.org", 43),
            Reach::Public,
        )
    }
}

#[derive(Deserialize)]
struct List {
    services: Vec<(Vec<String>, Vec<String>)>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "eventAction", default)]
    action: String,
    #[serde(rename = "eventDate", default)]
    date: String,
}

impl Registries {
    pub fn at(list: &str, whois: (&str, u16), reach: Reach) -> Self {
        Self {
            list: list.to_owned(),
            whois: (whois.0.to_owned(), whois.1),
            reach,
            read: Mutex::default(),
        }
    }

    /// The end of the registration. `None`: the registry says that the domain
    /// does not exist. An error when nobody gave a date.
    pub async fn expiry(&self, domain: &str) -> Result<Option<OffsetDateTime>, String> {
        let top = domain.rsplit('.').next().unwrap_or_default();
        let rdap = match self.server(top).await {
            Ok(Some(base)) => match self.rdap(&base, domain).await {
                Ok(Rdap::End(end)) => return Ok(Some(end)),
                Ok(Rdap::Missing) => return Ok(None),
                Ok(Rdap::NoDate) => "the registry gives no end date".to_owned(),
                Err(e) => format!("the registry could not be asked: {e}"),
            },
            Ok(None) => format!("the registry of .{top} offers no RDAP"),
            Err(e) => format!("the list of registries could not be read: {e}"),
        };
        match self.ask_whois(top, domain).await {
            Ok(Some(end)) => Ok(Some(end)),
            Ok(None) => Err(format!("{rdap}, and WHOIS shows no date that can be read")),
            Err(e) => Err(format!("{rdap}, and WHOIS failed: {e}")),
        }
    }

    async fn server(&self, top: &str) -> Result<Option<Url>, String> {
        // Others wait for the one that reads the list, and share what it got.
        let mut read = self.read.lock().await;
        let old = read
            .list
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() > LIST_AGE);
        let paused = read
            .failed
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < LIST_PAUSE);
        if old && !paused {
            match self.read_list().await {
                Ok(list) => {
                    *read = Read {
                        list: Some((Instant::now(), list)),
                        failed: None,
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the list of domain registries could not be read");
                    read.failed = Some((Instant::now(), e));
                }
            }
        }
        match (&read.list, &read.failed) {
            // An old list is better than none.
            (Some((_, list)), _) => Ok(list.get(top).cloned()),
            (None, Some((_, e))) => Err(e.clone()),
            (None, None) => Err("it was not read".into()),
        }
    }

    async fn read_list(&self) -> Result<HashMap<String, Url>, String> {
        match self.get(&self.list, MAX_LIST).await? {
            (200, body) => serde_json::from_slice(&body)
                .map(servers)
                .map_err(|_| "it is not in the known form".to_owned()),
            (status, _) => Err(format!("status {status}")),
        }
    }

    async fn rdap(&self, base: &Url, domain: &str) -> Result<Rdap, String> {
        let url = format!("{base}domain/{domain}");
        let (status, body) = self.get(&url, MAX_ANSWER).await?;
        match status {
            200 => {
                let a: Answer = serde_json::from_slice(&body)
                    .map_err(|_| "its answer is not in the known form".to_owned())?;
                Ok(a.events
                    .iter()
                    .find(|e| e.action.eq_ignore_ascii_case("expiration"))
                    .and_then(|e| read_date(&e.date))
                    .map_or(Rdap::NoDate, Rdap::End))
            }
            404 => Ok(Rdap::Missing),
            429 => Err("it limits how often it may be asked".into()),
            s => Err(format!("it answered with status {s}")),
        }
    }

    async fn get(&self, url: &str, max: usize) -> Result<(u16, Vec<u8>), String> {
        let url = Url::parse(url).map_err(|e| e.to_string())?;
        invoker_egress::check(self.reach, &url).await?;
        let public = self.reach == Reach::Public;
        let http = crate::client(self.reach, |b| {
            b.redirect(reqwest::redirect::Policy::custom(move |a| {
                // A name is looked up with the limit to public addresses; an
                // address would not be.
                let named = a.url().scheme() == "https" && a.url().domain().is_some();
                if a.previous().len() > 3 || (public && !named) {
                    a.stop()
                } else {
                    a.follow()
                }
            }))
        })?;
        let mut r = http
            .get(url)
            .header("accept", "application/rdap+json, application/json")
            .send()
            .await
            .map_err(|e| crate::http_reason(&e))?;
        let status = r.status().as_u16();
        let mut body = vec![];
        while let Some(part) = r.chunk().await.map_err(|e| crate::http_reason(&e))? {
            if body.len() + part.len() > max {
                return Err("the answer is too long".into());
            }
            body.extend_from_slice(&part);
        }
        Ok((status, body))
    }

    async fn ask_whois(&self, top: &str, domain: &str) -> Result<Option<OffsetDateTime>, String> {
        let root = whois(self.reach, &self.whois.0, self.whois.1, top).await?;
        let Some(server) = field(&root, |k| k == "whois").next() else {
            return Err(format!("there is no server for .{top}"));
        };
        // IANA names only the host. Tests need the port as well.
        let (host, port) = match server.rsplit_once(':') {
            Some((h, p)) if self.reach == Reach::Anywhere => (h, p.parse().unwrap_or(43)),
            _ => (server, 43),
        };
        let text = whois(self.reach, host, port, domain).await?;
        Ok(end_in_whois(&text))
    }
}

enum Rdap {
    End(OffsetDateTime),
    /// The registry answered without a date, as some do.
    NoDate,
    Missing,
}

fn servers(list: List) -> HashMap<String, Url> {
    let mut out = HashMap::new();
    for (tops, urls) in list.services {
        let mut urls: Vec<Url> = urls.iter().filter_map(|u| Url::parse(u).ok()).collect();
        urls.sort_by_key(|u| u.scheme() != "https");
        if let Some(u) = urls.into_iter().next() {
            for t in tops {
                out.insert(t.to_ascii_lowercase(), u.clone());
            }
        }
    }
    out
}

async fn whois(reach: Reach, host: &str, port: u16, query: &str) -> Result<String, String> {
    let ask = async {
        let mut io = invoker_egress::connect(reach, host, port).await?;
        io.write_all(format!("{query}\r\n").as_bytes()).await?;
        let mut out = vec![];
        io.take(MAX_WHOIS).read_to_end(&mut out).await?;
        std::io::Result::Ok(String::from_utf8_lossy(&out).into_owned())
    };
    match tokio::time::timeout(WHOIS_TIMEOUT, ask).await {
        Err(_) => Err("no answer in time".into()),
        Ok(r) => r.map_err(|e| crate::io_reason(&e)),
    }
}

/// The end date in the WHOIS answer of a registry.
pub fn end_in_whois(text: &str) -> Option<OffsetDateTime> {
    field(text, is_end).find_map(read_date)
}

/// Values of the lines `key: value` whose key is wanted.
fn field<'a>(
    text: &'a str,
    wanted: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = &'a str> + 'a {
    text.lines().filter_map(move |l| {
        let (k, v) = l.split_once(':')?;
        let k = k
            .trim()
            .trim_matches(|c: char| c == '[' || c == ']' || c == '.')
            .to_ascii_lowercase();
        let v = v.trim();
        (!v.is_empty() && wanted(&k)).then_some(v)
    })
}

/// Names of the end date in the answers of registries.
fn is_end(key: &str) -> bool {
    matches!(
        key,
        "registry expiry date"
            | "registrar registration expiration date"
            | "expiration date"
            | "expiration time"
            | "expiry date"
            | "expire date"
            | "expires"
            | "expires on"
            | "expire"
            | "domain expires"
            | "domain expiration date"
            | "paid-till"
            | "renewal date"
            | "valid until"
            | "validity"
    )
}

/// A date as registries write it. Forms in which day and month could be
/// mixed up are not read.
fn read_date(s: &str) -> Option<OffsetDateTime> {
    let s = s.trim();
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(t);
    }
    let first = s.split([' ', 'T']).next()?;
    let parts: Vec<&str> = first
        .split(['-', '.', '/'])
        .filter(|p| !p.is_empty())
        .collect();
    let date = match parts[..] {
        [y, m, d] if y.len() == 4 => {
            Date::from_calendar_date(y.parse().ok()?, month(m)?, d.parse().ok()?)
        }
        // 02-Jan-2027
        [d, m, y] if y.len() == 4 && m.parse::<u8>().is_err() => {
            Date::from_calendar_date(y.parse().ok()?, month(m)?, d.parse().ok()?)
        }
        [ymd] if ymd.len() == 8 && ymd.bytes().all(|b| b.is_ascii_digit()) => {
            Date::from_calendar_date(
                ymd[..4].parse().ok()?,
                month(&ymd[4..6])?,
                ymd[6..].parse().ok()?,
            )
        }
        _ => return None,
    };
    Some(date.ok()?.midnight().assume_utc())
}

fn month(s: &str) -> Option<Month> {
    if let Ok(n) = s.parse::<u8>() {
        return Month::try_from(n).ok();
    }
    let s = s.to_ascii_lowercase();
    let n = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|m| s.starts_with(m))?;
    Month::try_from(n as u8 + 1).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{State, Target, run};
    use tokio::net::TcpListener;

    #[test]
    fn dates_of_registries_are_read() {
        for s in [
            "2027-03-04T05:06:07Z",
            "2027-03-04T05:06:07.0Z",
            "2027-03-04T05:06:07+0000",
            "2027-03-04",
            "2027-03-04 05:06:07",
            "2027.03.04",
            "2027/03/04",
            "2027. 03. 04.",
            "04-Mar-2027",
            "04-Mar-2027 05:06:07 UTC",
            "20270304",
        ] {
            let d = read_date(s).map(|t| t.date().to_string());
            if s == "2027. 03. 04." {
                assert_eq!(d, None, "{s}");
            } else {
                assert_eq!(d.as_deref(), Some("2027-03-04"), "{s}");
            }
        }
        for s in [
            "",
            "03/04/2027",
            "04.03.2027",
            "soon",
            "2027-13-01",
            "2027-02-30",
            "é27-01-01",
        ] {
            assert_eq!(read_date(s), None, "{s}");
        }
        let text = "% note: x\nDomain Name: X.ID\nCreated: 2001-01-01\n[Expires on]   : 2027-03-04\nRegistrar Expiry Hint: 1999-01-01";
        let found = field(text, is_end).find_map(read_date).expect("date");
        assert_eq!(found.date().to_string(), "2027-03-04");
    }

    /// Answers each connection with what `f` makes of the first line.
    async fn serve(f: impl Fn(&str) -> String + Send + 'static) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("address").port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = vec![0; 4000];
                let n = s.read(&mut b).await.unwrap_or(0);
                let asked = String::from_utf8_lossy(&b[..n]).into_owned();
                let reply = f(asked.lines().next().unwrap_or_default());
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        port
    }

    fn http(status: u16, body: &str) -> String {
        format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_read_is_not_asked_for_by_every_check() {
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = asked.clone();
        let list = serve(move |_| {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            http(503, "")
        })
        .await;
        let r = Registries::at(
            &format!("http://127.0.0.1:{list}/"),
            ("127.0.0.1", 1),
            Reach::Anywhere,
        );
        let (a, b, c) = tokio::join!(r.server("a"), r.server("b"), r.server("c"));
        for got in [a, b, c] {
            assert_eq!(got, Err("status 503".into()));
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rdap_is_asked_first_and_whois_when_it_has_no_date() {
        let rdap = serve(|line| match line.split(' ').nth(1) {
            Some("/r/domain/good.test") => http(200, r#"{"events":[{"eventAction":"registration","eventDate":"2001-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2097-03-04T05:06:07Z"}]}"#),
            Some("/r/domain/soon.test") => http(200, r#"{"events":[{"eventAction":"expiration","eventDate":"2001-03-04T05:06:07Z"}]}"#),
            Some("/r/domain/free.test") => http(404, "{}"),
            Some("/r/domain/nodate.test") => http(200, "{}"),
            _ => http(500, "secret inside"),
        })
        .await;
        let list = serve(move |_| {
            http(
                200,
                &format!(
                    r#"{{"version":"1.0","services":[[["test"],["http://127.0.0.1:{rdap}/r/"]]]}}"#
                ),
            )
        })
        .await;
        let registry = serve(|q| match q {
            "nodate.test" => "Expiry Date: 04-Mar-2097\r\n".into(),
            "old.whois" => "Domain not found".into(),
            _ => String::new(),
        })
        .await;
        let root = serve(move |q| match q {
            "test" | "whois" => format!("domain: X\nwhois:        127.0.0.1:{registry}\n"),
            _ => "domain: X\n".into(),
        })
        .await;
        let r = Registries::at(
            &format!("http://127.0.0.1:{list}/"),
            ("127.0.0.1", root),
            Reach::Anywhere,
        );
        let check = async |d: &str, known: Option<OffsetDateTime>| {
            let t = Target::Domain {
                domain: d.into(),
                days: 30,
            };
            run(&t, Reach::Public, &r, known).await
        };
        for d in ["good.test", "nodate.test"] {
            let f = check(d, None).await;
            assert_eq!(f.state, State::Ok, "{d}");
            assert_eq!(f.expires_at.expect("end").date().to_string(), "2097-03-04");
        }
        let f = check("soon.test", None).await;
        assert_eq!(
            f.state,
            State::Failing("the registration expired on 2001-03-04".into())
        );
        assert!(matches!(
            check("free.test", None).await.state,
            State::Failing(_)
        ));
        for d in ["broken.test", "old.whois", "x.nowhere"] {
            let State::Unknown(why) = check(d, None).await.state else {
                panic!("{d}")
            };
            assert!(!why.contains("secret"), "{why}");
        }
        // The date that was found earlier still counts.
        let known = OffsetDateTime::now_utc() + time::Duration::days(10);
        let f = check("broken.test", Some(known)).await;
        assert!(matches!(f.state, State::Failing(_)), "{:?}", f.state);
        assert_eq!(f.expires_at, Some(known));
        let later = known + time::Duration::days(100);
        let f = check("broken.test", Some(later)).await;
        assert!(matches!(f.state, State::Unknown(_)));
    }
}
