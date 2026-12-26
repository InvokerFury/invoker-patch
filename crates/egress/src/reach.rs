//! Which addresses a connection may go to.
//!
//! Customers enter addresses of their own systems (webhooks, mail servers,
//! integrations). The server connects to them from inside the operator's
//! network, so without a limit a customer could reach what is only visible
//! there, such as the metadata service of a cloud.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Anywhere,
    /// Only addresses of the public internet.
    Public,
}

const REFUSED: &str =
    "the address is in a private network, which only the operator of the installation may use";

/// Whether an address belongs to the public internet. What is not known to
/// does not.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => v6(ip),
    }
}

fn v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        // Multicast, reserved and broadcast.
        || a >= 224
        // Shared by carriers and clouds (RFC 6598), protocol assignments, benchmarks.
        || (a == 100 && (64..128).contains(&b))
        || (a, b, c) == (192, 0, 0)
        || (a == 198 && (b == 18 || b == 19)))
}

fn v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        v4(Ipv4Addr::new(a, b, c, d))
    };
    match s {
        [0, 0, 0, 0, 0, 0xffff, h, l] | [0x64, 0xff9b, 0, 0, 0, 0, h, l] => embedded(h, l),
        [0x2002, h, l, ..] => embedded(h, l),
        // Teredo and other protocol assignments, documentation.
        [0x2001, b, ..] if b < 0x200 || b == 0xdb8 => false,
        [0x3fff, b, ..] if b < 0x1000 => false,
        // The part of the address space that is given out.
        _ => s[0] & 0xe000 == 0x2000,
    }
}

/// The addresses of `host` that `reach` allows. An error when there is none.
pub async fn resolve(reach: Reach, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let all: Vec<SocketAddr> = tokio::net::lookup_host((bare, port)).await?.collect();
    let allowed: Vec<SocketAddr> = all
        .iter()
        .copied()
        .filter(|a| reach == Reach::Anywhere || is_public(a.ip()))
        .collect();
    if allowed.is_empty() && !all.is_empty() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, REFUSED));
    }
    Ok(allowed)
}

/// Check the destination of a request before it is sent. The client itself
/// needs [`PublicDns`] too: a name can point elsewhere a moment later.
pub async fn check(reach: Reach, url: &Url) -> Result<(), String> {
    if reach == Reach::Anywhere {
        return Ok(());
    }
    let host = url.host_str().ok_or("the address has no host")?;
    let port = url.port_or_known_default().unwrap_or(443);
    match resolve(reach, host, port).await {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(REFUSED.to_owned()),
        // A proxy may know the name; without one the request fails by itself.
        _ => Ok(()),
    }
}

/// For `ClientBuilder::dns_resolver`: finds only public addresses, apart from
/// that of the proxy, which the operator has chosen.
#[derive(Clone, Debug, Default)]
pub struct PublicDns;

impl Resolve for PublicDns {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let reach = if crate::is_proxy_host(name.as_str()) {
                Reach::Anywhere
            } else {
                Reach::Public
            };
            let found = resolve(reach, name.as_str(), 0).await?;
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_addresses_are_not_public() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "192.0.0.192",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().expect(ip)), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "172.32.0.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public(ip.parse().expect(ip)), "{ip}");
        }
    }

    #[tokio::test]
    async fn every_spelling_of_an_internal_address_is_refused() {
        for url in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
            "http://[::1]:8080/",
            "http://[::ffff:10.0.0.1]/",
            "http://localhost:5432/",
            "http://LOCALHOST/",
        ] {
            let url = Url::parse(url).expect(url);
            assert!(check(Reach::Public, &url).await.is_err(), "{url}");
            assert_eq!(check(Reach::Anywhere, &url).await, Ok(()));
        }
        let url = Url::parse("https://1.1.1.1/").expect("url");
        assert_eq!(check(Reach::Public, &url).await, Ok(()));
    }

    /// The name is looked up again when connecting.
    #[tokio::test]
    async fn the_client_does_not_connect_to_an_internal_name() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("address").port();
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(PublicDns))
            .build()
            .expect("client");
        let e = http
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .expect_err("refused");
        assert!(format!("{e:?}").contains("private network"), "{e:?}");
        let came = tokio::time::timeout(std::time::Duration::from_millis(100), l.accept()).await;
        assert!(came.is_err());
    }
}
