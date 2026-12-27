//! Plain TCP connections, for what is not HTTP. They follow the same setting
//! as requests: with a proxy, the connection is a `CONNECT` tunnel.

use std::io;
use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::percent_decode_str;
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Reach, pick, resolve};

/// Longest answer of a proxy to `CONNECT`.
const MAX_HEAD: usize = 8192;

/// Connect to `host` and `port`, directly or through the proxy. The caller
/// sets the time limit.
pub async fn connect(reach: Reach, host: &str, port: u16) -> io::Result<TcpStream> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let site = if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    };
    let url = Url::parse(&format!("https://{site}/")).map_err(io::Error::other)?;
    let Some(proxy) = pick(&url) else {
        // Tries each address until one answers.
        return TcpStream::connect(&resolve(reach, bare, port).await?[..]).await;
    };
    // The proxy would look a name up again and could find an internal
    // address, so it gets the address that was checked.
    let site = match reach {
        Reach::Anywhere => site,
        Reach::Public => checked(bare, port).await?.to_string(),
    };
    if proxy.scheme() != "http" {
        return Err(io::Error::other(
            "this kind of connection cannot use a proxy with an https:// address",
        ));
    }
    let at = (
        proxy.host_str().unwrap_or_default(),
        proxy.port_or_known_default().unwrap_or(80),
    );
    let mut io = TcpStream::connect(at)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("the proxy does not answer: {e}")))?;
    tunnel(&mut io, &proxy, &site).await?;
    Ok(io)
}

/// A public address of `host`. An error for a name that is not known here.
async fn checked(host: &str, port: u16) -> io::Result<SocketAddr> {
    let found = resolve(Reach::Public, host, port).await?;
    // Many proxies have no IPv6.
    let v4 = found.iter().find(|a| a.is_ipv4());
    v4.or(found.first())
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the name has no address"))
}

async fn tunnel(io: &mut TcpStream, proxy: &Url, site: &str) -> io::Result<()> {
    let mut ask = format!("CONNECT {site} HTTP/1.1\r\nHost: {site}\r\n");
    if !proxy.username().is_empty() {
        let mut login: Vec<u8> = percent_decode_str(proxy.username()).collect();
        login.push(b':');
        login.extend(percent_decode_str(proxy.password().unwrap_or_default()));
        ask.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(login)
        ));
    }
    ask.push_str("\r\n");
    io.write_all(ask.as_bytes()).await?;
    // Byte by byte: what follows the head belongs to the destination.
    let mut head = Vec::with_capacity(256);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == MAX_HEAD {
            return Err(io::Error::other("the proxy sent too long an answer"));
        }
        head.push(io.read_u8().await?);
    }
    let status = std::str::from_utf8(&head)
        .ok()
        .and_then(|h| h.strip_prefix("HTTP/1."))
        .and_then(|h| h.get(2..5)?.parse::<u16>().ok())
        .unwrap_or(0);
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the proxy refused the connection with status {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn asked(answer: &'static str) -> (io::Result<()>, String, Vec<u8>) {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let at = l.local_addr().expect("address");
        let seen = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut buf = vec![0; 2000];
            let n = s.read(&mut buf).await.expect("read");
            s.write_all(answer.as_bytes()).await.expect("write");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let proxy = Url::parse(&format!("http://svc:p%40ss@{at}")).expect("url");
        let mut io = TcpStream::connect(at).await.expect("connect");
        let r = tunnel(&mut io, &proxy, "mail.example:993").await;
        let mut rest = vec![];
        let _ = io.read_to_end(&mut rest).await;
        (r, seen.await.expect("seen"), rest)
    }

    #[tokio::test]
    async fn a_tunnel_leaves_the_first_bytes_of_the_destination() {
        let (r, seen, rest) = asked("HTTP/1.1 200 Connected\r\nVia: x\r\n\r\n* OK IMAP").await;
        r.expect("tunnel");
        assert!(
            seen.starts_with("CONNECT mail.example:993 HTTP/1.1\r\n"),
            "{seen}"
        );
        // svc:p@ss
        assert!(
            seen.contains("Proxy-Authorization: Basic c3ZjOnBAc3M=\r\n"),
            "{seen}"
        );
        assert_eq!(rest, b"* OK IMAP");
    }

    #[tokio::test]
    async fn a_refused_tunnel_is_an_error() {
        let (r, ..) = asked("HTTP/1.1 403 Forbidden\r\n\r\n").await;
        assert!(r.expect_err("refused").to_string().contains("403"));
        assert!(asked("nonsense").await.0.is_err());
    }

    #[tokio::test]
    async fn a_proxy_gets_only_a_checked_address_from_other_customers() {
        for host in ["127.0.0.1", "localhost", "db.corp.invalid"] {
            assert!(checked(host, 5432).await.is_err(), "{host}");
        }
        let a = checked("1.1.1.1", 443).await.expect("public");
        assert_eq!(a.to_string(), "1.1.1.1:443");
    }

    #[tokio::test]
    async fn an_internal_address_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("address").port();
        for host in ["127.0.0.1", "localhost", "::ffff:127.0.0.1"] {
            let e = connect(Reach::Public, host, port).await.expect_err(host);
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
        connect(Reach::Anywhere, "127.0.0.1", port)
            .await
            .expect("open");
    }
}
