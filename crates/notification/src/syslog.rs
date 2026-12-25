//! Sends prepared messages to a syslog server over TLS, TCP or UDP.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    Newline,
    /// RFC 5425: the length before each message.
    Octet,
}

#[derive(Clone, Copy, Debug)]
pub enum Transport<'a> {
    /// The CA certificates are trusted in addition to the system's.
    Tls(Option<&'a str>),
    Tcp,
    Udp,
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

enum Kind {
    Stream(Box<dyn Stream>, Framing, Ports),
    Udp(UdpSocket),
}

/// The local and the remote port of a connection.
type Ports = (u16, u16);

/// An open connection.
pub struct Syslog(Kind);

async fn within<T>(what: &str, f: impl Future<Output = std::io::Result<T>>) -> Result<T, String> {
    match tokio::time::timeout(TIMEOUT, f).await {
        Ok(r) => r.map_err(|e| format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer within {} s", TIMEOUT.as_secs())),
    }
}

fn tls(ca_pem: Option<&str>) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if let Some(pem) = ca_pem.map(str::trim).filter(|p| !p.is_empty()) {
        let mut found = false;
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            cert.map_err(|e| format!("the CA certificate is not valid PEM: {e}"))
                .and_then(|c| {
                    roots
                        .add(c)
                        .map_err(|e| format!("the CA certificate cannot be used: {e}"))
                })?;
            found = true;
        }
        if !found {
            return Err("the CA certificate field holds no certificate".into());
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Whether the certificates can be used, before they are stored. Returns
/// their SHA-256 fingerprints.
pub fn check_ca(ca_pem: &str) -> Result<Vec<String>, String> {
    let sections = ca_pem.matches("-----BEGIN ").count();
    if sections != ca_pem.matches("-----BEGIN CERTIFICATE-----").count() {
        return Err("only certificates belong here; do not paste a private key".into());
    }
    tls(Some(ca_pem))?;
    CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .map(|c| {
            c.map(|c| hex::encode(Sha256::digest(&c)))
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// This machine's name, for the message header.
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default()
}

impl Syslog {
    /// [`Self::connect`] with the stored words.
    pub async fn open(
        host: &str,
        port: i32,
        transport: &str,
        framing: &str,
        ca_pem: Option<&str>,
    ) -> Result<Self, String> {
        let port = u16::try_from(port).map_err(|_| "the port is not valid".to_owned())?;
        let transport = match transport {
            "tls" => Transport::Tls(ca_pem),
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            other => return Err(format!("unknown transport {other}")),
        };
        let framing = if framing == "octet" {
            Framing::Octet
        } else {
            Framing::Newline
        };
        Self::connect(host, port, transport, framing).await
    }

    pub async fn connect(
        host: &str,
        port: u16,
        transport: Transport<'_>,
        framing: Framing,
    ) -> Result<Self, String> {
        if let Transport::Udp = transport {
            let to = within("name lookup", tokio::net::lookup_host((host, port)))
                .await?
                .next()
                .ok_or("name lookup: no address")?;
            let from = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let s = within("socket", UdpSocket::bind(from)).await?;
            within("connect", s.connect(to)).await?;
            return Ok(Self(Kind::Udp(s)));
        }
        let tcp = within("connect", TcpStream::connect((host, port))).await?;
        let ports = tcp
            .local_addr()
            .and_then(|l| Ok((l.port(), tcp.peer_addr()?.port())))
            .map_err(|e| format!("connect: {e}"))?;
        let stream: Box<dyn Stream> = match transport {
            Transport::Tls(ca) => {
                let name = ServerName::try_from(host.to_owned())
                    .map_err(|_| "the host is not a valid TLS server name".to_owned())?;
                let connector = tokio_rustls::TlsConnector::from(tls(ca)?);
                Box::new(
                    within("TLS", connector.connect(name, tcp))
                        .await
                        .map_err(explain)?,
                )
            }
            _ => Box::new(tcp),
        };
        Ok(Self(Kind::Stream(stream, framing, ports)))
    }

    /// Send the messages. On an error none may be taken as received.
    pub async fn send(&mut self, messages: &[String]) -> Result<(), String> {
        match &mut self.0 {
            Kind::Udp(s) => {
                for m in messages {
                    within("send", s.send(m.as_bytes())).await?;
                }
            }
            Kind::Stream(s, framing, ports) => {
                still_open(s).await?;
                let mut buf = Vec::new();
                for m in messages {
                    match framing {
                        Framing::Octet => {
                            buf.extend_from_slice(format!("{} ", m.len()).as_bytes());
                            buf.extend_from_slice(m.as_bytes());
                        }
                        Framing::Newline => {
                            buf.extend_from_slice(m.as_bytes());
                            buf.push(b'\n');
                        }
                    }
                }
                within("send", async {
                    s.write_all(&buf).await?;
                    s.flush().await
                })
                .await?;
                arrived(*ports).await?;
                still_open(s).await?;
            }
        }
        Ok(())
    }
}

/// Syslog has no confirmation. A receiver that has gone shows at least by a
/// closed connection; without this check the first batch after it would be
/// lost.
async fn still_open(s: &mut Box<dyn Stream>) -> Result<(), String> {
    let read = async {
        let mut buf = [0u8; 256];
        loop {
            match s.read(&mut buf).await {
                Ok(0) => return "the server closed the connection".to_owned(),
                Ok(_) => {}
                Err(e) => return format!("the connection is broken: {e}"),
            }
        }
    };
    // One limit for all reads: the server may talk without end.
    match tokio::time::timeout(Duration::from_millis(50), read).await {
        Err(_) => Ok(()),
        Ok(error) => Err(error),
    }
}

/// Wait until the other machine has acknowledged all data. A write succeeds
/// also when the network is gone, because the kernel keeps the data and tries
/// for many minutes.
async fn arrived(ports: Ports) -> Result<(), String> {
    let start = std::time::Instant::now();
    loop {
        let table = |name| std::fs::read_to_string(format!("/proc/self/net/{name}"));
        let mut open = String::new();
        for name in ["tcp", "tcp6"] {
            // Without IPv6 the second one does not exist.
            open.push_str(&table(name).unwrap_or_default());
        }
        if unacknowledged(&open, ports) == 0 {
            return Ok(());
        }
        if start.elapsed() > TIMEOUT {
            return Err(format!(
                "the network does not confirm the data within {} s",
                TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The bytes that wait in the kernel, from the format of `/proc/net/tcp`.
fn unacknowledged(table: &str, (local, remote): Ports) -> u64 {
    let port = |field: Option<&str>| {
        field
            .and_then(|f| f.rsplit_once(':'))
            .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
    };
    table
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace().skip(1);
            if port(f.next()) != Some(local) || port(f.next()) != Some(remote) {
                return None;
            }
            let (tx, _) = f.nth(1)?.split_once(':')?;
            u64::from_str_radix(tx, 16).ok()
        })
        .sum()
}

/// The certificate mistakes that administrators meet, in words.
fn explain(error: String) -> String {
    let hint = if error.contains("CaUsedAsEndEntity") {
        "the receiver uses a CA certificate as its own; issue it a server certificate from that CA"
    } else if error.contains("UnknownIssuer") {
        "the receiver's certificate is not from a trusted CA; add the private CA certificate"
    } else {
        return error;
    };
    format!("TLS: {hint}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(m: &[&str]) -> Vec<String> {
        m.iter().map(|s| (*s).to_owned()).collect()
    }

    #[tokio::test]
    async fn frames_messages_and_sees_a_closed_connection() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        for (framing, expected) in [
            (Framing::Newline, "one\nzwölf\n"),
            (Framing::Octet, "3 one6 zwölf"),
        ] {
            let mut c = Syslog::connect("127.0.0.1", port, Transport::Tcp, framing)
                .await
                .expect("connect");
            let (mut s, _) = l.accept().await.expect("accept");
            c.send(&msgs(&["one", "zwölf"])).await.expect("send");
            let mut buf = vec![0; expected.len()];
            s.read_exact(&mut buf).await.expect("read");
            assert_eq!(String::from_utf8_lossy(&buf), expected);
            drop(s);
            let e = c.send(&msgs(&["lost"])).await.expect_err("closed");
            assert!(e.contains("closed"), "{e}");
        }
    }

    #[tokio::test]
    async fn sends_one_datagram_for_each_message() {
        let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let port = s.local_addr().expect("addr").port();
        let mut c = Syslog::connect("127.0.0.1", port, Transport::Udp, Framing::Newline)
            .await
            .expect("connect");
        c.send(&msgs(&["a", "b"])).await.expect("send");
        let mut buf = [0; 10];
        for expected in [b"a", b"b"] {
            let n = s.recv(&mut buf).await.expect("recv");
            assert_eq!(&buf[..n], expected);
        }
    }

    #[tokio::test]
    async fn tls_needs_a_trusted_certificate_for_the_host() {
        let own = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let other = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let key = rustls::pki_types::PrivateKeyDer::try_from(own.signing_key.serialize_der())
            .expect("key");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![own.cert.der().clone()], key)
            .expect("server");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.expect("accept");
                if let Ok(mut s) = acceptor.accept(s).await {
                    let mut buf = [0; 6];
                    s.read_exact(&mut buf).await.expect("read");
                    return buf;
                }
            }
        });
        let (own, other) = (own.cert.pem(), other.cert.pem());
        for (host, ca) in [
            ("localhost", None),
            ("localhost", Some(other.as_str())),
            ("127.0.0.1", Some(own.as_str())),
        ] {
            let c = Syslog::connect(host, port, Transport::Tls(ca), Framing::Newline).await;
            assert!(c.is_err(), "{host} {}", ca.is_some());
        }
        let mut c = Syslog::connect(
            "localhost",
            port,
            Transport::Tls(Some(&own)),
            Framing::Newline,
        )
        .await
        .expect("trusted");
        // The server reads and closes: only the content counts here.
        let _ = c.send(&msgs(&["audit"])).await;
        assert_eq!(&server.await.expect("server"), b"audit\n");
    }

    /// A listener whose machine acknowledges nothing cannot be made here, but
    /// one that does not read fills the buffers, with the same effect.
    #[tokio::test]
    async fn data_that_stays_in_the_kernel_is_not_sent() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        let mut c = Syslog::connect("127.0.0.1", port, Transport::Tcp, Framing::Newline)
            .await
            .expect("connect");
        let (_silent, _) = l.accept().await.expect("accept");
        c.send(&msgs(&["fits"])).await.expect("acknowledged");
        let big = "x".repeat(1_000_000);
        let mut last = Ok(());
        for _ in 0..20 {
            last = c.send(std::slice::from_ref(&big)).await;
            if last.is_err() {
                break;
            }
        }
        assert!(last.is_err());
    }

    #[test]
    fn reads_the_queue_of_the_right_connection() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr\n\
             0: 0100007F:9C40 0200007F:1972 01 0000001F:00000002 01:00000014\n\
             1: 0100007F:9C41 0200007F:1972 01 00000000:00000005 00:00000000\n";
        assert_eq!(unacknowledged(table, (0x9C40, 6514)), 31);
        assert_eq!(unacknowledged(table, (0x9C41, 6514)), 0);
        assert_eq!(unacknowledged(table, (1, 6514)), 0);
    }

    #[tokio::test]
    async fn a_server_that_talks_without_end_does_not_block() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        let mut c = Syslog::connect("127.0.0.1", port, Transport::Tcp, Framing::Newline)
            .await
            .expect("connect");
        let (mut s, _) = l.accept().await.expect("accept");
        tokio::spawn(async move { while s.write_all(&[b'x'; 4096]).await.is_ok() {} });
        tokio::time::timeout(Duration::from_secs(5), c.send(&msgs(&["one"])))
            .await
            .expect("returns")
            .expect("sent");
    }

    #[test]
    fn a_ca_must_be_a_certificate() {
        let own = rcgen::generate_simple_self_signed(vec!["ca".to_owned()]).expect("cert");
        let cert = own.cert.pem();
        assert_eq!(check_ca(&cert).expect("valid")[0].len(), 64);
        let with_key = format!("{cert}{}", own.signing_key.serialize_pem());
        assert!(check_ca(&with_key).is_err_and(|e| e.contains("private key")));
        assert!(check_ca("nonsense").is_err());
        assert!(check_ca("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----").is_err());
    }
}
