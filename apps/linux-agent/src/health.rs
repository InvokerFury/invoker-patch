//! Health checks around a patch job: is a service active, does something
//! answer on a port of this host.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use invoker_agent_protocol::health::{HealthCheck, HealthResult};
use tokio::time::Instant;

use crate::exec::{self, Arg};

/// Services may need a while after an update or a reboot.
const PATIENCE: Duration = Duration::from_secs(120);
const AGAIN: Duration = Duration::from_secs(5);
const CONNECT: Duration = Duration::from_secs(3);

/// Check once.
pub async fn run(checks: &[HealthCheck]) -> Vec<HealthResult> {
    let mut out = Vec::with_capacity(checks.len());
    for check in checks {
        let r = match check {
            HealthCheck::Service { name } => service(name).await,
            HealthCheck::Port { port } => answers(port.get()).await,
        };
        out.push(HealthResult {
            check: check.clone(),
            ok: r.is_ok(),
            detail: r
                .err()
                .map(|e| e.chars().filter(|c| !c.is_control()).take(250).collect()),
        });
    }
    out
}

/// Check until everything passes, or for two minutes.
pub async fn wait(checks: &[HealthCheck]) -> Vec<HealthResult> {
    let end = Instant::now() + PATIENCE;
    loop {
        let r = run(checks).await;
        if r.iter().all(|x| x.ok) || Instant::now() >= end {
            return r;
        }
        tokio::time::sleep(AGAIN).await;
    }
}

async fn service(name: &invoker_agent_protocol::services::ServiceName) -> Result<(), String> {
    let args = [Arg::Lit("is-active"), Arg::Service(name.clone())];
    let out = exec::run_typed("systemctl", &args, &[], Some(Duration::from_secs(30)))
        .await
        .map_err(|e| format!("{e:#}"))?;
    match out.stdout.trim() {
        "active" | "reloading" => Ok(()),
        "" => Err("systemd did not answer".into()),
        state => Err(state.to_owned()),
    }
}

/// Connects to the address the program listens on, so a program bound to
/// only one address of the host is found too.
async fn answers(port: u16) -> Result<(), String> {
    let read = |f| std::fs::read_to_string(f).unwrap_or_default();
    let listening: Vec<IpAddr> = [read("/proc/net/tcp"), read("/proc/net/tcp6")]
        .iter()
        .flat_map(|t| listeners(t, port))
        .collect();
    let mut last = "nothing listens".to_owned();
    for ip in listening {
        let ip = match ip {
            IpAddr::V4(a) if a.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(a) if a.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            a => a,
        };
        let to = SocketAddr::new(ip, port);
        match tokio::time::timeout(CONNECT, tokio::net::TcpStream::connect(to)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => last = format!("{to}: {e}"),
            Err(_) => last = format!("{to} does not answer"),
        }
    }
    Err(last)
}

/// Addresses with a listener on `port` in `/proc/net/tcp` or `tcp6`.
fn listeners(table: &str, port: u16) -> Vec<IpAddr> {
    const LISTEN: &str = "0A";
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut f = l.split_ascii_whitespace().skip(1);
            let (addr, p) = f.next()?.split_once(':')?;
            if f.nth(1)? != LISTEN || u16::from_str_radix(p, 16).ok()? != port {
                return None;
            }
            // Words of four bytes in the byte order of the host.
            let mut bytes = Vec::with_capacity(16);
            for i in (0..addr.len()).step_by(8) {
                let word = u32::from_str_radix(addr.get(i..i + 8)?, 16).ok()?;
                bytes.extend(word.to_ne_bytes());
            }
            match bytes.len() {
                4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
                16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn finds_listeners_only() {
        let v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 0100007F:01BB 0100007F:C001 01 00000000:00000000 00:00000000 00000000     0        0 3 1
";
        assert_eq!(listeners(v4, 443), [IpAddr::from([0, 0, 0, 0])]);
        assert_eq!(listeners(v4, 8080), [IpAddr::from([127, 0, 0, 1])]);
        assert!(listeners(v4, 80).is_empty());
        let v6 = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0
";
        assert_eq!(listeners(v6, 80), [IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    }

    #[tokio::test]
    async fn a_port_answers_until_it_is_closed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        assert_eq!(answers(port).await, Ok(()));
        drop(l);
        assert_eq!(answers(port).await, Err("nothing listens".into()));
    }
}
