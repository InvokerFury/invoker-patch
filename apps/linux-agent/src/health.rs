//! Health checks around a patch job: is a service active, does something
//! answer on a port of this host.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use invoker_agent_protocol::health::{HealthCheck, HealthResult};
use invoker_agent_protocol::services::ServiceName;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::exec::{self, Arg};

/// Services may need a while after an update or a reboot.
const PATIENCE: Duration = Duration::from_secs(120);
const AGAIN: Duration = Duration::from_secs(5);
/// Checks in a row, after the first good one, that must also be good.
const STEADY: u32 = 3;
const CONNECT: Duration = Duration::from_secs(3);

/// Check once.
pub async fn run(checks: &[HealthCheck]) -> Vec<HealthResult> {
    look(checks).await.0
}

/// The results, and how often systemd has restarted each service by itself.
async fn look(checks: &[HealthCheck]) -> (Vec<HealthResult>, Vec<u64>) {
    let (mut out, mut restarts) = (vec![], vec![]);
    for check in checks {
        let r = match check {
            HealthCheck::Service { name } => service(name).await,
            HealthCheck::Port { port } => connect(port.get()).await.map(|_| 0),
        };
        restarts.push(*r.as_ref().unwrap_or(&0));
        out.push(HealthResult {
            check: check.clone(),
            ok: r.is_ok(),
            detail: r
                .err()
                .map(|e| e.chars().filter(|c| !c.is_control()).take(250).collect()),
        });
    }
    (out, restarts)
}

/// Check until everything has worked for a while, or for two minutes. A
/// service that crashes and is started again works for a moment each time.
pub async fn wait(checks: &[HealthCheck]) -> Vec<HealthResult> {
    let end = Instant::now() + PATIENCE;
    let (mut results, mut restarts) = look(checks).await;
    let mut steady = 0;
    loop {
        let good = results.iter().all(|x| x.ok);
        if (good && steady >= STEADY) || (!good && Instant::now() >= end) {
            return results;
        }
        tokio::time::sleep(AGAIN).await;
        let (next, now) = look(checks).await;
        let unstable = crashed(&results, &restarts, &next, &now);
        steady = if good && unstable.is_empty() {
            steady + 1
        } else {
            0
        };
        (results, restarts) = (next, now);
        if Instant::now() >= end {
            for i in unstable {
                results[i].ok = false;
                results[i].detail = Some("it stops and is started again and again".into());
            }
        }
    }
}

/// Services that worked both times but were started again in between.
fn crashed(
    before: &[HealthResult],
    was: &[u64],
    after: &[HealthResult],
    now: &[u64],
) -> Vec<usize> {
    (0..after.len())
        .filter(|&i| before[i].ok && after[i].ok && now[i] != was[i])
        .collect()
}

/// `Ok` with systemd's restart counter when the service works.
pub async fn service(name: &ServiceName) -> Result<u64, String> {
    let args = [
        Arg::Lit("show"),
        Arg::Lit("--property=ActiveState,NRestarts,TriggeredBy"),
        Arg::Service(name.clone()),
    ];
    let shown = systemctl(&args).await?;
    let get = |key: &str| {
        shown
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or_default()
    };
    match get("ActiveState") {
        "active" | "reloading" => Ok(get("NRestarts").parse().unwrap_or(0)),
        "" => Err("systemd did not answer".into()),
        "inactive" => {
            // Started by its socket with the first connection.
            for socket in get("TriggeredBy").split_whitespace() {
                let Some(Ok(s)) = socket
                    .strip_suffix(".socket")
                    .map(|s| ServiceName::try_from(s.to_owned()))
                else {
                    continue;
                };
                let args = [Arg::Lit("is-active"), Arg::Socket(s)];
                if systemctl(&args).await?.trim() == "active" {
                    return Ok(0);
                }
            }
            Err("inactive".into())
        }
        state => Err(state.to_owned()),
    }
}

async fn systemctl(args: &[Arg]) -> Result<String, String> {
    exec::run_typed("systemctl", args, &[], Some(Duration::from_secs(30)))
        .await
        .map(|out| out.stdout)
        .map_err(|e| format!("{e:#}"))
}

/// Connects to the address the program listens on, so a program bound to
/// only one address of the host is found too.
pub async fn connect(port: u16) -> Result<TcpStream, String> {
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
        match tokio::time::timeout(CONNECT, TcpStream::connect(to)).await {
            Ok(Ok(s)) => return Ok(s),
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
        assert!(connect(port).await.is_ok());
        drop(l);
        assert_eq!(connect(port).await.expect_err("closed"), "nothing listens");
    }

    #[test]
    fn a_restarted_service_is_not_steady() {
        let r = |ok| HealthResult {
            check: serde_json::from_str(r#"{"kind": "service", "name": "app"}"#).expect("check"),
            ok,
            detail: None,
        };
        assert_eq!(crashed(&[r(true)], &[4], &[r(true)], &[5]), [0]);
        assert!(crashed(&[r(true)], &[5], &[r(true)], &[5]).is_empty());
        assert!(crashed(&[r(false)], &[0], &[r(true)], &[5]).is_empty());
    }
}
