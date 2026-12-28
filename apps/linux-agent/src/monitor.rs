//! The checks of the service monitoring. They run beside the main loop, a few
//! seconds before each heartbeat, and only ever connect to this host.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use invoker_agent_protocol::monitor::{CheckPlan, CheckReport, CheckResult, HostName, Probe};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use uuid::Uuid;

use crate::logs::Logs;
use crate::{client, health};

/// How long before a heartbeat the checks start, or longer if they need it.
const LEAD: Duration = Duration::from_secs(12);
/// One attempt. Two of them and the pause fit into [`LEAD`].
const ATTEMPT: Duration = Duration::from_secs(4);
/// A check that fails is tried again, so a short pause is no problem.
const AGAIN: Duration = Duration::from_secs(2);
/// Checks at the same time.
const PARALLEL: usize = 8;

/// Older results say nothing about now: the server was away for a while.
const FRESH: Duration = Duration::from_secs(90);

/// What one run found.
struct Finished {
    run: i64,
    at: Instant,
    took: Duration,
    results: Vec<CheckResult>,
}

/// The checks of this host and what they found.
#[derive(Default)]
pub struct Monitor {
    plan: CheckPlan,
    logs: Arc<Logs>,
    running: Option<JoinHandle<Finished>>,
    /// The last run, until it is delivered.
    finished: Option<Finished>,
    took: Duration,
}

impl Monitor {
    /// `log_dirs`: where checks may look into files.
    pub fn new(log_dirs: Vec<PathBuf>, state_dir: &Path) -> Self {
        Self {
            logs: Arc::new(Logs::new(log_dirs, state_dir.join("log-checks.json"))),
            ..Self::default()
        }
    }

    /// When to start so that the results are there at `heartbeat`. `None`
    /// without checks.
    pub fn before(&self, heartbeat: Instant) -> Option<Instant> {
        let lead = LEAD.max(self.took + AGAIN);
        (!self.plan.checks.is_empty())
            .then(|| heartbeat.checked_sub(lead).unwrap_or_else(Instant::now))
    }

    /// Take over other checks. What the old ones found no longer counts.
    pub fn set_plan(&mut self, plan: CheckPlan) {
        if let Some(old) = self.running.take() {
            old.abort();
        }
        self.finished = None;
        self.logs.set_plan(&plan);
        self.plan = plan;
    }

    /// Start the checks unless they still run.
    pub async fn start(&mut self) {
        self.collect().await;
        if self.plan.checks.is_empty() || self.running.is_some() {
            return;
        }
        let (plan, logs) = (self.plan.clone(), self.logs.clone());
        self.running = Some(tokio::spawn(async move {
            let started = Instant::now();
            let id = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
            let results = run(plan, logs).await;
            Finished {
                run: id as i64,
                at: Instant::now(),
                took: started.elapsed(),
                results,
            }
        }));
    }

    /// Take over the results of a run that has ended.
    async fn collect(&mut self) {
        if self.running.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(done) = self.running.take()
        {
            match done.await {
                Ok(f) => {
                    self.took = f.took;
                    self.finished = Some(f);
                }
                Err(e) => tracing::error!(error = %e, "checks ended abnormally"),
            }
        }
    }

    /// For the next heartbeat. Results stay until [`Self::delivered`].
    pub async fn report(&mut self) -> CheckReport {
        self.collect().await;
        let fresh = self.finished.as_ref().filter(|f| f.at.elapsed() < FRESH);
        CheckReport {
            version: self.plan.version.clone(),
            run: fresh.map_or(0, |f| f.run),
            results: fresh.map(|f| f.results.clone()),
            reads_logs: true,
        }
    }

    pub fn delivered(&mut self) {
        self.finished = None;
    }
}

async fn run(plan: CheckPlan, logs: Arc<Logs>) -> Vec<CheckResult> {
    let slots = Arc::new(Semaphore::new(PARALLEL));
    let mut tasks = JoinSet::new();
    for c in plan.checks {
        let (slots, logs) = (slots.clone(), logs.clone());
        tasks.spawn(async move {
            let _slot = slots.acquire_owned().await;
            let found = match c.probe() {
                Some(p) => check(c.id, &p, &logs).await,
                None => Err("this version of the agent does not know the check".into()),
            };
            let (ok, detail, expires_at) = match found {
                Ok(Good { note, expires_at }) => (true, note, expires_at),
                Err(Failed { why, expires_at }) => (false, Some(why), expires_at),
            };
            CheckResult {
                id: c.id,
                ok,
                detail: detail.map(|d| d.chars().filter(|c| !c.is_control()).take(250).collect()),
                expires_at,
            }
        });
    }
    let mut out = tasks.join_all().await;
    logs.save();
    out.sort_by_key(|r| r.id);
    out
}

struct Failed {
    why: String,
    expires_at: Option<i64>,
}

impl From<String> for Failed {
    fn from(why: String) -> Self {
        Self {
            why,
            expires_at: None,
        }
    }
}

impl From<&str> for Failed {
    fn from(why: &str) -> Self {
        why.to_owned().into()
    }
}

#[derive(Default)]
struct Good {
    /// What to know although it works.
    note: Option<String>,
    /// End of the certificate, if the check looks at one.
    expires_at: Option<i64>,
}

type Found = Result<Good, Failed>;

async fn check(id: Uuid, p: &Probe, logs: &Arc<Logs>) -> Found {
    let once = async || match tokio::time::timeout(ATTEMPT, probe(id, p, logs)).await {
        Ok(r) => r,
        Err(_) => Err(format!("no answer within {} seconds", ATTEMPT.as_secs()).into()),
    };
    match once().await {
        Ok(v) => Ok(v),
        Err(_) => {
            tokio::time::sleep(AGAIN).await;
            once().await
        }
    }
}

async fn probe(id: Uuid, p: &Probe, logs: &Arc<Logs>) -> Found {
    match p {
        Probe::Service { name } => Ok(health::service(name).await.map(|_| Good::default())?),
        Probe::Port { port } => Ok(health::connect(port.get()).await.map(|_| Good::default())?),
        Probe::Process { name } => {
            if process_runs(name.as_str()) {
                Ok(Good::default())
            } else if hides_processes(
                &std::fs::read_to_string("/proc/self/mounts").unwrap_or_default(),
            ) {
                Err("cannot be checked: /proc is mounted with hidepid".into())
            } else {
                Err("no such process".into())
            }
        }
        Probe::Http {
            port,
            tls,
            host,
            path,
            status,
        } => {
            let host = host.as_ref().map_or("localhost", HostName::as_str);
            let usual = if *tls { 443 } else { 80 };
            let site = if port.get() == usual {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            };
            let tcp = health::connect(port.get()).await?;
            let got = if *tls {
                let (io, _) = start_tls(tcp, host, &[b"http/1.1"]).await;
                http_status(io?, &site, path.as_str()).await?
            } else {
                http_status(tcp, &site, path.as_str()).await?
            };
            let good = status.map_or((200..400).contains(&got), |s| s == got);
            if good {
                Ok(Good::default())
            } else {
                Err(format!("answered with status {got}").into())
            }
        }
        Probe::Certificate { port, host, days } => {
            let host = host.as_ref().map_or("localhost", HostName::as_str);
            // Some servers refuse the agent only after they showed their
            // certificate, for example because it has none itself.
            let (io, cert) = start_tls(health::connect(port.get()).await?, host, &[]).await;
            let cert = match (cert, io) {
                (Some(c), _) => c,
                (None, Err(e)) => return Err(e.into()),
                (None, Ok(_)) => return Err("no certificate".into()),
            };
            let end =
                invoker_pki::not_after_der(&cert).map_err(|_| "the certificate cannot be read")?;
            let at = end.unix_timestamp();
            let left = at - client::now_unix();
            let why = if left <= 0 {
                format!("the certificate expired on {}", end.date())
            } else if left <= i64::from(*days) * 86_400 {
                format!("the certificate expires on {}", end.date())
            } else {
                return Ok(Good {
                    expires_at: Some(at),
                    ..Good::default()
                });
            };
            // No certificate of today; the server takes no such date.
            Err(Failed {
                why,
                expires_at: (at >= 0).then_some(at),
            })
        }
        Probe::Log { .. } => {
            let (logs, p) = (logs.clone(), p.clone());
            let note = tokio::task::spawn_blocking(move || logs.look(id, &p))
                .await
                .map_err(|e| format!("cannot be checked: {e}"))??;
            Ok(Good {
                note,
                ..Good::default()
            })
        }
    }
}

/// The kernel cuts names after 15 bytes.
fn process_runs(name: &str) -> bool {
    let name = &name.as_bytes()[..name.len().min(15)];
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().as_encoded_bytes()[0].is_ascii_digit())
        // A process that ended and is not collected yet has no memory map.
        .any(|e| {
            std::fs::read(e.path().join("comm")).is_ok_and(|c| c.trim_ascii_end() == name)
                && std::fs::read_to_string(e.path().join("stat")).is_ok_and(|s| {
                    !s.rsplit_once(')')
                        .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
                })
        })
}

/// Without the right to look into other programs, such a `/proc` shows only
/// the agent's own processes.
fn hides_processes(mounts: &str) -> bool {
    mounts.lines().any(|l| {
        let mut f = l.split(' ').skip(1);
        f.next() == Some("/proc")
            && f.nth(1).is_some_and(|options| {
                options.split(',').any(|o| {
                    o.strip_prefix("hidepid=")
                        .is_some_and(|v| !matches!(v, "0" | "off"))
                })
            })
    })
}

/// The status of a GET request. Nothing else of the answer is kept.
async fn http_status(
    mut io: impl AsyncRead + AsyncWrite + Unpin,
    host: &str,
    path: &str,
) -> Result<u16, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: invoker-agent/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let failed = |e: std::io::Error| format!("the connection broke: {e}");
    io.write_all(request.as_bytes()).await.map_err(failed)?;
    io.flush().await.map_err(failed)?;
    // "HTTP/1.1 200" is all that is needed.
    let mut start = [0u8; 12];
    io.read_exact(&mut start).await.map_err(failed)?;
    std::str::from_utf8(&start)
        .ok()
        .and_then(|s| s.strip_prefix("HTTP/1."))
        .and_then(|s| s.get(2..)?.parse().ok())
        .ok_or_else(|| "the answer is not HTTP".to_owned())
}

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// TLS to a port of this host, and the certificate it shows. Whether other
/// computers trust it is not looked at, and nothing secret is sent.
async fn start_tls(
    tcp: tokio::net::TcpStream,
    host: &str,
    protocols: &[&[u8]],
) -> (Result<Tls, String>, Option<Vec<u8>>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let seen = Arc::new(Seen {
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
        cert: Mutex::new(None),
    });
    let connect = async || {
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(seen.clone())
            .with_no_client_auth();
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS failed: {e}"))
    };
    let io = connect().await;
    (io, seen.cert.lock().ok().and_then(|mut c| c.take()))
}

/// Accepts every certificate and keeps the first.
#[derive(Debug)]
struct Seen {
    schemes: Vec<SignatureScheme>,
    cert: Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut c) = self.cert.lock() {
            *c = Some(cert.to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    fn plan(probes: &[serde_json::Value]) -> CheckPlan {
        CheckPlan {
            version: "v1".into(),
            checks: probes
                .iter()
                .enumerate()
                .map(|(i, p)| invoker_agent_protocol::monitor::PlannedCheck {
                    id: uuid::Uuid::from_u128(i as u128),
                    probe: p.clone(),
                })
                .collect(),
        }
    }

    /// Answers every request with `reply` and gives back what was asked.
    async fn answer(io: &mut (impl AsyncRead + AsyncWrite + Unpin), reply: &str) -> String {
        let mut asked = vec![0; 2000];
        let n = io.read(&mut asked).await.unwrap_or(0);
        let _ = io.write_all(reply.as_bytes()).await;
        let _ = io.shutdown().await;
        String::from_utf8_lossy(&asked[..n]).into_owned()
    }

    async fn web(reply: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let asked = answer(&mut s, reply).await;
                // The port check connects and says nothing.
                let good = "GET /up?x=1 HTTP/1.1\r\nHost: www.example.com:PORT\r\n";
                let good = good.replace("PORT", &port.to_string());
                assert!(asked.is_empty() || asked.starts_with(&good), "{asked}");
            }
        });
        port
    }

    #[tokio::test]
    async fn checks_say_what_is_wrong() {
        let up = web("HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\n\r\n").await;
        let down = web("HTTP/1.1 503 Service Unavailable\r\n\r\nsecret").await;
        let other = web("SSH-2.0-OpenSSH_9.9\r\n").await;
        let http = |port: u16, status: Option<u16>| {
            json!({"kind": "http", "port": port, "host": "www.example.com",
                "path": "/up?x=1", "status": status})
        };
        let me = std::fs::read_to_string("/proc/self/comm").expect("comm");
        let r = run(
            plan(&[
                http(up, None),
                http(up, Some(200)),
                http(down, None),
                http(down, Some(503)),
                http(other, None),
                json!({"kind": "port", "port": up}),
                json!({"kind": "process", "name": me.trim()}),
                json!({"kind": "process", "name": "no-such-process"}),
                json!({"kind": "made_up_later"}),
            ]),
            Arc::default(),
        )
        .await;
        let got: Vec<_> = r.iter().map(|r| r.detail.as_deref()).collect();
        assert_eq!(
            got,
            [
                None,
                Some("answered with status 302"),
                Some("answered with status 503"),
                None,
                Some("the answer is not HTTP"),
                None,
                None,
                Some("no such process"),
                Some("this version of the agent does not know the check"),
            ]
        );
        assert!(r.iter().all(|r| r.ok == r.detail.is_none()));
    }

    #[tokio::test]
    async fn certificates_are_read_from_the_port() {
        let dir = tempfile::tempdir().expect("dir");
        let ca = invoker_pki::AgentCa::load_or_create(dir.path()).expect("ca");
        let (cert, key) = ca
            .issue_server_cert(&["www.example.com".into()], time::Duration::days(20))
            .expect("cert");
        use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        // Speaks no HTTP and wants to see a certificate of the client.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.ca_pem().as_bytes()).expect("ca"))
            .expect("root");
        let clients = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .expect("clients");
        let mut strict = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("versions")
            .with_client_cert_verifier(clients)
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).expect("cert")],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key"),
            )
            .expect("config");
        strict.alpn_protocols = vec![b"h2".to_vec()];
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).expect("cert")],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key"),
            )
            .expect("config");
        let mut ports = vec![];
        for config in [config, strict] {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr").port());
            tokio::spawn(async move {
                while let Ok((s, _)) = l.accept().await {
                    if let Ok(mut s) = acceptor.accept(s).await {
                        answer(&mut s, "HTTP/1.1 200 OK\r\n\r\n").await;
                    }
                }
            });
        }
        let port = ports[0];
        let plain = web("HTTP/1.1 200 OK\r\n\r\n").await;
        let r = run(
            plan(&[
                json!({"kind": "certificate", "port": port, "days": 14}),
                json!({"kind": "certificate", "port": port, "host": "www.example.com", "days": 30}),
                json!({"kind": "http", "port": port, "tls": true, "path": "/"}),
                json!({"kind": "certificate", "port": ports[1], "days": 14}),
            ]),
            Arc::default(),
        )
        .await;
        let in_20_days = client::now_unix() + 20 * 86_400;
        let near = |t: Option<i64>| (t.expect("end") - in_20_days).abs() < 60;
        assert!(r[0].ok && near(r[0].expires_at), "{r:?}");
        assert!(!r[1].ok && near(r[1].expires_at));
        let why = r[1].detail.as_deref().expect("why");
        assert!(why.starts_with("the certificate expires on 20"), "{why}");
        assert!(r[2].ok, "{:?}", r[2]);
        let tcp = health::connect(plain).await.expect("connect");
        let (io, cert) = start_tls(tcp, "localhost", &[]).await;
        assert!(io.is_err() && cert.is_none());
        assert!(r[3].ok && near(r[3].expires_at), "{:?}", r[3]);
    }

    #[tokio::test]
    async fn a_new_plan_forgets_the_old_results() {
        let ended = async |m: &Monitor| {
            while !m.running.as_ref().is_some_and(JoinHandle::is_finished) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let mut m = Monitor::default();
        m.start().await;
        let nothing = CheckReport {
            reads_logs: true,
            ..CheckReport::default()
        };
        assert_eq!(m.report().await, nothing, "nothing to run");
        m.set_plan(plan(&[json!({"kind": "process", "name": "no-such"})]));
        m.start().await;
        assert_eq!(m.report().await.results, None, "still running");
        ended(&m).await;
        let first = m.report().await;
        assert_eq!(first.results.as_ref().map(Vec::len), Some(1));
        assert_eq!(m.report().await, first, "sent again until it arrives");
        m.delivered();
        assert_eq!(m.report().await.results, None);
        assert!(m.took >= AGAIN, "a failure is tried twice");

        // A run that has ended does not keep the next one from starting.
        m.start().await;
        ended(&m).await;
        m.start().await;
        assert!(m.running.is_some() && m.finished.is_some());
        let second = m.report().await;
        assert!(second.run != first.run && second.results.is_some());
        // The server was away for longer.
        if let Some(f) = &mut m.finished {
            f.at = f.at.checked_sub(FRESH).expect("time");
        }
        assert_eq!(m.report().await.results, None);

        m.set_plan(CheckPlan::default());
        assert_eq!(m.before(Instant::now()), None);
        assert_eq!(m.report().await, nothing);
    }

    #[test]
    fn a_proc_that_hides_processes_is_recognized() {
        let mounts = |o: &str| format!("/dev/sda1 / xfs rw 0 0\nproc /proc proc rw,{o} 0 0\n");
        for o in ["hidepid=2", "nosuid,hidepid=invisible"] {
            assert!(hides_processes(&mounts(o)), "{o}");
        }
        for o in ["relatime", "hidepid=0", "hidepid=off"] {
            assert!(!hides_processes(&mounts(o)), "{o}");
        }
    }
}
