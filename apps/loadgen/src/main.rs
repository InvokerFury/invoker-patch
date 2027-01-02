//! Synthetic agent load generator.
//!
//! Enrolls N simulated agents with one enrollment token, then drives the real
//! mTLS agent channel the way `invoker-agent` does: a heartbeat every
//! `--heartbeat-secs`, a sample of made-up resource metrics every
//! `--metrics-secs`, and a gzip inventory report every `--inventory-secs`,
//! with a small share of packages changing between reports. It records
//! latency and errors per operation and prints a summary (and JSON with
//! `--out`).
//!
//! It never sends job results or patch operations. Point it only at a test
//! deployment: every simulated agent becomes a real host record.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use clap::Parser;
use invoker_agent_protocol::docker::{Container, ContainerState, DockerReport};
use invoker_agent_protocol::monitor::{CheckPlan, CheckReport, CheckResult};
use invoker_agent_protocol::telemetry::{
    ContainerUse, CpuUsage, DiskRate, FilesystemUsage, InterfaceRate, MemoryUsage, MetricSample,
    MetricsReport, ProcessUse, SystemUsage, TcpUsage,
};
use invoker_agent_protocol::{
    AgentHealth, CpuInfo, EnrollRequest, EnrollResponse, Heartbeat, HeartbeatResponse, HostFacts,
    HostIdentity, Instance, InventoryReport, OsInfo, PROTOCOL_VERSION, PackageManager, Repository,
    headers, paths,
};
use invoker_package_inventory::{Package, PackageFormat};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Semaphore};

#[derive(Parser, Debug, Clone)]
#[command(
    version,
    about = "Synthetic agent load for Invoker Patch test deployments"
)]
struct Args {
    /// API base URL used for enrollment, e.g. https://patch-test.example.com
    #[arg(long)]
    server: String,
    /// Enrollment token (ipe_...) with enough uses for --agents.
    #[arg(long, env = "INVOKER_LOADGEN_TOKEN")]
    token: String,
    /// Number of simulated agents.
    #[arg(long, default_value_t = 100)]
    agents: usize,
    /// How long to run after enrollment, in seconds.
    #[arg(long, default_value_t = 300)]
    duration_secs: u64,
    /// Heartbeat interval per agent (the agent default is 60).
    #[arg(long, default_value_t = 60)]
    heartbeat_secs: u64,
    /// Inventory interval per agent (the agent default is 3600).
    #[arg(long, default_value_t = 3600)]
    inventory_secs: u64,
    /// Interval between metric samples per agent (the agent default is 60).
    /// They are sent after a heartbeat; 0 turns them off.
    #[arg(long, default_value_t = 60)]
    metrics_secs: u64,
    /// Installed packages per simulated host.
    #[arg(long, default_value_t = 800)]
    packages: usize,
    /// Share of packages whose release changes between two reports.
    #[arg(long, default_value_t = 0.01)]
    change_ratio: f64,
    /// Parallel enrollments.
    #[arg(long, default_value_t = 16)]
    enroll_concurrency: usize,
    /// PEM CA for the API certificate (enrollment) when it is private.
    #[arg(long)]
    api_ca: Option<std::path::PathBuf>,
    /// Write the summary as JSON here.
    #[arg(long)]
    out: Option<std::path::PathBuf>,
    /// JSON array of packages (the agent's package format) to report instead
    /// of the synthetic set, e.g. exported from a real host. --packages is ignored.
    #[arg(long)]
    packages_from: Option<std::path::PathBuf>,
    /// Operating system to report, as os-release ID:VERSION_ID. Use a Debian
    /// family ID (debian, ubuntu) with a dpkg package list.
    #[arg(long, default_value = "rocky:9.4")]
    os: String,
    /// Hostname prefix for simulated hosts.
    #[arg(long, default_value = "load")]
    prefix: String,
}

#[derive(Default)]
struct Samples {
    ok_ms: Vec<f64>,
    errors: u64,
    last_error: Option<String>,
}

#[derive(Default)]
struct Stats {
    enroll: Samples,
    heartbeat: Samples,
    inventory: Samples,
    metrics: Samples,
    /// Inventory reports the server deferred with 429 (backpressure); the
    /// generator retries them like the agent does.
    inventory_deferred: u64,
    /// Seconds from the start of the run until each agent's first report was stored.
    first_report_secs: Vec<f64>,
}

#[derive(Serialize)]
struct OpSummary {
    ok: usize,
    errors: u64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    last_error: Option<String>,
}

#[derive(Serialize)]
struct Summary {
    agents: usize,
    duration_secs: u64,
    heartbeat_secs: u64,
    inventory_secs: u64,
    metrics_secs: u64,
    packages: usize,
    heartbeats_per_sec: f64,
    inventories_per_sec: f64,
    inventory_deferred: u64,
    /// Agents whose first inventory was stored before the run ended.
    first_reports_stored: usize,
    /// Seconds until 50 % / 100 % of agents had their first inventory stored.
    first_report_p50_secs: f64,
    first_report_all_secs: Option<f64>,
    enroll: OpSummary,
    heartbeat: OpSummary,
    inventory: OpSummary,
    metrics: OpSummary,
}

fn summarize(s: &mut Samples) -> OpSummary {
    s.ok_ms.sort_by(f64::total_cmp);
    let pick = |q: f64| -> f64 {
        if s.ok_ms.is_empty() {
            return 0.0;
        }
        let i = ((s.ok_ms.len() as f64 - 1.0) * q).round() as usize;
        (s.ok_ms[i] * 10.0).round() / 10.0
    };
    OpSummary {
        ok: s.ok_ms.len(),
        errors: s.errors,
        p50_ms: pick(0.50),
        p95_ms: pick(0.95),
        p99_ms: pick(0.99),
        max_ms: pick(1.0),
        last_error: s.last_error.clone(),
    }
}

#[derive(Clone)]
struct Template {
    packages: Vec<Package>,
    os_id: String,
    os_version: String,
    format: PackageFormat,
}

struct Agent {
    index: usize,
    machine_id: String,
    instance: Instance,
    hostname: String,
    http: reqwest::Client,
    endpoint: String,
    packages: Vec<Package>,
    generation: u64,
    template: Arc<Template>,
    checks: std::sync::Mutex<CheckPlan>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args = Args::parse();
    if !args.token.starts_with("ipe_") {
        bail!("enrollment tokens start with ipe_");
    }
    if args.agents == 0 || args.heartbeat_secs == 0 || args.inventory_secs == 0 {
        bail!("--agents, --heartbeat-secs and --inventory-secs must be positive");
    }
    let stats = Arc::new(Mutex::new(Stats::default()));
    let (os_id, os_version) = args
        .os
        .split_once(':')
        .context("--os must be ID:VERSION_ID, e.g. ubuntu:24.04")?;
    let format = if matches!(os_id, "debian" | "ubuntu") {
        PackageFormat::Deb
    } else {
        PackageFormat::Rpm
    };
    let packages = match &args.packages_from {
        Some(p) => {
            let raw = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            serde_json::from_slice::<Vec<Package>>(&raw).context("parsing --packages-from")?
        }
        None => synthetic_packages(args.packages),
    };
    let template = Arc::new(Template {
        packages,
        os_id: os_id.to_owned(),
        os_version: os_version.to_owned(),
        format,
    });

    eprintln!("enrolling {} agents against {}", args.agents, args.server);
    let enroll_http = {
        let mut b = reqwest::Client::builder()
            .tls_backend_rustls()
            .timeout(Duration::from_secs(60));
        if let Some(p) = &args.api_ca {
            let pem = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        b.build()?
    };
    let sem = Arc::new(Semaphore::new(args.enroll_concurrency.max(1)));
    let mut tasks = Vec::new();
    for i in 0..args.agents {
        let (sem, http, args, stats, template) = (
            sem.clone(),
            enroll_http.clone(),
            args.clone(),
            stats.clone(),
            template.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.ok()?;
            let started = Instant::now();
            match enroll(&http, &args, i, template).await {
                Ok(a) => {
                    stats.lock().await.enroll.ok_ms.push(ms(started));
                    Some(a)
                }
                Err(e) => {
                    let mut st = stats.lock().await;
                    st.enroll.errors += 1;
                    st.enroll.last_error = Some(format!("{e:#}"));
                    None
                }
            }
        }));
    }
    let mut agents = Vec::new();
    for t in tasks {
        if let Ok(Some(a)) = t.await {
            agents.push(a);
        }
    }
    if agents.is_empty() {
        let st = stats.lock().await;
        bail!(
            "no agent enrolled: {}",
            st.enroll.last_error.clone().unwrap_or_default()
        );
    }
    eprintln!(
        "{} enrolled; running for {}s",
        agents.len(),
        args.duration_secs
    );

    let deadline = Instant::now() + Duration::from_secs(args.duration_secs);
    let run_started = Instant::now();
    let n = agents.len();
    let mut runs = Vec::new();
    for mut a in agents {
        let (args, stats) = (args.clone(), stats.clone());
        runs.push(tokio::spawn(async move {
            let run_started = run_started;
            // Spread agents evenly over one heartbeat interval, as real fleets are.
            let offset = Duration::from_millis(
                (args.heartbeat_secs * 1000 * a.index as u64) / n.max(1) as u64,
            );
            tokio::time::sleep(offset.min(deadline.saturating_duration_since(Instant::now())))
                .await;
            // First report right away, like an agent after enrollment.
            let mut next_inv = Instant::now();
            let mut next_hb = Instant::now();
            let mut next_metrics = Instant::now();
            while Instant::now() < deadline {
                let now = Instant::now();
                if now >= next_inv {
                    let started = Instant::now();
                    let r = send_inventory(&mut a, &args).await;
                    let deferred = matches!(&r, Err(e) if e.to_string().contains("HTTP 429"));
                    if deferred {
                        // Server backpressure: retry after its Retry-After (30 s),
                        // spread by agent index so retries do not arrive together.
                        a.generation -= 1;
                        stats.lock().await.inventory_deferred += 1;
                        next_inv = Instant::now()
                            + Duration::from_secs(30)
                            + Duration::from_millis((a.index as u64 * 7919) % 10_000);
                    } else {
                        if r.is_ok() && a.generation == 1 {
                            stats
                                .lock()
                                .await
                                .first_report_secs
                                .push(run_started.elapsed().as_secs_f64());
                        }
                        record(&stats, |s| &mut s.inventory, started, r).await;
                        next_inv = Instant::now() + Duration::from_secs(args.inventory_secs);
                    }
                }
                if now >= next_hb {
                    let started = Instant::now();
                    let r = send_heartbeat(&a).await;
                    record(&stats, |s| &mut s.heartbeat, started, r).await;
                    if args.metrics_secs > 0 && now >= next_metrics {
                        next_metrics = started + Duration::from_secs(args.metrics_secs);
                        let started = Instant::now();
                        let r = send_metrics(&a, args.metrics_secs).await;
                        record(&stats, |s| &mut s.metrics, started, r).await;
                    }
                    next_hb = Instant::now() + Duration::from_secs(args.heartbeat_secs);
                }
                let wake = next_hb.min(next_inv).min(deadline);
                tokio::time::sleep_until(wake.into()).await;
            }
        }));
    }
    for r in runs {
        let _ = r.await;
    }
    let elapsed = run_started.elapsed().as_secs_f64().max(1.0);

    let mut st = stats.lock().await;
    let summary = Summary {
        agents: n,
        duration_secs: args.duration_secs,
        heartbeat_secs: args.heartbeat_secs,
        inventory_secs: args.inventory_secs,
        metrics_secs: args.metrics_secs,
        packages: args.packages,
        heartbeats_per_sec: round1(st.heartbeat.ok_ms.len() as f64 / elapsed),
        inventories_per_sec: round1(st.inventory.ok_ms.len() as f64 / elapsed),
        inventory_deferred: st.inventory_deferred,
        first_reports_stored: st.first_report_secs.len(),
        first_report_p50_secs: {
            st.first_report_secs.sort_by(f64::total_cmp);
            round1(
                st.first_report_secs
                    .get(st.first_report_secs.len() / 2)
                    .copied()
                    .unwrap_or(0.0),
            )
        },
        first_report_all_secs: (st.first_report_secs.len() == n)
            .then(|| round1(st.first_report_secs.last().copied().unwrap_or(0.0))),
        enroll: summarize(&mut st.enroll),
        heartbeat: summarize(&mut st.heartbeat),
        inventory: summarize(&mut st.inventory),
        metrics: summarize(&mut st.metrics),
    };
    let json = serde_json::to_string_pretty(&summary)?;
    println!("{json}");
    if let Some(p) = &args.out {
        std::fs::write(p, &json).with_context(|| format!("writing {}", p.display()))?;
    }
    if summary.heartbeat.errors + summary.inventory.errors + summary.metrics.errors > 0 {
        eprintln!("warning: some requests failed; see last_error");
    }
    Ok(())
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

async fn record(
    stats: &Mutex<Stats>,
    field: impl Fn(&mut Stats) -> &mut Samples,
    started: Instant,
    result: anyhow::Result<()>,
) {
    let elapsed = ms(started);
    let mut st = stats.lock().await;
    let s = field(&mut st);
    match result {
        Ok(()) => s.ok_ms.push(elapsed),
        Err(e) => {
            s.errors += 1;
            s.last_error = Some(format!("{e:#}"));
        }
    }
}

async fn enroll(
    http: &reqwest::Client,
    args: &Args,
    index: usize,
    template: Arc<Template>,
) -> anyhow::Result<Agent> {
    let hostname = format!("{}-{index:05}", args.prefix);
    let machine_id = format!("{:032x}", uuid::Uuid::new_v4().as_u128());
    let instance = Instance {
        boot_id: uuid::Uuid::new_v4(),
        machine_id: machine_id.clone(),
        vm_uuid: Some(uuid::Uuid::new_v4()),
        hostname: Some(hostname.clone()),
    };
    let (key_pem, csr_pem) = invoker_pki::generate_agent_key_and_csr(&hostname)?;
    let req = EnrollRequest {
        protocol_version: PROTOCOL_VERSION,
        token: args.token.clone(),
        csr_pem,
        hostname: hostname.clone(),
        machine_id: machine_id.clone(),
        agent_version: concat!("loadgen-", env!("CARGO_PKG_VERSION")).to_owned(),
        instance: Some(instance.clone()),
        previous: None,
    };
    let resp = http
        .post(format!(
            "{}{}",
            args.server.trim_end_matches('/'),
            paths::ENROLL
        ))
        .json(&req)
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let body: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        bail!("enroll HTTP {}: {body}", status.as_u16());
    }
    let e: EnrollResponse = resp.json().await?;
    let identity =
        reqwest::Identity::from_pem(format!("{}\n{}", e.certificate_pem, key_pem).as_bytes())?;
    let ca = reqwest::Certificate::from_pem(e.ca_certificate_pem.as_bytes())?;
    let http = reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only([ca])
        .identity(identity)
        .https_only(true)
        .timeout(Duration::from_secs(120))
        // Drop pooled connections before the server's idle timeout (30 s by
        // default) closes them, so a request never races a closing socket.
        .pool_idle_timeout(Duration::from_secs(20))
        .build()?;
    Ok(Agent {
        index,
        machine_id,
        instance,
        hostname,
        http,
        endpoint: e.agent_endpoint.trim_end_matches('/').to_owned(),
        packages: template.packages.clone(),
        generation: 0,
        template,
        checks: std::sync::Mutex::default(),
    })
}

/// Deterministic package set shaped like a small RHEL-family server.
fn synthetic_packages(n: usize) -> Vec<Package> {
    (0..n)
        .map(|i| Package {
            name: format!("pkg-{i:04}"),
            epoch: (i % 17 == 0).then_some(1),
            version: format!("{}.{}.{}", 1 + i % 5, i % 13, i % 7),
            release: format!("{}.el9", 1 + i % 9),
            arch: if i % 11 == 0 { "noarch" } else { "x86_64" }.into(),
            repository: Some(if i % 3 == 0 { "appstream" } else { "baseos" }.into()),
            installed_at: None,
            source_name: None,
            source_version: None,
            module: None,
        })
        .collect()
}

async fn post(a: &Agent, path: &str, body: Vec<u8>, gzip: bool) -> anyhow::Result<Vec<u8>> {
    let mut req = a
        .http
        .post(format!("{}{path}", a.endpoint))
        .header(headers::PROTOCOL, PROTOCOL_VERSION.to_string())
        .header(
            headers::TIMESTAMP,
            time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
        )
        .header(headers::INSTANCE, a.instance.to_header())
        .header(headers::NONCE, hex::encode(uuid::Uuid::new_v4().as_bytes()))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body);
    if gzip {
        req = req.header(reqwest::header::CONTENT_ENCODING, "gzip");
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        bail!("{path} HTTP {}: {body}", status.as_u16());
    }
    // Reading all of it lets the connection be used again.
    Ok(resp.bytes().await?.to_vec())
}

/// Every check works, except the first one on each fifth host.
fn check_report(a: &Agent) -> CheckReport {
    let plan = a.checks.lock().unwrap_or_else(|e| e.into_inner());
    let results = plan.checks.iter().enumerate().map(|(i, c)| {
        let ok = i > 0 || !a.index.is_multiple_of(5);
        CheckResult {
            id: c.id,
            ok,
            detail: (!ok).then(|| "simulated failure".to_owned()),
            expires_at: None,
        }
    });
    CheckReport {
        version: plan.version.clone(),
        run: time::OffsetDateTime::now_utc().unix_timestamp(),
        results: (!plan.checks.is_empty()).then(|| results.collect()),
        reads_logs: true,
    }
}

async fn send_heartbeat(a: &Agent) -> anyhow::Result<()> {
    let hb = Heartbeat {
        agent_version: concat!("loadgen-", env!("CARGO_PKG_VERSION")).to_owned(),
        uptime_secs: 1000,
        reboot_required: false,
        load_average: [0.1, 0.1, 0.1],
        health: AgentHealth::default(),
        running_job: None,
        checks: Some(check_report(a)),
    };
    let answer = post(a, paths::HEARTBEAT, serde_json::to_vec(&hb)?, false).await?;
    let answer: HeartbeatResponse = serde_json::from_slice(&answer)?;
    if let Some(plan) = answer.checks {
        *a.checks.lock().unwrap_or_else(|e| e.into_inner()) = plan;
    }
    Ok(())
}

/// Containers on every third host; the last one is stopped.
fn containers(index: usize) -> Vec<Container> {
    if !index.is_multiple_of(3) {
        return vec![];
    }
    ["web", "database", "worker", "old-worker"]
        .iter()
        .enumerate()
        .map(|(n, name)| Container {
            id: format!("{index:08x}{n:056x}"),
            name: format!("shop-{name}-1"),
            image: format!("registry.example/shop/{name}:1.4"),
            image_id: format!("sha256:{n:064x}"),
            state: if n < 3 {
                ContainerState::Running
            } else {
                ContainerState::Exited
            },
            health: None,
            project: Some("shop".into()),
            ports: vec![],
            created_at: 1_790_000_000,
        })
        .collect()
}

/// A sample shaped like that of a small server. The load differs from host
/// to host and moves over the hour.
async fn send_metrics(a: &Agent, period_secs: u64) -> anyhow::Result<()> {
    let at = time::OffsetDateTime::now_utc().unix_timestamp();
    let wave = ((at as f32 / 600.0) + a.index as f32).sin() * 8.0;
    let used = (10.0 + (a.index * 37 % 90) as f32 + wave).clamp(0.0, 100.0);
    const GIB: u64 = 1 << 30;
    let filesystem = |mount: &str, total: u64, percent: u64| FilesystemUsage {
        mount_point: mount.into(),
        filesystem: "xfs".into(),
        total_bytes: total,
        used_bytes: total / 100 * percent,
        available_bytes: total - total / 100 * percent,
        inodes_total: 1 << 20,
        inodes_used: 1 << 16,
    };
    let sample = MetricSample {
        at,
        period_secs: period_secs as u32,
        cpu: CpuUsage {
            used,
            user: used * 0.7,
            system: used * 0.3,
            iowait: 0.0,
            steal: 0.0,
            cores: vec![used; 4],
        },
        load_average: [used / 25.0; 3],
        memory: MemoryUsage {
            total_bytes: 4 * GIB,
            available_bytes: 4 * GIB / 100 * (100 - (a.index as u64 * 13) % 70),
            oom_kills: Some(0),
            ..Default::default()
        },
        pressure: None,
        disks: vec![DiskRate {
            name: "vda".into(),
            read_bytes: 200_000,
            written_bytes: (used * 30_000.0) as u64,
            reads: 5.0,
            writes: 20.0,
            busy: used / 4.0,
            latency_ms: Some(1.2),
            queue: 0.1,
        }],
        filesystems: vec![
            filesystem("/", 40 * GIB, 30 + (a.index as u64 * 7) % 65),
            filesystem("/boot", GIB, 35),
        ],
        interfaces: vec![InterfaceRate {
            name: "eth0".into(),
            up: true,
            physical: true,
            rx_bytes: (used * 5_000.0) as u64,
            tx_bytes: (used * 9_000.0) as u64,
            rx_packets: 100.0,
            tx_packets: 90.0,
            errors: 0.0,
            drops: 0.0,
            speed_mbps: Some(1000),
        }],
        tcp: Some(TcpUsage {
            established: 40,
            retransmitted: Some(0.1),
        }),
        processes: vec![ProcessUse {
            pid: 1200,
            name: "simulated".into(),
            cpu: used * 0.8,
            memory_bytes: GIB / 2,
        }],
        system: Some(SystemUsage {
            tasks: 180 + used as u32,
            tasks_max: 32_768,
            tasks_running: 1,
            processes: 120,
            context_switches: 900.0 + used * 40.0,
            interrupts: 400.0 + used * 15.0,
            open_files: 1_500 + used as u64 * 10,
            open_files_max: 400_000,
            boot_id: format!("{:08x}", a.index),
            booted_at: 1_790_000_000,
            users: Some(1),
            accounts_sha256: Some("0".repeat(64)),
            ..Default::default()
        }),
        containers: containers(a.index)
            .iter()
            .enumerate()
            .filter(|(_, c)| c.state == ContainerState::Running)
            .map(|(n, c)| ContainerUse {
                id: c.id.clone(),
                name: c.name.clone(),
                cpu: used / (n + 2) as f32,
                memory_bytes: (180 + 120 * n as u64 + (used * 2.0) as u64) << 20,
                memory_limit_bytes: (n == 0).then_some(GIB / 2),
            })
            .collect(),
    };
    let json = serde_json::to_vec(&MetricsReport {
        samples: vec![sample],
    })?;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&json)?;
    post(a, paths::METRICS, enc.finish()?, true).await?;
    Ok(())
}

async fn send_inventory(a: &mut Agent, args: &Args) -> anyhow::Result<()> {
    if a.generation > 0 {
        // Bump the release of a few packages, rotating through the set.
        let changes = ((a.packages.len() as f64) * args.change_ratio).ceil() as usize;
        let len = a.packages.len().max(1);
        for k in 0..changes {
            let i = (a.generation as usize * changes + k) % len;
            let p = &mut a.packages[i];
            match a.template.format {
                PackageFormat::Deb => p.version = format!("{}+lg{}", p.version, a.generation),
                _ => p.release = format!("{}.{}", p.release, a.generation),
            }
        }
    }
    a.generation += 1;
    let mut hasher = Sha256::new();
    for p in &a.packages {
        hasher.update(p.name.as_bytes());
        hasher.update(p.version.as_bytes());
        hasher.update(p.release.as_bytes());
    }
    let report = InventoryReport {
        collected_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        facts: HostFacts {
            hostname: a.hostname.clone(),
            fqdn: None,
            machine_id: a.machine_id.clone(),
            os: OsInfo {
                id: a.template.os_id.clone(),
                version_id: a.template.os_version.clone(),
                name: a.template.os_id.clone(),
                pretty_name: format!("{} {}", a.template.os_id, a.template.os_version),
                ..Default::default()
            },
            kernel_version: match a.template.format {
                PackageFormat::Deb => "6.8.0-45-generic".into(),
                _ => "5.14.0-427.13.1.el9_4.x86_64".into(),
            },
            architecture: "x86_64".into(),
            cpu: CpuInfo {
                model: "loadgen".into(),
                logical_cores: 2,
            },
            memory_total_bytes: 4 << 30,
            memory_available_bytes: 2 << 30,
            disks: vec![],
            ip_addresses: vec![format!(
                "10.{}.{}.{}",
                200 + a.index / 65536 % 50,
                a.index / 256 % 256,
                a.index % 256
            )],
            package_manager: Some(match a.template.format {
                PackageFormat::Deb => PackageManager::Apt,
                _ => PackageManager::Dnf,
            }),
            reboot_required: false,
            uptime_secs: 1000,
            identity: Some(HostIdentity {
                boot_id: Some(a.instance.boot_id),
                vm_uuid: a.instance.vm_uuid,
                hypervisor: Some("kvm".into()),
                static_hostname: Some(a.hostname.clone()),
                mac_addresses: vec![],
            }),
        },
        format: a.template.format,
        packages: a.packages.clone(),
        repositories: vec![
            Repository {
                id: "baseos".into(),
                name: "BaseOS".into(),
                enabled: true,
                url: None,
            },
            Repository {
                id: "appstream".into(),
                name: "AppStream".into(),
                enabled: true,
                url: None,
            },
        ],
        inventory_hash: hex::encode(hasher.finalize()),
        services: None,
        docker: Some(containers(a.index))
            .filter(|c| !c.is_empty())
            .map(|containers| DockerReport {
                version: "29.1.3".into(),
                containers,
                ..Default::default()
            }),
        scanner: None,
        restarts_services: false,
        checks_health: false,
        runs_steps: false,
        repairs_host: false,
        updates: vec![],
        update_status: None,
    };
    let json = serde_json::to_vec(&report)?;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&json)?;
    post(a, paths::INVENTORY, enc.finish()?, true).await?;
    Ok(())
}
