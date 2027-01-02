//! Invoker Patch Linux agent.
//!
//! Outbound-only: it enrolls once over HTTPS, then reports heartbeats and
//! package inventory over mutual TLS. It never accepts inbound connections.
//! The only work it takes from the server are signed, typed jobs (dry-run,
//! apply, refresh metadata, authorized reboot); there is no command or shell
//! operation (ADR-0004).

mod benchmark;
mod client;
mod collect;
mod config;
mod daemon;
mod enroll;
mod exec;
mod health;
mod jobs;
mod logs;
mod monitor;
mod patch;
mod restart;
mod runbook;
mod state;
mod update;

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "invoker-agent", version, about = "Invoker Patch Linux agent")]
struct Cli {
    /// Agent configuration file.
    #[arg(
        long,
        short,
        default_value = "/etc/invoker-agent/agent.toml",
        env = "INVOKER_AGENT_CONFIG"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll this host with an enrollment token.
    Enroll {
        /// Base URL of the Invoker Patch API, e.g. https://patch.example.com
        #[arg(long)]
        server: String,
        /// Enrollment token (ipe_...). Read from INVOKER_ENROLL_TOKEN if omitted.
        #[arg(long, env = "INVOKER_ENROLL_TOKEN", hide_env_values = true)]
        token: String,
        /// Expected SHA-256 fingerprint of the agent CA (shown when the token was created).
        #[arg(long)]
        ca_fingerprint: Option<String>,
        /// Extra CA certificate (PEM) to trust for the API, e.g. an internal CA.
        #[arg(long)]
        api_ca_file: Option<PathBuf>,
        /// Enroll again. The host keeps its history on the server, unless this
        /// machine is a clone: then it becomes a new host.
        #[arg(long)]
        force: bool,
        /// Always become a new host, also where this machine was one before.
        #[arg(long, requires = "force")]
        new_identity: bool,
    },
    /// Run the agent (heartbeats, inventory, certificate renewal).
    Run,
    /// Collect and print the inventory report as JSON without sending it.
    Collect,
    /// Show enrollment state.
    Status,
    /// Check the configuration file and exit.
    CheckConfig,
    /// Simulate updates on this host and print the plan as JSON. Changes no
    /// packages (APT and DNF may refresh their metadata caches).
    Plan {
        #[command(flatten)]
        select: Select,
    },
    /// Print the running services that still use replaced files, as JSON.
    /// Started by the agent service in a transient unit; reads /proc only.
    #[command(hide = true)]
    StaleServices {
        /// Write the result to this file instead of the standard output.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check this host against a CIS profile and write the result as JSON.
    /// Started by a signed job in a transient unit; changes nothing.
    #[command(hide = true)]
    BenchmarkScan {
        profile: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore the previous agent binary after a failed self-update. Run by
    /// `invoker-agent-rollback.service`; does nothing when no update is
    /// pending.
    #[command(hide = true)]
    Rollback,
    /// Run one signed job handed over by the agent service. Used by the
    /// `invoker-agent-exec@.service` unit; verifies the job again.
    #[command(hide = true)]
    ExecJob { id: uuid::Uuid },
    /// Apply updates on this host, but only if a fresh simulation matches the
    /// plan digest printed by `plan`. Same effect as running the package
    /// manager as root; intended for operators and CI tests.
    Apply {
        #[command(flatten)]
        select: Select,
        /// Digest of the reviewed plan.
        #[arg(long)]
        expected_plan: String,
        /// Allow the transaction to remove packages.
        #[arg(long)]
        allow_removals: bool,
    },
}

#[derive(clap::Args)]
struct Select {
    /// all, security, kernel, packages, install or remove (with --package),
    /// or advisories (with --advisory).
    #[arg(long, default_value = "security")]
    selection: String,
    #[arg(long = "package")]
    packages: Vec<String>,
    #[arg(long = "advisory")]
    advisories: Vec<String>,
}

impl Select {
    fn parse(self) -> anyhow::Result<invoker_agent_protocol::jobs::PackageSelection> {
        use invoker_agent_protocol::jobs::{AdvisoryId, PackageName, PackageSelection};
        let names = self
            .packages
            .into_iter()
            .map(PackageName::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(match self.selection.as_str() {
            "all" => PackageSelection::All,
            "security" => PackageSelection::SecurityOnly,
            "kernel" => PackageSelection::Kernel,
            "packages" => PackageSelection::Packages { names },
            "install" => PackageSelection::Install { names },
            "remove" => PackageSelection::Remove { names },
            "advisories" => PackageSelection::Advisories {
                ids: self
                    .advisories
                    .into_iter()
                    .map(AdvisoryId::try_from)
                    .collect::<Result<_, _>>()?,
            },
            other => anyhow::bail!("unknown selection {other:?}"),
        })
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // Needs neither configuration nor network.
    if let Command::StaleServices { out } = &cli.command {
        let found = collect::stale::scan(std::path::Path::new("/proc"))?;
        let json = serde_json::to_string(&found)?;
        match out {
            Some(path) => {
                std::fs::write(path, json).with_context(|| format!("writing {}", path.display()))?
            }
            None => println!("{json}"),
        }
        return Ok(());
    }
    if let Command::BenchmarkScan { profile, out } = &cli.command {
        return benchmark::scan_to_file(profile, out);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        // stdout carries JSON output (collect, plan, apply).
        .with_writer(std::io::stderr)
        .init();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // A single-threaded runtime keeps the footprint small on managed hosts.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let cfg = config::AgentConfigFile::load(&cli.config)?;
        exec::set_package_env(cfg.package_env()?);
        match cli.command {
            Command::CheckConfig => {
                cfg.server_proxy()?;
                for net in cfg.networks_for_packages() {
                    eprintln!(
                        "note: dnf and apt may not understand {net} in no_proxy; add the mirror's name or address"
                    );
                }
                println!("configuration OK");
                Ok(())
            }
            Command::Collect => {
                let report = collect::inventory_report(cfg.command_timeout()).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
            Command::Status => {
                let st = state::State::load(&cfg.state_dir).context("agent is not enrolled")?;
                println!("agent id:       {}", st.identity.agent_id);
                println!("agent endpoint: {}", st.identity.agent_endpoint);
                if let Some(p) = cfg.server_proxy()?.and_then(|p| p.address()) {
                    println!("proxy:          {p}");
                }
                println!("cert expires:   {}", st.cert_not_after()?);
                println!(
                    "cert SHA-256:   {}",
                    invoker_pki::pem_fingerprint(&st.cert_pem)?
                );
                let me = collect::system::identity();
                let id = |v: Option<uuid::Uuid>| v.map_or("not available".into(), |v| v.to_string());
                println!("hostname:       {}", collect::system::hostname());
                println!(
                    "machine id:     {}",
                    collect::system::machine_id().unwrap_or_else(|_| "not available".into())
                );
                println!("vm uuid:        {}", id(me.vm_uuid));
                println!("boot id:        {}", id(me.boot_id));
                println!(
                    "runs on:        {}",
                    me.hypervisor.as_deref().unwrap_or("unknown")
                );
                println!(
                    "heartbeat:      {}s",
                    st.identity.config.heartbeat_interval_secs
                );
                println!(
                    "inventory:      {}s",
                    st.identity.config.inventory_interval_secs
                );
                println!("spooled report: {}", state::spool::exists(&st.spool_path()));
                Ok(())
            }
            Command::Enroll {
                server,
                token,
                ca_fingerprint,
                api_ca_file,
                force,
                new_identity,
            } => {
                enroll::enroll(
                    &cfg,
                    &server,
                    &token,
                    ca_fingerprint.as_deref(),
                    api_ca_file.as_deref(),
                    force,
                    new_identity,
                )
                .await
            }
            Command::Run => daemon::run(cfg).await,
            Command::StaleServices { .. } | Command::BenchmarkScan { .. } => {
                unreachable!("handled before the runtime starts")
            }
            Command::ExecJob { id } => {
                let st = state::State::load(&cfg.state_dir).context("agent is not enrolled")?;
                jobs::exec_unit(
                    &cfg,
                    &st.dir,
                    id,
                    st.identity.config.job_signing_key.as_deref(),
                    st.identity.agent_id,
                    cfg.command_timeout(),
                )
                .await
            }
            Command::Rollback => {
                if update::rollback(&cfg, client::now_unix())? {
                    jobs::restart_agent_after_rollback().await?;
                }
                Ok(())
            }
            Command::Plan { select } => {
                let op = invoker_agent_protocol::jobs::Operation::DryRun {
                    selection: select.parse()?,
                };
                print_outcome(jobs::execute(&op, cfg.command_timeout()).await)
            }
            Command::Apply {
                select,
                expected_plan,
                allow_removals,
            } => {
                let op = invoker_agent_protocol::jobs::Operation::Apply {
                    selection: select.parse()?,
                    expected_plan,
                    allow_removals,
                    health_checks: vec![],
                };
                print_outcome(jobs::execute(&op, cfg.command_timeout()).await)
            }
        }
    })
}

fn print_outcome(o: patch::Outcome) -> anyhow::Result<()> {
    let ok = o.outcome == Some(invoker_agent_protocol::jobs::JobOutcome::Succeeded);
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "outcome": o.outcome,
            "exit_code": o.exit_code,
            "plan": o.plan,
            "transaction": o.transaction,
            "error": o.error,
        }))?
    );
    if ok {
        Ok(())
    } else {
        anyhow::bail!("operation did not succeed")
    }
}
