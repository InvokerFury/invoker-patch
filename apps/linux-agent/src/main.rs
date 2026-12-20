//! Invoker Patch Linux agent.
//!
//! Outbound-only: it enrolls once over HTTPS, then reports heartbeats and
//! package inventory over mutual TLS. It never accepts inbound connections
//! and never runs commands received from the network (ADR-0004).

mod client;
mod collect;
mod config;
mod daemon;
mod enroll;
mod exec;
mod state;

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
        /// Replace an existing enrollment on this host.
        #[arg(long)]
        force: bool,
    },
    /// Run the agent (heartbeats, inventory, certificate renewal).
    Run,
    /// Collect and print the inventory report as JSON without sending it.
    Collect,
    /// Show enrollment state.
    Status,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // A single-threaded runtime keeps the footprint small on managed hosts.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let cfg = config::AgentConfigFile::load(&cli.config)?;
        match cli.command {
            Command::Collect => {
                let report = collect::inventory_report(cfg.command_timeout()).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
            Command::Status => {
                let st = state::State::load(&cfg.state_dir).context("agent is not enrolled")?;
                println!("agent id:       {}", st.identity.agent_id);
                println!("agent endpoint: {}", st.identity.agent_endpoint);
                println!("cert expires:   {}", st.cert_not_after()?);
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
            } => {
                enroll::enroll(
                    &cfg,
                    &server,
                    &token,
                    ca_fingerprint.as_deref(),
                    api_ca_file.as_deref(),
                    force,
                )
                .await
            }
            Command::Run => daemon::run(cfg).await,
        }
    })
}
