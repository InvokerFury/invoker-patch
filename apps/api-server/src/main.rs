use std::io::BufRead;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use invoker_config::AppConfig;
use invoker_database::repo::server_keys;
use invoker_database::scope;

#[derive(Parser)]
#[command(name = "invoker-api", version, about = "Invoker Patch API server")]
struct Cli {
    /// Optional TOML configuration file. Environment variables (INVOKER_*) override it.
    #[arg(long, short, env = "INVOKER_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP server (default).
    Serve,
    /// Apply pending database migrations and exit.
    Migrate,
    /// Validate configuration and exit.
    CheckConfig,
    /// Create an administrator account. The password is read from stdin.
    CreateAdmin {
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: Option<String>,
        /// Name of the customer the administrator is for; the operator of the
        /// installation when omitted.
        #[arg(long)]
        customer: Option<String>,
    },
    /// Turn two-factor login off for a user who lost the authenticator app
    /// and the recovery codes. Signs the user out everywhere.
    ResetTwoFactor {
        #[arg(long)]
        username: String,
    },
    /// Print the OpenAPI document as JSON.
    Openapi,
    /// Print a new random secrets master key (for INVOKER_SECRETS__MASTER_KEY).
    GenerateKey,
    /// Re-encrypt stored credentials with the current master key. Run after
    /// moving the old key to INVOKER_SECRETS__PREVIOUS_KEYS.
    RotateSecrets,
    /// After a key was lost for good: let the next start of the API record the
    /// one that it has, or a new one. After `agent-ca` all hosts must enroll
    /// again, after `secrets` stored credentials must be entered again.
    AcceptNewKeys { key: LostKey },
    /// Offline signing of agent releases (run where the release key lives).
    #[command(subcommand)]
    AgentRelease(ReleaseCommand),
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum LostKey {
    /// `agent.pki_dir`
    AgentCa,
    /// The secrets master key
    Secrets,
}

#[derive(Subcommand)]
enum ReleaseCommand {
    /// Create a release key file (mode 0600) and print its public key for
    /// `agent.release_keys` (server) and `release_keys` (agent.toml).
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign an agent binary and write the upload body for
    /// `POST /api/v1/agent-releases`.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        binary: PathBuf,
        /// MAJOR.MINOR.PATCH; must be what `<binary> --version` prints.
        #[arg(long)]
        version: String,
        /// Read from the binary when omitted; a value that does not match the
        /// binary is refused.
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let command = cli.command.unwrap_or(Command::Serve);
    if let Command::Openapi = command {
        println!("{}", invoker_api::openapi::document_json()?);
        return Ok(());
    }
    if let Command::GenerateKey = command {
        println!(
            "{}",
            invoker_secrets::SecretBox::generate_key().map_err(anyhow::Error::msg)?
        );
        return Ok(());
    }
    if let Command::AgentRelease(rc) = command {
        return agent_release(rc);
    }
    let cfg = AppConfig::load(cli.config.as_deref()).context("loading configuration")?;
    invoker_observability::init_tracing(&cfg.log)?;

    match command {
        Command::CheckConfig => {
            println!("configuration OK");
            Ok(())
        }
        Command::Migrate => {
            let pool = invoker_database::connect(&cfg.database).await?;
            invoker_database::migrate(&pool).await?;
            tracing::info!("migrations applied");
            Ok(())
        }
        Command::CreateAdmin {
            username,
            email,
            customer,
        } => {
            let password = read_password()?;
            let pool = invoker_database::connect(&cfg.database).await?;
            invoker_database::migrate(&pool).await?;
            invoker_database::check_tenants(&pool).await?;
            let email = email.as_deref();
            let id = match customer {
                Some(c) => {
                    invoker_api::bootstrap::create_admin_of(
                        &pool, &cfg, &c, &username, email, &password,
                    )
                    .await?
                }
                None => {
                    invoker_api::bootstrap::create_admin(&pool, &cfg, &username, email, &password)
                        .await?
                }
            };
            println!("created administrator {username} ({id})");
            Ok(())
        }
        Command::ResetTwoFactor { username } => {
            let pool = invoker_database::connect(&cfg.database).await?;
            invoker_api::bootstrap::reset_two_factor(&pool, &username).await?;
            println!("two-factor login of {username} is off");
            Ok(())
        }
        Command::RotateSecrets => {
            let (secrets, source) = invoker_secrets::source::load(&cfg.secrets)
                .await
                .context("loading the secrets master key")?;
            tracing::info!(%source, "secrets master key loaded");
            let Some(key_id) = secrets.key_id().map(str::to_owned) else {
                bail!("no secrets master key is configured");
            };
            let pool = invoker_database::connect(&cfg.database).await?;
            let rotated = invoker_api::bootstrap::rotate_secrets(&pool, &secrets, &key_id).await?;
            println!("re-encrypted {rotated} credential(s) with key {key_id}");
            Ok(())
        }
        Command::AcceptNewKeys { key } => {
            let pool = invoker_database::connect(&cfg.database).await?;
            let kind = match key {
                LostKey::AgentCa => server_keys::AGENT_CA,
                LostKey::Secrets => server_keys::SECRETS,
            };
            invoker_api::bootstrap::accept_new_key(&pool, kind).await?;
            println!("The next start of the API records the key of that server.");
            Ok(())
        }
        Command::Serve => serve(cfg).await,
        Command::Openapi | Command::GenerateKey | Command::AgentRelease(_) => unreachable!(),
    }
}

fn agent_release(cmd: ReleaseCommand) -> anyhow::Result<()> {
    use invoker_api::release_cli;
    match cmd {
        ReleaseCommand::Keygen { out } => {
            let public = release_cli::keygen(&out)?;
            println!("{public}");
            eprintln!(
                "Private key written to {}. Keep it offline; add the public key above to \
                 agent.release_keys on the server and release_keys in each agent.toml.",
                out.display()
            );
            Ok(())
        }
        ReleaseCommand::Sign {
            key,
            binary,
            version,
            target,
            out,
        } => {
            let key = release_cli::load_key(&key)?;
            let bytes =
                std::fs::read(&binary).with_context(|| format!("reading {}", binary.display()))?;
            let built_for = release_cli::binary_target(&bytes)
                .with_context(|| format!("checking {}", binary.display()))?;
            if let Some(t) = target.filter(|t| t != built_for) {
                bail!("{} is built for {built_for}, not {t}", binary.display());
            }
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let body = release_cli::sign(&key, &bytes, &version, built_for, now)?;
            std::fs::write(&out, serde_json::to_vec(&body)?)
                .with_context(|| format!("writing {}", out.display()))?;
            eprintln!(
                "Signed {version} for {built_for} ({} bytes, sha256 {}). Upload {} to POST /api/v1/agent-releases.",
                bytes.len(),
                body["release"]["manifest"]["sha256"]
                    .as_str()
                    .unwrap_or_default(),
                out.display()
            );
            Ok(())
        }
    }
}

fn read_password() -> anyhow::Result<String> {
    eprintln!("Enter the administrator password on stdin (it is not echoed to logs):");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\r', '\n']).to_owned();
    if pw.is_empty() {
        bail!("empty password");
    }
    Ok(pw)
}

async fn serve(cfg: AppConfig) -> anyhow::Result<()> {
    let metrics = invoker_observability::init_metrics()?;
    let pool = invoker_database::connect_scoped(&cfg.database)
        .await
        .context("connecting to database")?;
    scope::platform(async {
        if cfg.database.run_migrations {
            invoker_database::migrate(&pool)
                .await
                .context("running migrations")?;
        }
        invoker_database::check_tenants(&pool)
            .await
            .context("checking the separation of customers")
    })
    .await?;
    let bind = cfg.server.bind;
    let agent_cfg = cfg.agent.clone();
    let (secrets, source) = invoker_api::bootstrap::load_secrets(&pool, &cfg.secrets).await?;
    if cfg.auth.require_two_factor && !secrets.is_enabled() {
        bail!("auth.require_two_factor needs a secrets master key (secrets.key_file)");
    }
    if secrets.is_enabled() {
        tracing::info!(%source, key_id = secrets.key_id(), "secrets master key loaded");
    } else {
        tracing::warn!(
            "no secrets master key (secrets.key_file is empty): notification credentials cannot be saved"
        );
    }
    let oidc = invoker_api::oidc::Provider::new(&cfg.oidc, cfg.oidc_redirect_url())
        .context("setting up single sign-on")?;
    if let Some(p) = &oidc {
        if !secrets.is_enabled() {
            bail!("single sign-on (oidc) needs a secrets master key (secrets.key_file)");
        }
        tracing::info!(issuer = p.config().issuer, "single sign-on enabled");
    }
    let mut state = invoker_api::AppState::new(pool.clone(), cfg, Some(metrics))
        .with_secrets(secrets)
        .with_oidc(oidc);
    if agent_cfg.enabled {
        let ca = invoker_api::bootstrap::load_agent_ca(&pool, &agent_cfg.pki_dir).await?;
        tracing::info!(fingerprint = %ca.fingerprint(), "agent CA loaded");
        state = state.with_agents(invoker_api::state::AgentRuntime::new(ca));
    }
    invoker_api::maintenance::spawn(state.clone());

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let agent_task = if agent_cfg.enabled {
        let listener = tokio::net::TcpListener::bind(agent_cfg.bind)
            .await
            .with_context(|| format!("binding agent listener {}", agent_cfg.bind))?;
        tracing::info!(bind = %agent_cfg.bind, "agent mTLS listener started");
        Some(tokio::spawn(invoker_api::agent_channel::serve(
            listener,
            state.clone(),
            stop_rx.clone(),
        )))
    } else {
        None
    };

    let events_cfg = &state.cfg.security_events;
    let syslog =
        invoker_api::syslog::bind(events_cfg.syslog_udp_bind, events_cfg.syslog_tcp_bind).await?;
    let syslog_task = syslog.map(|l| {
        tracing::info!(udp = ?events_cfg.syslog_udp_bind, tcp = ?events_cfg.syslog_tcp_bind, "syslog listener started");
        tokio::spawn(invoker_api::syslog::serve(l, state.clone(), stop_rx.clone()))
    });
    let live = tokio::spawn(state.live.clone().run(pool.clone(), stop_rx.clone()));
    let app = invoker_api::router(state);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, version = env!("CARGO_PKG_VERSION"), "invoker-api listening");
    let mut api_stop = stop_rx.clone();
    let api = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = api_stop.changed().await;
    });
    let api_task = tokio::spawn(async move { api.await });
    shutdown_signal().await;
    let _ = stop_tx.send(true);
    // Ends the open event streams, which the API server waits for.
    live.await?;
    api_task.await??;
    if let Some(t) = agent_task {
        t.await??;
    }
    if let Some(t) = syslog_task {
        t.await?;
    }
    pool.close().await;
    tracing::info!("shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutdown signal received, draining connections");
}
