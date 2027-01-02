use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use invoker_config::{AppConfig, SecretsConfig};
use invoker_cve_intelligence::Provider;
use invoker_cve_intelligence::fetch::Fetcher;
use invoker_database::repo::server_keys;
use invoker_secrets::SecretBox;
use invoker_secrets::source::{self, KeySource};
use invoker_worker::sync::{NvdOptions, OsvOptions};
use invoker_worker::{
    Feed, Syncer, alerting, assess, benchmarks, compliance, forecast, health, notify,
    patch_schedules, patching, reports, resources, retention, sync,
};

#[derive(Parser)]
#[command(
    name = "invoker-worker",
    version,
    about = "Invoker Patch background worker: CVE intelligence sync, vulnerability assessment and patch rollout"
)]
struct Cli {
    /// Optional TOML configuration file. Environment variables (INVOKER_*) override it.
    #[arg(long, short, env = "INVOKER_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run scheduled synchronisation (default).
    Run,
    /// Synchronise one provider now and exit (`cisa_kev`, `first_epss`, `nvd`, `osv_debian`, `osv_ubuntu`,
    /// `osv_redhat`, `osv_rocky`, `osv_almalinux`, `oracle_elsa`).
    Sync { provider: String },
    /// Assess every host that is due (or all hosts with `--all`) now and exit.
    Assess {
        #[arg(long)]
        all: bool,
    },
    /// Validate configuration and exit.
    CheckConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = AppConfig::load(cli.config.as_deref()).context("loading configuration")?;
    invoker_observability::init_tracing(&cfg.log)?;
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let command = cli.command.unwrap_or(Command::Run);
    if let Command::CheckConfig = command {
        println!("configuration OK");
        return Ok(());
    }
    let metrics = invoker_observability::init_metrics()?;
    let pool = invoker_database::connect(&cfg.database)
        .await
        .context("connecting to database")?;
    if cfg.database.run_migrations {
        invoker_database::migrate(&pool)
            .await
            .context("running migrations")?;
    } else if let Command::Run = command {
        invoker_database::wait_for_migrations(&pool, Duration::from_secs(2))
            .await
            .context("waiting for migrations")?;
    } else if invoker_database::pending_migrations(&pool).await? > 0 {
        bail!("the database is not up to date; start the API server or run `invoker-api migrate`");
    }
    invoker_database::check_tenants(&pool)
        .await
        .context("checking the separation of customers")?;
    // Notification, integration and proxy credentials are sealed with the
    // master key. A command that runs once needs it only for the proxy.
    let secrets =
        if matches!(command, Command::Run) || invoker_worker::proxy::needs_key(&pool).await? {
            let (secrets, source) = load_secrets(&pool, &cfg.secrets).await?;
            tracing::info!(%source, key_id = secrets.key_id(), "secrets master key loaded");
            secrets
        } else {
            SecretBox::disabled()
        };
    let secrets = std::sync::Arc::new(secrets);
    invoker_worker::proxy::refresh(&pool, &secrets)
        .await
        .context("reading the outbound proxy")?;
    let intel = &cfg.intel;
    let fetcher = Fetcher::new(
        Duration::from_secs(intel.http_timeout_secs),
        intel.max_download_bytes,
        intel.max_attempts,
    )?;
    let syncer = Syncer {
        pool: pool.clone(),
        fetcher,
        max_bytes: intel.max_download_bytes,
        lease_secs: i64::try_from(intel.http_timeout_secs * u64::from(intel.max_attempts))
            .unwrap_or(i64::MAX / 2)
            + 1800,
        nvd: NvdOptions {
            api_key: intel.nvd.api_key.clone(),
            page_size: intel.nvd.page_size,
            request_interval: intel.nvd.request_interval(),
            max_pages_per_run: intel.nvd.max_pages_per_run,
        },
        osv: OsvOptions {
            max_archive_bytes: intel.osv.max_archive_bytes,
            max_incremental_records: intel.osv.max_incremental_records,
            ..OsvOptions::default()
        },
    };
    let feeds = Feed::from_config(intel);
    syncer.register(&feeds).await?;

    match command {
        Command::Sync { provider } => {
            let provider: Provider = provider.parse().map_err(anyhow::Error::msg)?;
            let Some(feed) = feeds.iter().find(|f| f.provider == provider) else {
                bail!("provider {provider} is not configured");
            };
            let outcome = syncer.run_now(feed).await?;
            println!(
                "{provider}: {} records, version {}, {}",
                outcome
                    .records
                    .map_or_else(|| "unchanged".to_owned(), |n| n.to_string()),
                outcome.data_version.as_deref().unwrap_or("unchanged"),
                outcome.detail
            );
            Ok(())
        }
        Command::Assess { all } => {
            if all {
                invoker_database::repo::vulns::request_all(&pool).await?;
            }
            let sla = invoker_database::repo::vulns::sla_from(&cfg.risk.sla);
            let hosts = assess::drain(&pool, &sla).await?;
            let scores = invoker_database::repo::vulns::rescore_all(&pool, &sla).await?;
            println!(
                "assessed {hosts} host(s); risk scored {} finding(s), {} changed",
                scores.scored, scores.changed
            );
            Ok(())
        }
        Command::Run => {
            invoker_database::repo::time_settings::apply(&pool)
                .await
                .context("reading the time settings")?;
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let listener = tokio::net::TcpListener::bind(intel.worker_bind)
                .await
                .with_context(|| format!("binding {}", intel.worker_bind))?;
            tracing::info!(bind = %intel.worker_bind, version = env!("CARGO_PKG_VERSION"), "invoker-worker started");
            let mut health_stop = stop_rx.clone();
            let health = tokio::spawn(
                axum::serve(
                    listener,
                    health::router(
                        pool.clone(),
                        Some(metrics),
                        cfg.server.metrics_token.clone(),
                        cfg.notifications.enabled,
                    ),
                )
                .with_graceful_shutdown(async move {
                    let _ = health_stop.changed().await;
                })
                .into_future(),
            );
            let scheduler = tokio::spawn(sync::run_scheduler(syncer, feeds, stop_rx.clone()));
            let assessor = tokio::spawn(assess::run_loop(
                pool.clone(),
                invoker_database::repo::vulns::sla_from(&cfg.risk.sla),
                stop_rx.clone(),
            ));
            let exceptions = tokio::spawn(invoker_worker::exceptions::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let restarts = tokio::spawn(invoker_worker::restarts::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let runbooks = tokio::spawn(invoker_worker::runbooks::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let rollout = tokio::spawn(patching::run_loop(pool.clone(), stop_rx.clone()));
            let scans = tokio::spawn(benchmarks::run_loop(pool.clone(), stop_rx.clone()));
            let planner = tokio::spawn(patch_schedules::run_loop(
                pool.clone(),
                time::Duration::minutes(cfg.patching.dry_run_deadline_minutes.into()),
                stop_rx.clone(),
            ));
            let notifier = if cfg.notifications.enabled {
                let n = notify::Notifier::new(
                    pool.clone(),
                    cfg.notifications.clone(),
                    secrets.clone(),
                )?
                .private_destinations(cfg.customers.private_destinations);
                Some(tokio::spawn(notify::run_loop(n, stop_rx.clone())))
            } else {
                None
            };
            let mailer = if cfg.notifications.enabled {
                let m = reports::Mailer::new(
                    pool.clone(),
                    &cfg.notifications,
                    cfg.intel.stale_after_intervals,
                    secrets.clone(),
                )?
                .private_destinations(cfg.customers.private_destinations);
                Some(tokio::spawn(reports::run_loop(m, stop_rx.clone())))
            } else {
                None
            };
            let watchdog = invoker_worker::watchdog::Watchdog::new(
                &cfg.notifications.watchdog_url,
                cfg.notifications.enabled,
            )?
            .map(|w| {
                tokio::spawn(invoker_worker::watchdog::run_loop(
                    w,
                    pool.clone(),
                    stop_rx.clone(),
                ))
            });
            let scanner = tokio::spawn(alerting::run_loop(
                pool.clone(),
                cfg.notifications.epss_alert_threshold,
                cfg.notifications.ignored_services.clone(),
                stop_rx.clone(),
            ));
            let resources = tokio::spawn(resources::run_loop(
                pool.clone(),
                std::sync::Arc::new(cfg.clone()),
                stop_rx.clone(),
            ));
            let forecasts = tokio::spawn(forecast::run_loop(
                pool.clone(),
                cfg.agent.metrics_stale_secs(),
                stop_rx.clone(),
            ));
            let snapshots = tokio::spawn(compliance::run_loop(pool.clone(), stop_rx.clone()));
            let evidence = tokio::spawn(invoker_worker::frameworks::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let forwarder = tokio::spawn(invoker_worker::audit_forward::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let clock = tokio::spawn(invoker_worker::clock::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let proxy = tokio::spawn(invoker_worker::proxy::run_loop(
                pool.clone(),
                secrets.clone(),
                stop_rx.clone(),
            ));
            let assistant = tokio::spawn(invoker_worker::ai::run_loop(
                invoker_worker::ai::Assistant {
                    pool: pool.clone(),
                    secrets: secrets.clone(),
                    limits: invoker_worker::ai::Limits {
                        offline_after_secs: cfg.agent.silent_secs(),
                        metrics_stale_secs: cfg.agent.metrics_stale_secs(),
                    },
                    private_destinations: cfg.customers.private_destinations,
                },
                stop_rx.clone(),
            ));
            let incidents = tokio::spawn(invoker_worker::incidents::run_loop(
                pool.clone(),
                stop_rx.clone(),
            ));
            let external = tokio::spawn(invoker_worker::external::run_loop(
                pool.clone(),
                cfg.customers.private_destinations,
                stop_rx.clone(),
            ));
            let network = tokio::spawn(invoker_worker::network::run_loop(
                pool.clone(),
                secrets.clone(),
                cfg.customers.private_destinations,
                stop_rx.clone(),
            ));
            let integrations = tokio::spawn(invoker_worker::integrations::run_loop(
                pool.clone(),
                secrets,
                cfg.customers.private_destinations,
                stop_rx.clone(),
            ));
            let gauges = tokio::spawn(invoker_worker::fleet_metrics::run_loop(
                pool.clone(),
                invoker_worker::fleet_metrics::Settings {
                    offline_after_secs: cfg.agent.silent_secs(),
                    stale_after_intervals: cfg.intel.stale_after_intervals,
                },
                stop_rx.clone(),
            ));
            let updates = tokio::spawn(invoker_worker::updates::run_loop(
                pool.clone(),
                cfg.updates.clone(),
                stop_rx.clone(),
            ));
            let retention = tokio::spawn(retention::run_loop(
                pool.clone(),
                cfg.retention.clone(),
                stop_rx,
            ));
            shutdown_signal().await;
            let _ = stop_tx.send(true);
            let _ = scheduler.await;
            let _ = assessor.await;
            let _ = exceptions.await;
            let _ = restarts.await;
            let _ = runbooks.await;
            let _ = rollout.await;
            let _ = planner.await;
            let _ = scans.await;
            let _ = scanner.await;
            let _ = resources.await;
            let _ = forecasts.await;
            let _ = snapshots.await;
            let _ = evidence.await;
            let _ = gauges.await;
            let _ = external.await;
            let _ = network.await;
            let _ = incidents.await;
            let _ = integrations.await;
            let _ = assistant.await;
            let _ = clock.await;
            let _ = proxy.await;
            let _ = forwarder.await;
            if let Some(n) = notifier {
                let _ = n.await;
            }
            if let Some(w) = watchdog {
                let _ = w.await;
            }
            if let Some(m) = mailer {
                let _ = m.await;
            }
            let _ = updates.await;
            let _ = retention.await;
            health.await??;
            pool.close().await;
            tracing::info!("shutdown complete");
            Ok(())
        }
        Command::CheckConfig => unreachable!(),
    }
}

/// The master key, which must be the one that the API server recorded. The
/// worker never decides which one is right, and never creates one.
async fn load_secrets(
    pool: &sqlx::PgPool,
    cfg: &SecretsConfig,
) -> anyhow::Result<(SecretBox, KeySource)> {
    let mut known = None;
    // The API may be starting for the first time, or for the first time since
    // the upgrade that began to record keys, which leaves an empty entry.
    for tries in 0..30 {
        known = server_keys::recorded(pool, server_keys::SECRETS)
            .await?
            .filter(|k| !k.is_empty());
        if known.is_some() || source::is_off(cfg) {
            break;
        }
        if tries == 0 {
            tracing::info!("waiting for the API server to record its secrets master key");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if source::would_create(cfg) {
        bail!("the secrets master key is missing; copy it from the API server or the backup");
    }
    let (secrets, from) = source::load(cfg)
        .await
        .context("loading the secrets master key")?;
    match (known, secrets.key_id()) {
        (None, None) => {}
        (None, Some(_)) => {
            bail!("no API server has recorded its secrets master key yet; start it first")
        }
        // A key that the server just changed: both are given for a while.
        (Some(k), Some(id)) if k == id || secrets.has_key(&k) => {}
        (Some(_), _) => bail!(
            "the secrets master key is not the one of this database; use the one of the API server"
        ),
    }
    Ok((secrets, from))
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
    tracing::info!("shutdown signal received");
}
