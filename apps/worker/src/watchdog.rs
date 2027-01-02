//! Tells a service outside this server that alerts are found and sent.
//!
//! Invoker cannot send an alert about alerts that it cannot send. So the
//! worker calls `notifications.watchdog_url` while all is well, and the
//! service there raises the alarm when the calls stop: because the worker,
//! the database or the whole server is down, or because [`blocked`] says so.

use std::time::Duration;

use invoker_database::repo::alert_trace::blocked;
use sqlx::PgPool;
use tokio::sync::watch;

const TICK: Duration = Duration::from_secs(60);

pub struct Watchdog {
    http: reqwest::Client,
    url: String,
    delivers: bool,
}

impl Watchdog {
    /// `None` when no address is set. `delivers` is `notifications.enabled`.
    pub fn new(url: &str, delivers: bool) -> anyhow::Result<Option<Self>> {
        if url.is_empty() {
            return Ok(None);
        }
        let http = reqwest::Client::builder()
            .user_agent(concat!("invoker-patch/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .proxy(invoker_egress::proxy())
            .pool_max_idle_per_host(0)
            .tls_backend_rustls()
            .build()?;
        Ok(Some(Self {
            http,
            url: url.to_owned(),
            delivers,
        }))
    }

    /// Call the address, unless alerts do not get out. Returns whether it
    /// was called.
    pub async fn tick(&self, pool: &PgPool) -> anyhow::Result<bool> {
        if let Some(why) = blocked(pool, self.delivers).await? {
            tracing::error!(%why, "alerts are not delivered; the watchdog is not called");
            return Ok(false);
        }
        // The address often contains a key, so errors leave it out.
        self.http
            .get(&self.url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(reqwest::Error::without_url)?;
        Ok(true)
    }
}

pub async fn run_loop(w: Watchdog, pool: PgPool, mut stop: watch::Receiver<bool>) {
    loop {
        // After a start the first scans need a moment.
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
        if let Err(e) = w.tick(&pool).await {
            tracing::warn!(error = %format!("{e:#}"), "the watchdog could not be called");
        }
    }
}
