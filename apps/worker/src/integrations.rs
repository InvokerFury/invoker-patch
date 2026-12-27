//! Poll optional integrations (Zabbix, Wazuh) and store their hosts,
//! links and events. A failed poll keeps what was stored before and backs
//! off; it never affects patching or assessment.

use std::sync::Arc;
use std::time::{Duration, Instant};

use invoker_database::repo::{integrations as repo, security_events};
use invoker_database::scope;
use invoker_egress::Reach;
use invoker_integrations::{IntegrationSettings, http::Client};
use invoker_secrets::SecretBox;
use sqlx::{Acquire, PgPool};
use tokio::sync::watch;
use uuid::Uuid;

/// How often the worker looks for a due integration.
pub const TICK: Duration = Duration::from_secs(15);
/// A claim older than this is considered abandoned.
const LEASE_SECS: i64 = 15 * 60;
/// Security events written in one statement.
const EVENT_BATCH: usize = 500;
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);

/// Encryption context binding a credential to its integration (same as the API).
pub fn context(id: Uuid) -> String {
    format!("integration:{id}")
}

pub async fn run_loop(
    pool: PgPool,
    secrets: Arc<SecretBox>,
    private_destinations: bool,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        // Work through everything due before sleeping.
        loop {
            match repo::claim_due(&pool, LEASE_SECS).await {
                Ok(Some((id, tenant))) => {
                    // It links to the hosts of its customer only.
                    let reach = scope::reach(tenant, private_destinations);
                    scope::tenant(tenant, run_one(&pool, &secrets, id, reach)).await;
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "claiming an integration poll failed");
                    break;
                }
            }
            if *stop.borrow() {
                return;
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}

/// Poll one claimed integration and record the outcome.
pub async fn run_one(pool: &PgPool, secrets: &SecretBox, id: Uuid, reach: Reach) {
    let started = Instant::now();
    let mut interval = 300;
    let result = async {
        let stored = repo::secret(pool, id).await?;
        let settings: IntegrationSettings = serde_json::from_value(stored.settings)
            .map_err(|e| anyhow::anyhow!("stored settings are not valid: {e}"))?;
        interval = settings.poll_interval_secs();
        let secret = match &stored.secret {
            Some(sealed) => Some(
                secrets
                    .open(&context(id), sealed)
                    .map_err(|e| anyhow::anyhow!("the credential cannot be decrypted: {e}"))?,
            ),
            None => None,
        };
        let client =
            Client::new(settings.ca_pem(), HTTP_TIMEOUT, reach).map_err(|e| anyhow::anyhow!(e))?;
        let snap =
            invoker_integrations::poll(&client, &settings, secret.as_deref(), &stored.cursor)
                .await?;
        if !snap.security_events.is_empty() {
            // The API does this as well, but may be down for longer.
            if let Err(e) = scope::platform(security_events::create_partitions(pool)).await {
                tracing::warn!(error = %e, "creating partitions for security events failed");
            }
        }
        let mut tx = pool.begin().await?;
        let stats =
            repo::apply_snapshot(&mut tx, id, &snap.hosts, &snap.events, snap.events_complete)
                .await?;
        // Older ones have no partition, and are of no use to anybody now.
        let oldest = time::OffsetDateTime::now_utc() - security_events::MAX_AGE;
        let recent: Vec<_> = snap
            .security_events
            .into_iter()
            .filter(|e| e.occurred_at.is_some_and(|t| t > oldest))
            .collect();
        let mut cursor = snap.cursor.unwrap_or_else(|| stored.cursor.clone());
        if !recent.is_empty() {
            let source = security_events::integration_source(&mut tx, id).await?;
            // The state of the hosts counts without the events, too. They are
            // read again with the next poll.
            let mut part_of = tx.begin().await?;
            let mut saved = Ok(());
            for part in recent.chunks(EVENT_BATCH) {
                saved = security_events::store(&mut part_of, source, part, 0, None)
                    .await
                    .map(|_| ());
                if saved.is_err() {
                    break;
                }
            }
            match saved {
                Ok(()) => part_of.commit().await?,
                Err(e) => {
                    part_of.rollback().await?;
                    tracing::warn!(integration = %id, error = %e, "storing security events failed; reading them again with the next poll");
                    security_events::count(
                        &mut tx,
                        source,
                        security_events::Stored::default(),
                        Some("the events could not be stored; they are read again with the next poll"),
                    )
                    .await?;
                    cursor = stored.cursor;
                }
            }
        }
        repo::finish_success(
            &mut tx,
            id,
            started.elapsed().as_millis() as i64,
            interval,
            &cursor,
        )
        .await?;
        tx.commit().await?;
        anyhow::Ok((settings.kind(), stats))
    }
    .await;
    match result {
        Ok((kind, stats)) => {
            metrics::counter!("invoker_integration_polls_total", "kind" => kind, "result" => "ok")
                .increment(1);
            tracing::info!(integration = %id, kind, hosts = stats.hosts, new_links = stats.new_links,
                events = stats.events, resolved = stats.resolved_events,
                duration_ms = started.elapsed().as_millis() as u64, "integration polled");
        }
        Err(e) => {
            metrics::counter!("invoker_integration_polls_total", "kind" => "any", "result" => "failed")
                .increment(1);
            let msg = format!("{e:#}");
            tracing::warn!(integration = %id, error = %msg, "integration poll failed");
            if let Err(e) = repo::finish_failure(
                pool,
                id,
                started.elapsed().as_millis() as i64,
                interval,
                &msg,
            )
            .await
            {
                tracing::error!(integration = %id, error = %e, "recording a failed poll failed");
            }
        }
    }
}
