//! Puts security events that wait into incidents, and raises an alert for
//! each open incident.

use std::collections::HashMap;
use std::time::Duration;

use invoker_database::repo::alerts::{self, Emitted, NewEvent};
use invoker_database::repo::incidents::{self as repo, Open, Placed};
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use crate::alerting::ScanStats;

const TICK: Duration = Duration::from_secs(3);
/// Events in one transaction.
const BATCH: i64 = 500;
const KIND: &str = "security.incident";

pub async fn run_loop(pool: PgPool, mut stop: watch::Receiver<bool>) {
    loop {
        let more = match repo::place_waiting(&pool, BATCH).await {
            Ok(p) => {
                count(p);
                p.events > 0
            }
            Err(e) => {
                tracing::warn!(error = %e, "putting security events into incidents failed");
                false
            }
        };
        if more && !*stop.borrow() {
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}

fn count(p: Placed) {
    metrics::counter!("invoker_incidents_opened_total").increment(p.opened as u64);
    metrics::counter!("invoker_incident_events_total", "result" => "muted")
        .increment(p.muted as u64);
    metrics::counter!("invoker_incident_events_total", "result" => "placed")
        .increment(p.events.saturating_sub(p.muted) as u64);
}

/// One problem per open incident. It ends when a person closes the incident.
pub async fn scan(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KIND)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let open = repo::open(&mut tx).await?;
    let mut now: HashMap<Uuid, &Open> = open.iter().map(|i| (i.id, i)).collect();
    for ev in alerts::open_problems(&mut tx, KIND).await? {
        let id = ev.details.0["incident_id"]
            .as_str()
            .and_then(|i| i.parse().ok());
        if let Some(i) = id.and_then(|id: Uuid| now.remove(&id)) {
            if i.severity != ev.severity
                && let Emitted::New(id) = alerts::emit(&mut tx, &event(i)).await?
            {
                alerts::supersede(&mut tx, ev.id, id).await?;
                stats.raised += 1;
            }
            continue;
        }
        let title = ev.details.0["title"].as_str().unwrap_or("incident");
        alerts::resolve(
            &mut tx,
            &ev.dedup_key,
            &NewEvent {
                kind: KIND.into(),
                title: format!("Closed: {title}"),
                summary: "A person closed the incident.".into(),
                details: serde_json::json!({ "title": title }),
                ..NewEvent::default()
            },
        )
        .await?;
        stats.resolved += 1;
    }
    let mut sent: HashMap<(Uuid, bool), i64> = repo::alerts_in_the_last_hour(&mut tx, KIND)
        .await?
        .into_iter()
        .map(|(tenant, critical, n)| ((tenant, critical), n))
        .collect();
    // The others follow later, if they are still open then.
    for i in open.iter().filter(|i| now.contains_key(&i.id)) {
        let sent = sent
            .entry((i.tenant_id, i.severity == "critical"))
            .or_default();
        if *sent < repo::ALERTS_PER_HOUR {
            alerts::emit(&mut tx, &event(i)).await?;
            *sent += 1;
            stats.raised += 1;
        }
    }
    tx.commit().await?;
    Ok(())
}

fn event(i: &Open) -> NewEvent {
    let on = i
        .host
        .as_deref()
        .map(|h| format!(" on {h}"))
        .unwrap_or_default();
    let title = format!("Incident #{}{on}: {}", i.number, i.title);
    NewEvent {
        kind: KIND.into(),
        severity: i.severity.clone(),
        dedup_key: format!("{KIND}:{}:{}", i.id, i.severity),
        summary: format!(
            "Security events opened an incident with priority {} of 100. Open it under Security operations, Incidents.",
            i.priority
        ),
        details: serde_json::json!({ "incident_id": i.id, "number": i.number, "title": title }),
        title,
        agent_id: i.agent_id,
        tenant_id: Some(i.tenant_id),
        ..NewEvent::default()
    }
}
