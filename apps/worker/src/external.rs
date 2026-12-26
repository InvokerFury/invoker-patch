//! Makes the external checks when they are due, and raises alerts for those
//! that fail. A slow or dead target holds up only its own place.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use invoker_database::repo::alerts::{self, Emitted, NewEvent};
use invoker_database::repo::external_checks::{self as repo, Due, Failed, Outcome};
use invoker_database::scope;
use invoker_external_checks::{Registries, State, Target, run, unanswered};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::alerting::ScanStats;

/// How often the worker looks for due checks.
const TICK: Duration = Duration::from_secs(5);
/// Checks at the same time.
const PARALLEL: usize = 32;
/// A check has shorter limits of its own; this one is the last resort.
const LIMIT: Duration = Duration::from_secs(120);

pub async fn run_loop(pool: PgPool, private_destinations: bool, mut stop: watch::Receiver<bool>) {
    let registries = Arc::new(Registries::default());
    let mut running = JoinSet::new();
    loop {
        while running.try_join_next().is_some() {}
        let free = PARALLEL - running.len();
        let due = if free == 0 {
            Ok(vec![])
        } else {
            repo::claim_due(&pool, free as i64).await
        };
        let more = match due {
            Ok(due) => {
                let more = due.len() == free;
                for d in due {
                    let (pool, registries) = (pool.clone(), registries.clone());
                    running.spawn(async move {
                        one(&pool, &registries, private_destinations, &d).await;
                    });
                }
                more
            }
            Err(e) => {
                tracing::warn!(error = %e, "claiming external checks failed");
                false
            }
        };
        tokio::select! {
            // Every place is taken, and there may be more to do.
            _ = running.join_next(), if more => {}
            _ = tokio::time::sleep(TICK) => {}
            // What was claimed and not finished is made again by another worker.
            _ = stop.changed() => break,
        }
    }
}

/// Make one claimed check and store what it found.
pub async fn one(pool: &PgPool, registries: &Registries, private_destinations: bool, due: &Due) {
    let reach = scope::reach(due.tenant_id, private_destinations);
    scope::tenant(due.tenant_id, async {
        // Stored in the form that was checked, but the rules may have grown.
        let (kind, found) = match Target::parse(due.target.0.clone()) {
            Ok(t) => {
                let made = tokio::time::timeout(LIMIT, run(&t, reach, registries, due.expires_at));
                let found = made.await.unwrap_or_else(|_| {
                    unanswered(&t, due.expires_at, "the check could not be made".into())
                });
                (Some(t.kind()), Some(found))
            }
            Err(_) => (None, None),
        };
        let (state, detail) = match found.as_ref().map(|f| &f.state) {
            Some(State::Ok) => ("ok", None),
            Some(State::Failing(why)) => ("failing", Some(why.as_str())),
            Some(State::Unknown(why)) => ("unknown", Some(why.as_str())),
            None => ("unknown", Some("the check could not be made")),
        };
        let outcome = Outcome {
            state,
            detail: detail.map(|d| d.chars().filter(|c| !c.is_control()).take(300).collect()),
            expires_at: found.as_ref().map_or(due.expires_at, |f| f.expires_at),
            response_ms: found.and_then(|f| f.response_ms),
            counts: matches!(kind, Some("website" | "port")),
        };
        metrics::counter!("invoker_external_checks_total",
            "kind" => kind.unwrap_or("unknown"), "result" => state)
        .increment(1);
        if let Err(e) = repo::finish(pool, due, &outcome).await {
            tracing::warn!(check = %due.id, error = %e, "storing an external check failed");
        }
    })
    .await;
}

const KINDS: [&str; 3] = [
    "external.unavailable",
    "external.certificate",
    "external.domain",
];

fn alert_kind(check: &str) -> &'static str {
    match check {
        "certificate" => KINDS[1],
        "domain" => KINDS[2],
        _ => KINDS[0],
    }
}

/// One problem per check that failed twice in a row. It ends when the check
/// works, or is deleted or turned off.
pub async fn scan(pool: &PgPool, stats: &mut ScanStats) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(KINDS[0])
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let mut now: HashMap<(&str, Uuid), Failed> = repo::not_working(&mut tx)
        .await?
        .into_iter()
        .map(|r| ((alert_kind(&r.kind), r.id), r))
        .collect();
    for kind in KINDS {
        for ev in alerts::open_problems(&mut tx, kind).await? {
            let id = ev.details.0["check_id"]
                .as_str()
                .and_then(|c| c.parse().ok());
            if let Some(r) = id.and_then(|id| now.remove(&(kind, id))) {
                if !r.certain {
                    continue;
                }
                let e = event(kind, &r);
                if e.severity != ev.severity {
                    // Another severity can concern other rules, so it is sent.
                    if let Emitted::New(id) = alerts::emit(&mut tx, &e).await? {
                        alerts::supersede(&mut tx, ev.id, id).await?;
                        stats.raised += 1;
                    }
                } else if alerts::stored_title(&e.title) != ev.title || e.summary != ev.summary {
                    alerts::refresh(
                        &mut tx,
                        ev.id,
                        &e.severity,
                        &e.title,
                        &e.summary,
                        &e.details,
                    )
                    .await?;
                    stats.updated += 1;
                }
                continue;
            }
            let check = ev.details.0["check"].as_str().unwrap_or("check");
            alerts::resolve(
                &mut tx,
                &ev.dedup_key,
                &NewEvent {
                    kind: kind.into(),
                    title: format!("{check}: works again"),
                    summary: "The check passes, or it was changed, turned off or deleted.".into(),
                    details: serde_json::json!({ "check": check }),
                    ..NewEvent::default()
                },
            )
            .await?;
            stats.resolved += 1;
        }
    }
    for ((kind, _), r) in now.into_iter().filter(|(_, r)| r.certain) {
        alerts::emit(&mut tx, &event(kind, &r)).await?;
        stats.raised += 1;
    }
    tx.commit().await?;
    Ok(())
}

fn event(kind: &str, r: &Failed) -> NewEvent {
    let since = r.since.to_offset(time::UtcOffset::UTC);
    let found = r.detail.as_deref().unwrap_or("no reason given");
    NewEvent {
        kind: kind.into(),
        severity: r.severity.clone(),
        dedup_key: format!("{kind}:{}:{}", r.id, r.severity),
        title: match kind {
            "external.unavailable" => format!("{}: not reachable as expected", r.name),
            "external.certificate" => format!("{}: problem with the certificate", r.name),
            _ => format!("{}: problem with the domain registration", r.name),
        },
        summary: format!(
            "Found from the Invoker server: {found}. Failing since {} {:02}:{:02} UTC.",
            since.date(),
            since.hour(),
            since.minute()
        ),
        details: serde_json::json!({ "check": r.name, "check_id": r.id, "found": r.detail }),
        tenant_id: Some(r.tenant_id),
        ..NewEvent::default()
    }
}
