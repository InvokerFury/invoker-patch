//! Accepted CVEs: ends exceptions that no longer hold and keeps the marks on
//! the findings in step with the exceptions in force.

use invoker_audit::{Actor, AuditEvent};
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_database::repo::{exceptions, vulns};
use sqlx::PgPool;

fn why(reason: &str) -> &'static str {
    match reason {
        "expired" => "The exception reached its end date",
        "exploited" => "The CVE is now known to be exploited (CISA KEV)",
        _ => "The host or group it was for no longer exists",
    }
}

/// Returns how many findings changed.
pub async fn tick(pool: &PgPool) -> anyhow::Result<u64> {
    let mut tx = pool.begin().await?;
    for e in exceptions::end_due(&mut tx).await? {
        let reason = e.end_reason.as_deref().unwrap_or_default();
        invoker_audit::record(
            &mut *tx,
            &Actor::system(),
            &AuditEvent::new("vulnerability_exception.end")
                .target("vulnerability_exception", e.id.to_string())
                .details(serde_json::json!({
                    "cve": e.cve_id, "scope_name": e.scope_name, "reason": reason,
                })),
        )
        .await?;
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "exception.ended".into(),
                severity: if reason == "exploited" { "critical" } else { "medium" }.into(),
                dedup_key: format!("exception.ended:{}", e.id),
                title: format!("{} on {} is no longer accepted", e.cve_id, e.scope_name),
                summary: format!(
                    "{}. Its findings count as open again. Patch them, or ask for a new exception.",
                    why(reason)
                ),
                details: serde_json::json!({ "exception": e.id, "scope": e.scope_name, "reason": reason }),
                agent_id: e.agent_id,
                cve_id: Some(e.cve_id),
                kev: e.kev,
                informational: true,
                ..NewEvent::default()
            },
        )
        .await?;
    }
    tx.commit().await?;
    let mut changed = 0;
    for host in exceptions::stale_hosts(pool).await? {
        changed += vulns::apply_exceptions(pool, host).await?;
    }
    Ok(changed)
}
