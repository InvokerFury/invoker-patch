//! Limits of the alerts on hosts that were set in the dashboard, for all
//! hosts of a customer and for host groups.

use std::collections::{BTreeMap, HashMap};

use invoker_config::ALERT_LIMITS;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbResult;

/// The name of a setting and its value; 0 turns the alert off.
pub type Limits = BTreeMap<String, f64>;

#[derive(Debug, Clone, FromRow)]
pub struct Stored {
    /// `None`: for all hosts.
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub limits: Json<Limits>,
    pub updater_name: String,
    pub updated_at: OffsetDateTime,
}

const SELECT: &str = "SELECT l.group_id, g.name AS group_name, l.limits, l.updater_name, l.updated_at \
     FROM alert_limits l LEFT JOIN host_groups g ON g.id = l.group_id";

/// The general ones first, then those of groups by name.
pub async fn list(conn: &mut PgConnection, tenant: Uuid) -> DbResult<Vec<Stored>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE l.tenant_id = $1 ORDER BY g.name NULLS FIRST, l.id"
    )))
    .bind(tenant)
    .fetch_all(conn)
    .await?)
}

/// What is stored now. Others that change it wait for this transaction.
pub async fn lock(conn: &mut PgConnection, tenant: Uuid, group: Option<Uuid>) -> DbResult<Limits> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('alert_limits:' || $1::text))")
        .bind(tenant)
        .execute(&mut *conn)
        .await?;
    let limits: Option<Json<Limits>> = sqlx::query_scalar(
        "SELECT limits FROM alert_limits WHERE tenant_id = $1 AND group_id IS NOT DISTINCT FROM $2",
    )
    .bind(tenant)
    .bind(group)
    .fetch_optional(conn)
    .await?;
    Ok(limits.map(|l| l.0).unwrap_or_default())
}

/// Replace them all; none at all removes the row.
pub async fn save(
    conn: &mut PgConnection,
    tenant: Uuid,
    group: Option<Uuid>,
    limits: &Limits,
    user: &str,
) -> DbResult<()> {
    if limits.is_empty() {
        sqlx::query(
            "DELETE FROM alert_limits WHERE tenant_id = $1 AND group_id IS NOT DISTINCT FROM $2",
        )
        .bind(tenant)
        .bind(group)
        .execute(conn)
        .await?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO alert_limits (tenant_id, group_id, limits, updater_name) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, group_id) DO UPDATE SET limits = EXCLUDED.limits, \
           updater_name = EXCLUDED.updater_name, updated_at = now()",
    )
    .bind(tenant)
    .bind(group)
    .bind(Json(limits))
    .bind(user)
    .execute(conn)
    .await?;
    Ok(())
}

/// The limits of every active host for which any are set.
pub async fn by_host(pool: &PgPool) -> DbResult<HashMap<Uuid, Limits>> {
    #[derive(FromRow)]
    struct Row {
        id: Uuid,
        general: Option<Json<Limits>>,
        groups: Vec<Json<Limits>>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.id, all_hosts.limits AS general, \
           COALESCE(array_agg(l.limits) FILTER (WHERE l.id IS NOT NULL), '{}') AS groups \
         FROM agents a \
         LEFT JOIN alert_limits all_hosts ON all_hosts.tenant_id = a.tenant_id AND all_hosts.group_id IS NULL \
         LEFT JOIN host_group_members m ON m.agent_id = a.id \
         LEFT JOIN alert_limits l ON l.group_id = m.group_id AND l.tenant_id = a.tenant_id \
         WHERE a.status = 'active' AND EXISTS (SELECT 1 FROM alert_limits) \
         GROUP BY a.id, all_hosts.limits \
         HAVING all_hosts.limits IS NOT NULL OR count(l.id) > 0",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let general = r.general.map(|l| l.0).unwrap_or_default();
            (r.id, merge(general, r.groups.into_iter().map(|g| g.0)))
        })
        .collect())
}

/// What a group sets wins over what is set for all hosts. When several
/// groups of a host set the same limit, the one that alerts first wins: no
/// group makes a host quieter than another of its groups wants it.
fn merge(mut general: Limits, groups: impl Iterator<Item = Limits>) -> Limits {
    let mut chosen = Limits::new();
    for (name, v) in groups.flatten() {
        let Some(l) = ALERT_LIMITS.iter().find(|l| l.name == name) else {
            continue;
        };
        chosen
            .entry(name)
            .and_modify(|old| {
                *old = l.stricter(*old, v);
            })
            .or_insert(v);
    }
    general.extend(chosen);
    general
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: &[(&str, f64)]) -> Limits {
        v.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()
    }

    #[test]
    fn a_group_wins_and_among_groups_the_strictest() {
        let general = set(&[("cpu_alert_percent", 80.0), ("disk_alert_percent", 85.0)]);
        let groups = [
            set(&[
                ("cpu_alert_percent", 0.0),
                ("memory_alert_percent", 95.0),
                ("disk_full_alert_days", 30.0),
            ]),
            set(&[
                ("cpu_alert_percent", 98.0),
                ("memory_alert_percent", 97.0),
                ("disk_full_alert_days", 1.0),
            ]),
            set(&[
                ("cpu_alert_percent", 0.0),
                ("swap_alert_percent", 0.0),
                ("disk_full_alert_days", 0.0),
            ]),
        ];
        assert_eq!(
            merge(general, groups.into_iter()),
            set(&[
                ("cpu_alert_percent", 98.0),
                ("disk_alert_percent", 85.0),
                ("memory_alert_percent", 95.0),
                ("swap_alert_percent", 0.0),
                ("disk_full_alert_days", 30.0),
            ])
        );
    }
}
