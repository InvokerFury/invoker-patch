//! What the worker compares the newest sample of a host with.

use std::collections::BTreeMap;

use invoker_agent_protocol::telemetry::{DiskRate, FilesystemUsage, InterfaceRate, SystemUsage};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbResult;

/// The parts of a sample that are looked at.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Signs {
    pub period_secs: u32,
    pub disks: Vec<DiskRate>,
    pub filesystems: Vec<FilesystemUsage>,
    pub interfaces: Vec<InterfaceRate>,
    pub system: Option<SystemUsage>,
}

/// A figure that is, or a moment ago was, over its limit. Unix times.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub since: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fine_since: Option<i64>,
}

/// Remembered from the samples before. Empty for a host that is new.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    pub boot_id: Option<String>,
    pub accounts_sha256: Option<String>,
    pub hostname: Option<String>,
    pub os: Option<String>,
    /// Physical interfaces, and when each was up last.
    pub links: BTreeMap<String, i64>,
    pub pending: BTreeMap<String, Pending>,
    /// When a change of each kind was told last.
    pub told: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Watched {
    pub agent_id: Uuid,
    pub hostname: String,
    pub os: Option<String>,
    pub sampled_at: OffsetDateTime,
    pub signs: Json<Signs>,
    pub clock_offset: Option<i32>,
    /// Invoker patches the host, or did so in the last hour.
    pub patched: bool,
    /// Of the sample that `memory` is from.
    pub seen_at: Option<OffsetDateTime>,
    pub memory: Option<Json<Memory>>,
}

/// Active hosts with a sample of the last `stale_secs`.
pub async fn hosts(conn: &mut PgConnection, stale_secs: i64) -> DbResult<Vec<Watched>> {
    Ok(sqlx::query_as(
        "SELECT a.id AS agent_id, a.hostname, a.facts->'os'->>'pretty_name' AS os, l.sampled_at, \
           jsonb_build_object('period_secs', l.sample->'period_secs', 'disks', l.sample->'disks', \
             'filesystems', l.sample->'filesystems', 'interfaces', l.sample->'interfaces', \
             'system', l.sample->'system') AS signs, \
           l.clock_offset, w.sampled_at AS seen_at, w.state AS memory, \
           EXISTS (SELECT 1 FROM patch_job_targets t WHERE t.agent_id = a.id \
             AND (t.status IN ('running', 'verifying', 'checking') \
               OR t.finished_at > now() - interval '1 hour')) AS patched \
         FROM agents a JOIN host_metrics_latest l ON l.agent_id = a.id \
         LEFT JOIN host_watch w ON w.agent_id = a.id \
         WHERE a.status = 'active' AND l.sampled_at > now() - make_interval(secs => $1)",
    )
    .bind(stale_secs as f64)
    .fetch_all(conn)
    .await?)
}

/// Active hosts without one.
pub async fn silent(conn: &mut PgConnection, stale_secs: i64) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT a.id FROM agents a WHERE a.status = 'active' AND NOT EXISTS (SELECT 1 FROM host_metrics_latest l \
           WHERE l.agent_id = a.id AND l.sampled_at > now() - make_interval(secs => $1))",
    )
    .bind(stale_secs as f64)
    .fetch_all(conn)
    .await?)
}

/// Remember these for the next time.
pub async fn remember(
    conn: &mut PgConnection,
    hosts: &[(Uuid, OffsetDateTime, Memory)],
) -> DbResult<()> {
    if hosts.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = hosts.iter().map(|h| h.0).collect();
    let at: Vec<OffsetDateTime> = hosts.iter().map(|h| h.1).collect();
    let states: Vec<Json<&Memory>> = hosts.iter().map(|h| Json(&h.2)).collect();
    // A host can be deleted in the meantime.
    sqlx::query(
        "INSERT INTO host_watch (agent_id, sampled_at, state) \
         SELECT u.id, u.at, u.state FROM unnest($1::uuid[], $2::timestamptz[], $3::jsonb[]) AS u(id, at, state) \
         JOIN agents a ON a.id = u.id \
         ON CONFLICT (agent_id) DO UPDATE SET sampled_at = EXCLUDED.sampled_at, state = EXCLUDED.state",
    )
    .bind(ids)
    .bind(at)
    .bind(states)
    .execute(conn)
    .await?;
    Ok(())
}
