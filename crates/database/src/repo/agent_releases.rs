//! Signed agent releases and their rollout as `update_agent` jobs.
//!
//! The binary is stored with the release so the API and every agent
//! listener serve the same bytes, and it travels with database backups.

use invoker_agent_protocol::jobs::Operation;
use invoker_agent_protocol::release::{SignedRelease, parse_version};
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::decisions::{self, By, NewDecision};
use crate::{DbError, DbResult};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct Release {
    pub id: Uuid,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub key_id: String,
    pub uploaded_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub uploaded_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub withdrawn_at: Option<OffsetDateTime>,
    /// Active hosts reporting this version.
    pub hosts_running: i64,
    /// Active hosts on the same target with an older version.
    pub hosts_older: i64,
    /// Update jobs for this release that are queued or running.
    pub jobs_in_progress: i64,
    pub jobs_succeeded: i64,
    pub jobs_failed: i64,
}

const SELECT: &str = "SELECT r.id, r.version, r.target, r.sha256, r.size_bytes, r.key_id, \
       u.username AS uploaded_by, r.uploaded_at, r.withdrawn_at, \
       (SELECT count(*) FROM agents a WHERE a.status = 'active' AND a.agent_version = r.version \
          AND a.architecture || '-linux' = r.target) AS hosts_running, \
       (SELECT count(*) FROM agents a WHERE a.status = 'active' \
          AND a.architecture || '-linux' = r.target \
          AND a.agent_version ~ '^[0-9]{1,9}\\.[0-9]{1,9}\\.[0-9]{1,9}$' \
          AND string_to_array(a.agent_version, '.')::int[] < string_to_array(r.version, '.')::int[]) AS hosts_older, \
       (SELECT count(*) FROM agent_jobs j WHERE j.kind = 'update_agent' \
          AND j.operation->>'release_id' = r.id::text AND j.status IN ('queued', 'delivered')) AS jobs_in_progress, \
       (SELECT count(*) FROM agent_jobs j WHERE j.kind = 'update_agent' \
          AND j.operation->>'release_id' = r.id::text AND j.status = 'completed' AND j.outcome = 'succeeded') AS jobs_succeeded, \
       (SELECT count(*) FROM agent_jobs j WHERE j.kind = 'update_agent' \
          AND j.operation->>'release_id' = r.id::text \
          AND (j.status = 'expired' OR (j.status = 'completed' AND j.outcome <> 'succeeded'))) AS jobs_failed \
     FROM agent_releases r LEFT JOIN users u ON u.id = r.uploaded_by";

/// Store a release whose signature the caller has verified.
pub async fn insert(
    conn: &mut PgConnection,
    signed: &SignedRelease,
    binary: &[u8],
    uploaded_by: Option<Uuid>,
) -> DbResult<Uuid> {
    let m = &signed.manifest;
    let doc =
        serde_json::to_value(signed).map_err(|e| DbError::Conflict(format!("release: {e}")))?;
    let res = sqlx::query_scalar(
        "INSERT INTO agent_releases (version, target, sha256, size_bytes, key_id, signed, binary_data, uploaded_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(&m.version)
    .bind(&m.target)
    .bind(&m.sha256)
    .bind(m.size as i64)
    .bind(&signed.key_id)
    .bind(Json(doc))
    .bind(binary)
    .bind(uploaded_by)
    .fetch_one(conn)
    .await;
    match res {
        Ok(id) => Ok(id),
        Err(e) => match DbError::classify(e) {
            DbError::Conflict(_) => Err(DbError::Conflict(format!(
                "release {} for {} already exists",
                m.version, m.target
            ))),
            other => Err(other),
        },
    }
}

pub async fn list(db: impl PgExecutor<'_>) -> DbResult<Vec<Release>> {
    let sql = format!("{SELECT} ORDER BY r.uploaded_at DESC LIMIT 200");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(db)
        .await?)
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<Option<Release>> {
    let sql = format!("{SELECT} WHERE r.id = $1");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(db)
        .await?)
}

/// The signed manifest of a release that has not been withdrawn.
pub async fn signed(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<Option<SignedRelease>> {
    let row: Option<(Json<SignedRelease>,)> =
        sqlx::query_as("SELECT signed FROM agent_releases WHERE id = $1 AND withdrawn_at IS NULL")
            .bind(id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(j,)| j.0))
}

/// The binary, only while the release is offered and only to an agent with
/// an update job for it (queued or delivered).
pub async fn binary_for_agent(
    db: impl PgExecutor<'_>,
    id: Uuid,
    agent_id: Uuid,
) -> DbResult<Option<Vec<u8>>> {
    Ok(sqlx::query_scalar(
        "SELECT r.binary_data FROM agent_releases r \
         WHERE r.id = $1 AND r.withdrawn_at IS NULL AND EXISTS ( \
           SELECT 1 FROM agent_jobs j WHERE j.agent_id = $2 AND j.kind = 'update_agent' \
             AND j.status IN ('queued', 'delivered') AND j.operation->>'release_id' = r.id::text)",
    )
    .bind(id)
    .bind(agent_id)
    .fetch_optional(db)
    .await?)
}

/// Stop offering a release; queued update jobs for it are cancelled.
/// Returns the number of cancelled jobs, or `None` if no such release.
pub async fn withdraw(conn: &mut PgConnection, id: Uuid) -> DbResult<Option<u64>> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "UPDATE agent_releases SET withdrawn_at = COALESCE(withdrawn_at, now()) WHERE id = $1 RETURNING id",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if found.is_none() {
        return Ok(None);
    }
    let cancelled = sqlx::query(
        "UPDATE agent_jobs SET status = 'cancelled', completed_at = now(), outcome = 'cancelled' \
         WHERE kind = 'update_agent' AND status = 'queued' AND operation->>'release_id' = $1::uuid::text",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(Some(cancelled))
}

#[derive(Debug, Clone, Default, Serialize, utoipa::ToSchema)]
pub struct Rollout {
    /// Agents that got an update job.
    pub queued: Vec<Uuid>,
    /// Already on this version or newer.
    pub up_to_date: u64,
    /// Another CPU architecture.
    pub other_target: u64,
    /// An update job is already queued or running.
    pub busy: u64,
    /// Version not in `MAJOR.MINOR.PATCH` form, so it cannot be compared.
    pub unknown_version: u64,
    /// Revoked or unknown agents among the requested ones.
    pub not_active: u64,
}

/// Queue update jobs for `agent_ids` (all active agents when `None`).
pub async fn rollout(
    conn: &mut PgConnection,
    release_id: Uuid,
    signed: &SignedRelease,
    agent_ids: Option<&[Uuid]>,
    valid_for: Duration,
    user: (Uuid, &str),
) -> DbResult<Rollout> {
    let rows: Vec<(Uuid, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT a.id, a.agent_version, a.architecture, EXISTS ( \
             SELECT 1 FROM agent_jobs j WHERE j.agent_id = a.id AND j.kind = 'update_agent' \
               AND j.status IN ('queued', 'delivered')) \
         FROM agents a WHERE a.status = 'active' AND ($1::uuid[] IS NULL OR a.id = ANY ($1)) \
         ORDER BY a.hostname FOR UPDATE OF a",
    )
    .bind(agent_ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Rollout {
        not_active: agent_ids.map_or(0, |ids| ids.len().saturating_sub(rows.len()) as u64),
        ..Default::default()
    };
    let m = &signed.manifest;
    let offered = parse_version(&m.version);
    let op = Operation::UpdateAgent {
        release_id,
        release: signed.clone(),
    };
    for (id, version, arch, busy) in rows {
        if arch.map(|a| format!("{a}-linux")).as_deref() != Some(m.target.as_str()) {
            out.other_target += 1;
            continue;
        }
        let Some(running) = parse_version(&version) else {
            out.unknown_version += 1;
            continue;
        };
        if offered.is_none_or(|o| running >= o) {
            out.up_to_date += 1;
            continue;
        }
        if busy {
            out.busy += 1;
            continue;
        }
        out.queued.push(id);
    }
    if out.queued.is_empty() {
        return Ok(out);
    }
    let release = release_id.to_string();
    let decision = decisions::record(
        &mut *conn,
        &NewDecision {
            action: "agent.update",
            subject: release_id,
            title: &format!("Agent {} ({})", m.version, m.target),
            high_risk: false,
            approved: true,
            by: By::Direct(user.0, user.1),
            requested_by: Some(user.0),
            requester_name: user.1,
            comment: None,
            scope: out
                .queued
                .iter()
                .map(|a| (a.to_string(), release.clone().into()))
                .collect::<serde_json::Map<_, _>>()
                .into(),
            reboot: false,
        },
    )
    .await?;
    for id in &out.queued {
        super::patches::enqueue_approved(&mut *conn, *id, None, &op, valid_for, decision).await?;
    }
    Ok(out)
}
