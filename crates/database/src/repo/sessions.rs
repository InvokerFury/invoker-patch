use std::net::IpAddr;

use serde::Serialize;
use sqlx::{FromRow, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::DbResult;

#[derive(Clone, Debug, FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub csrf_token: String,
    pub auth_method: String,
    pub idle_expires_at: OffsetDateTime,
    pub absolute_expires_at: OffsetDateTime,
}

#[derive(Debug)]
pub struct NewSession<'a> {
    pub user_id: Uuid,
    pub token_hash: &'a str,
    pub csrf_token: &'a str,
    pub client_ip: Option<IpAddr>,
    pub user_agent: Option<&'a str>,
    pub idle: Duration,
    pub absolute: Duration,
    /// `password` or `sso`.
    pub auth_method: &'a str,
}

pub async fn create(db: impl PgExecutor<'_>, s: &NewSession<'_>) -> DbResult<Uuid> {
    let now = OffsetDateTime::now_utc();
    let absolute = now + s.absolute;
    let idle = (now + s.idle).min(absolute);
    let ip = s.client_ip.map(sqlx::types::ipnet::IpNet::from);
    let ua = s.user_agent.map(|u| truncate(u, 512));
    Ok(sqlx::query_scalar(
        "INSERT INTO sessions (user_id, token_hash, csrf_token, client_ip, user_agent, \
         idle_expires_at, absolute_expires_at, auth_method) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(s.user_id)
    .bind(s.token_hash)
    .bind(s.csrf_token)
    .bind(ip)
    .bind(ua)
    .bind(idle)
    .bind(absolute)
    .bind(s.auth_method)
    .fetch_one(db)
    .await?)
}

/// Look up a live session and extend its idle expiry in one statement.
/// Returns `None` for unknown, revoked, expired sessions or inactive users.
pub async fn touch_valid(
    db: impl PgExecutor<'_>,
    token_hash: &str,
    idle: Duration,
) -> DbResult<Option<SessionRow>> {
    let new_idle = OffsetDateTime::now_utc() + idle;
    Ok(sqlx::query_as::<_, SessionRow>(
        "UPDATE sessions s SET last_seen_at = now(), \
             idle_expires_at = LEAST($2, s.absolute_expires_at) \
         FROM users u \
         WHERE s.token_hash = $1 AND u.id = s.user_id AND u.is_active \
           AND EXISTS (SELECT 1 FROM tenants x WHERE x.id = u.tenant_id AND x.is_active) \
           AND s.revoked_at IS NULL AND s.idle_expires_at > now() \
           AND s.absolute_expires_at > now() \
         RETURNING s.id, s.user_id, s.csrf_token, s.auth_method, s.idle_expires_at, s.absolute_expires_at",
    )
    .bind(token_hash)
    .bind(new_idle)
    .fetch_optional(db)
    .await?)
}

/// A live session as its owner sees it.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct ActiveSession {
    pub id: Uuid,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub last_seen_at: OffsetDateTime,
    /// When it ends if it is not used again.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub expires_at: OffsetDateTime,
}

pub async fn list_active(db: impl PgExecutor<'_>, user_id: Uuid) -> DbResult<Vec<ActiveSession>> {
    Ok(sqlx::query_as(
        "SELECT id, host(client_ip) AS client_ip, user_agent, created_at, last_seen_at, \
           LEAST(idle_expires_at, absolute_expires_at) AS expires_at \
         FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND idle_expires_at > now() \
           AND absolute_expires_at > now() ORDER BY last_seen_at DESC, id LIMIT 200",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// Revoke one live session of a user. False when there is no such session.
pub async fn revoke_for_user(db: impl PgExecutor<'_>, id: Uuid, user_id: Uuid) -> DbResult<bool> {
    Ok(sqlx::query(
        "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(user_id)
    .execute(db)
    .await?
    .rows_affected()
        == 1)
}

pub async fn revoke(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Revoke the session with this token, if there is one.
pub async fn revoke_by_token(db: impl PgExecutor<'_>, token_hash: &str) -> DbResult<()> {
    sqlx::query(
        "UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(token_hash)
    .execute(db)
    .await?;
    Ok(())
}

/// Revoke all sessions of a user, optionally keeping one (the caller's own).
pub async fn revoke_all_for_user(
    db: impl PgExecutor<'_>,
    user_id: Uuid,
    except: Option<Uuid>,
) -> DbResult<u64> {
    Ok(sqlx::query(
        "UPDATE sessions SET revoked_at = now() \
         WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2)",
    )
    .bind(user_id)
    .bind(except)
    .execute(db)
    .await?
    .rows_affected())
}

/// Delete sessions that expired or were revoked more than `keep` ago.
pub async fn purge_expired(db: impl PgExecutor<'_>, keep: Duration) -> DbResult<u64> {
    let cutoff = OffsetDateTime::now_utc() - keep;
    Ok(sqlx::query(
        "DELETE FROM sessions WHERE absolute_expires_at < $1 OR idle_expires_at < $1 \
         OR revoked_at < $1",
    )
    .bind(cutoff)
    .execute(db)
    .await?
    .rows_affected())
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
