use serde::Serialize;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct EnrollmentToken {
    pub id: Uuid,
    pub name: String,
    pub max_uses: i32,
    pub uses: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    /// Gives a machine the identity of this host again.
    pub agent_id: Option<Uuid>,
}

const COLUMNS: &str =
    "id, name, max_uses, uses, expires_at, created_by, created_at, revoked_at, agent_id";

pub async fn create(
    db: impl PgExecutor<'_>,
    name: &str,
    token_hash: &str,
    max_uses: i32,
    expires_at: OffsetDateTime,
    created_by: Uuid,
    agent_id: Option<Uuid>,
) -> DbResult<EnrollmentToken> {
    sqlx::query_as::<_, EnrollmentToken>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO enrollment_tokens (name, token_hash, max_uses, expires_at, created_by, agent_id) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING {COLUMNS}"
    )))
    .bind(name)
    .bind(token_hash)
    .bind(max_uses)
    .bind(expires_at)
    .bind(created_by)
    .bind(agent_id)
    .fetch_one(db)
    .await
    .map_err(DbError::classify)
}

pub async fn list(db: impl PgExecutor<'_>) -> DbResult<Vec<EnrollmentToken>> {
    Ok(
        sqlx::query_as::<_, EnrollmentToken>(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM enrollment_tokens ORDER BY created_at DESC LIMIT 500"
        )))
        .fetch_all(db)
        .await?,
    )
}

pub async fn revoke(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<()> {
    let res = sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, FromRow)]
pub struct Consumed {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Only for this host.
    pub agent_id: Option<Uuid>,
}

/// Atomically consume one use of a valid token.
pub async fn consume(db: impl PgExecutor<'_>, token_hash: &str) -> DbResult<Option<Consumed>> {
    Ok(sqlx::query_as(
        "UPDATE enrollment_tokens SET uses = uses + 1 \
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses \
         RETURNING id, tenant_id, agent_id",
    )
    .bind(token_hash)
    .fetch_optional(db)
    .await?)
}
