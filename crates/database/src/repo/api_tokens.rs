use serde::Serialize;
// Dynamic SQL in this module is assembled only from compile-time constants;
// all user input is passed as bind parameters.
use sqlx::AssertSqlSafe;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

/// API token metadata. The token itself is never stored or returned again.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct ApiToken {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub permissions: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

const COLS: &str = "id, user_id, name, token_prefix, permissions, expires_at, last_used_at, \
                    created_at, revoked_at";

#[derive(Debug)]
pub struct NewApiToken<'a> {
    pub user_id: Uuid,
    pub name: &'a str,
    pub token_hash: &'a str,
    pub token_prefix: &'a str,
    pub permissions: &'a [String],
    pub expires_at: Option<OffsetDateTime>,
}

pub async fn create(db: impl PgExecutor<'_>, t: &NewApiToken<'_>) -> DbResult<ApiToken> {
    let sql = format!(
        "INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, permissions, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING {COLS}"
    );
    sqlx::query_as::<_, ApiToken>(AssertSqlSafe(sql))
        .bind(t.user_id)
        .bind(t.name)
        .bind(t.token_hash)
        .bind(t.token_prefix)
        .bind(t.permissions)
        .bind(t.expires_at)
        .fetch_one(db)
        .await
        .map_err(DbError::classify)
}

pub async fn list_for_user(db: impl PgExecutor<'_>, user_id: Uuid) -> DbResult<Vec<ApiToken>> {
    let sql = format!("SELECT {COLS} FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC");
    Ok(sqlx::query_as::<_, ApiToken>(AssertSqlSafe(sql))
        .bind(user_id)
        .fetch_all(db)
        .await?)
}

/// Resolve a presented token hash to a live token of an active user and mark it used.
pub async fn touch_valid(db: impl PgExecutor<'_>, token_hash: &str) -> DbResult<Option<ApiToken>> {
    let sql = format!(
        "UPDATE api_tokens t SET last_used_at = now() FROM users u \
         WHERE t.token_hash = $1 AND u.id = t.user_id AND u.is_active \
           AND EXISTS (SELECT 1 FROM tenants x WHERE x.id = u.tenant_id AND x.is_active) \
           AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now()) \
         RETURNING {}",
        COLS.split(", ")
            .map(|c| format!("t.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(sqlx::query_as::<_, ApiToken>(AssertSqlSafe(sql))
        .bind(token_hash)
        .fetch_optional(db)
        .await?)
}

/// Revoke a token. `owner` restricts revocation to the owner's tokens.
pub async fn revoke(db: impl PgExecutor<'_>, id: Uuid, owner: Option<Uuid>) -> DbResult<()> {
    let res = sqlx::query(
        "UPDATE api_tokens SET revoked_at = now() \
         WHERE id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR user_id = $2)",
    )
    .bind(id)
    .bind(owner)
    .execute(db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}
