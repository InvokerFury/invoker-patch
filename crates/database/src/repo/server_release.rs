//! The newest published release of this platform, found by the worker.

use time::OffsetDateTime;

use crate::DbResult;

#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct ServerRelease {
    /// `MAJOR.MINOR.PATCH`
    pub version: String,
    pub checked_at: OffsetDateTime,
}

pub async fn get<'e>(ex: impl sqlx::PgExecutor<'e>) -> DbResult<Option<ServerRelease>> {
    Ok(
        sqlx::query_as("SELECT version, checked_at FROM server_release")
            .fetch_optional(ex)
            .await?,
    )
}

pub async fn set<'e>(ex: impl sqlx::PgExecutor<'e>, version: &str) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO server_release (version) VALUES ($1) \
         ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, checked_at = now()",
    )
    .bind(version)
    .execute(ex)
    .await?;
    Ok(())
}

/// Forget it, when the check is turned off.
pub async fn clear<'e>(ex: impl sqlx::PgExecutor<'e>) -> DbResult<()> {
    sqlx::query("DELETE FROM server_release")
        .execute(ex)
        .await?;
    Ok(())
}
