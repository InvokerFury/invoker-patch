//! Accounts at an OpenID Connect provider and the users they sign in.

use sqlx::{FromRow, PgExecutor};
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Clone, Debug, FromRow)]
pub struct Identity {
    pub user_id: Uuid,
    pub managed: bool,
}

pub async fn find(
    db: impl PgExecutor<'_>,
    issuer: &str,
    subject: &str,
) -> DbResult<Option<Identity>> {
    Ok(sqlx::query_as(
        "SELECT user_id, managed FROM user_identities WHERE issuer = $1 AND subject = $2",
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(db)
    .await?)
}

pub async fn is_linked(db: impl PgExecutor<'_>, issuer: &str, user: Uuid) -> DbResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_identities WHERE issuer = $1 AND user_id = $2)",
    )
    .bind(issuer)
    .bind(user)
    .fetch_one(db)
    .await?)
}

/// Fails with a conflict when the identity or the user is linked already.
pub async fn link(
    db: impl PgExecutor<'_>,
    issuer: &str,
    subject: &str,
    user: Uuid,
    managed: bool,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO user_identities (issuer, subject, user_id, managed) VALUES ($1, $2, $3, $4)",
    )
    .bind(issuer)
    .bind(subject)
    .bind(user)
    .bind(managed)
    .execute(db)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

pub async fn unlink(db: impl PgExecutor<'_>, issuer: &str, user: Uuid) -> DbResult<bool> {
    let res = sqlx::query("DELETE FROM user_identities WHERE issuer = $1 AND user_id = $2")
        .bind(issuer)
        .bind(user)
        .execute(db)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn record_login(db: impl PgExecutor<'_>, issuer: &str, subject: &str) -> DbResult<()> {
    sqlx::query(
        "UPDATE user_identities SET last_login_at = now() WHERE issuer = $1 AND subject = $2",
    )
    .bind(issuer)
    .bind(subject)
    .execute(db)
    .await?;
    Ok(())
}
