//! Which keys belong to this database.
//!
//! The API creates missing key files at its first start. A second server, or
//! one restored without its files, would so get keys of its own: hosts that
//! enrolled there could not reach the others, and stored credentials would not
//! open. The record makes such a server stop instead.
//!
//! An empty fingerprint stands for keys that were used before there was a
//! record: the first server that has any is right.

use sqlx::{PgConnection, PgPool};

use crate::DbResult;

pub const AGENT_CA: &str = "agent_ca";
pub const SECRETS: &str = "secrets";

pub async fn recorded(pool: &PgPool, kind: &str) -> DbResult<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT fingerprint FROM server_keys WHERE kind = $1")
            .bind(kind)
            .fetch_optional(pool)
            .await?,
    )
}

/// Record the key of this server, unless the database knows another one that
/// this server does not have (`has`). Returns whether it fits.
pub async fn agree(
    pool: &PgPool,
    kind: &str,
    fingerprint: &str,
    has: impl Fn(&str) -> bool,
) -> DbResult<bool> {
    // Two servers may start at the same time: the first one decides.
    sqlx::query(
        "INSERT INTO server_keys (kind, fingerprint) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(kind)
    .bind(fingerprint)
    .execute(pool)
    .await?;
    match recorded(pool, kind).await? {
        Some(k) if k == fingerprint => Ok(true),
        // The key was changed on purpose and the old one is still at hand.
        Some(k) if k.is_empty() || has(&k) => {
            sqlx::query(
                "UPDATE server_keys SET fingerprint = $2, updated_at = now() \
                 WHERE kind = $1 AND fingerprint = $3",
            )
            .bind(kind)
            .bind(fingerprint)
            .bind(&k)
            .execute(pool)
            .await?;
            Ok(recorded(pool, kind).await?.as_deref() == Some(fingerprint))
        }
        _ => Ok(false),
    }
}

/// Everything is sealed with this key now.
pub async fn replace(conn: &mut PgConnection, kind: &str, fingerprint: &str) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO server_keys (kind, fingerprint) VALUES ($1, $2) \
         ON CONFLICT (kind) DO UPDATE SET fingerprint = excluded.fingerprint, updated_at = now()",
    )
    .bind(kind)
    .bind(fingerprint)
    .execute(conn)
    .await?;
    Ok(())
}

/// The old key is lost: the one that the next API server has is right.
/// Returns the fingerprint of the lost one.
pub async fn forget(conn: &mut PgConnection, kind: &str) -> DbResult<Option<String>> {
    Ok(
        sqlx::query_scalar("DELETE FROM server_keys WHERE kind = $1 RETURNING fingerprint")
            .bind(kind)
            .fetch_optional(conn)
            .await?,
    )
}
