//! Second login factor: sealed TOTP secrets and hashed recovery codes.

use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::DbResult;

/// The sealed secret; `confirmed` selects between an active one and one
/// that still waits for its first code.
pub async fn secret(
    db: impl PgExecutor<'_>,
    user: Uuid,
    confirmed: bool,
) -> DbResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT secret FROM user_totp WHERE user_id = $1 AND (confirmed_at IS NOT NULL) = $2",
    )
    .bind(user)
    .bind(confirmed)
    .fetch_optional(db)
    .await?)
}

/// Start (or restart) a setup. `false` when two-factor login is already on.
pub async fn begin(db: impl PgExecutor<'_>, user: Uuid, sealed: &str) -> DbResult<bool> {
    let res = sqlx::query(
        "INSERT INTO user_totp (user_id, secret) VALUES ($1, $2) \
         ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, created_at = now() \
         WHERE user_totp.confirmed_at IS NULL",
    )
    .bind(user)
    .bind(sealed)
    .execute(db)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Turn a setup on. Names the secret that was checked, so that a setup
/// restarted meanwhile is not confirmed with the code of the old one.
pub async fn confirm(
    db: impl PgExecutor<'_>,
    user: Uuid,
    sealed: &str,
    step: i64,
) -> DbResult<bool> {
    let res = sqlx::query(
        "UPDATE user_totp SET confirmed_at = now(), last_step = $3 \
         WHERE user_id = $1 AND secret = $2 AND confirmed_at IS NULL",
    )
    .bind(user)
    .bind(sealed)
    .bind(step)
    .execute(db)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Use up the code of a time step. `false` when it, or a later one, was
/// used before.
pub async fn accept_step(db: impl PgExecutor<'_>, user: Uuid, step: i64) -> DbResult<bool> {
    let res = sqlx::query(
        "UPDATE user_totp SET last_step = $2 \
         WHERE user_id = $1 AND confirmed_at IS NOT NULL AND last_step < $2",
    )
    .bind(user)
    .bind(step)
    .execute(db)
    .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn use_recovery_code(db: impl PgExecutor<'_>, user: Uuid, hash: &str) -> DbResult<bool> {
    let res = sqlx::query(
        "UPDATE user_recovery_codes SET used_at = now() \
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(user)
    .bind(hash)
    .execute(db)
    .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn replace_recovery_codes(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    hashes: &[String],
) -> DbResult<()> {
    sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_recovery_codes (user_id, code_hash) SELECT $1, h FROM unnest($2::text[]) h",
    )
    .bind(user)
    .bind(hashes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn recovery_codes_left(db: impl PgExecutor<'_>, user: Uuid) -> DbResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user)
    .fetch_one(db)
    .await?)
}

/// Turn two-factor login off. `false` when it was not on.
pub async fn remove(tx: &mut Transaction<'_, Postgres>, user: Uuid) -> DbResult<bool> {
    sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    let on: Option<bool> = sqlx::query_scalar(
        "DELETE FROM user_totp WHERE user_id = $1 RETURNING confirmed_at IS NOT NULL",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(on == Some(true))
}

pub async fn sealed_with_other_key(pool: &PgPool, key_id: &str) -> DbResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT user_id, secret FROM user_totp WHERE split_part(secret, '.', 2) <> $1",
    )
    .bind(key_id)
    .fetch_all(pool)
    .await?)
}

pub async fn replace_sealed(
    db: impl PgExecutor<'_>,
    user: Uuid,
    old: &str,
    new: &str,
) -> DbResult<bool> {
    let res = sqlx::query("UPDATE user_totp SET secret = $3 WHERE user_id = $1 AND secret = $2")
        .bind(user)
        .bind(old)
        .bind(new)
        .execute(db)
        .await?;
    Ok(res.rows_affected() > 0)
}
