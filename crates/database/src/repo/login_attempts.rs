//! Guesses of passwords and codes, counted over all API processes.

use time::Duration;

use sqlx::PgPool;

use crate::DbResult;

/// How long a guess without an outcome counts. Longer than checking one takes.
const OPEN_SECS: f64 = 60.0;

/// Count a guess before its outcome is known. `Err` says how long to wait;
/// that is short when only guesses under way fill the limit.
pub async fn begin(
    pool: &PgPool,
    key_hash: &[u8; 32],
    max: u32,
    window: Duration,
) -> DbResult<Result<i64, Duration>> {
    let mut tx = pool.begin().await?;
    // Guesses for one key take turns, or many would see the same count.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(encode($1, 'hex'), 0))")
        .bind(&key_hash[..])
        .execute(&mut *tx)
        .await?;
    let (wrong, open, wait): (i64, i64, Option<f64>) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE wrong), \
                count(*) FILTER (WHERE NOT wrong AND at > now() - make_interval(secs => $3)), \
                extract(epoch FROM min(at) FILTER (WHERE wrong) - now())::float8 + $2 \
         FROM login_attempts WHERE key_hash = $1 AND at > now() - make_interval(secs => $2)",
    )
    .bind(&key_hash[..])
    .bind(window.as_seconds_f64())
    .bind(OPEN_SECS)
    .fetch_one(&mut *tx)
    .await?;
    if wrong >= i64::from(max) {
        return Ok(Err(Duration::seconds_f64(
            wait.unwrap_or_default().max(1.0),
        )));
    }
    if wrong + open >= i64::from(max) {
        return Ok(Err(Duration::SECOND));
    }
    let id = sqlx::query_scalar("INSERT INTO login_attempts (key_hash) VALUES ($1) RETURNING id")
        .bind(&key_hash[..])
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ok(id))
}

/// The guess was wrong.
pub async fn wrong(pool: &PgPool, id: i64) -> DbResult<()> {
    sqlx::query("UPDATE login_attempts SET wrong = TRUE, at = now() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// The attempt ended without a wrong guess.
pub async fn end(pool: &PgPool, id: i64) -> DbResult<()> {
    sqlx::query("DELETE FROM login_attempts WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// The guess was right: forget the wrong ones before it as well.
pub async fn succeed(pool: &PgPool, id: i64) -> DbResult<()> {
    sqlx::query(
        "DELETE FROM login_attempts a USING login_attempts mine \
         WHERE mine.id = $1 AND a.key_hash = mine.key_hash AND (a.wrong OR a.id = mine.id)",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn purge(pool: &PgPool, window: Duration) -> DbResult<u64> {
    let done =
        sqlx::query("DELETE FROM login_attempts WHERE at < now() - make_interval(secs => $1)")
            .bind(window.as_seconds_f64().max(OPEN_SECS))
            .execute(pool)
            .await?;
    Ok(done.rows_affected())
}
