//! The proxy for outbound requests of the server and the worker.

use sqlx::{PgExecutor, PgPool};

use crate::DbResult;

/// Binds the sealed password to its use.
pub const SEAL_CONTEXT: &str = "proxy";

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Stored {
    pub url: String,
    pub username: Option<String>,
    /// Sealed.
    pub password: Option<String>,
    pub direct: Vec<String>,
}

pub async fn get<'e>(ex: impl PgExecutor<'e>) -> DbResult<Option<Stored>> {
    Ok(
        sqlx::query_as("SELECT url, username, password, direct FROM outbound_proxy")
            .fetch_optional(ex)
            .await?,
    )
}

/// Like [`get`], and nobody else changes it until the transaction ends.
pub async fn lock<'e>(ex: impl PgExecutor<'e>) -> DbResult<Option<Stored>> {
    Ok(
        sqlx::query_as("SELECT url, username, password, direct FROM outbound_proxy FOR UPDATE")
            .fetch_optional(ex)
            .await?,
    )
}

pub async fn set<'e>(ex: impl PgExecutor<'e>, p: Option<&Stored>) -> DbResult<()> {
    let Some(p) = p else {
        sqlx::query("DELETE FROM outbound_proxy")
            .execute(ex)
            .await?;
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO outbound_proxy (url, username, password, direct) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO UPDATE SET url = EXCLUDED.url, username = EXCLUDED.username, \
           password = EXCLUDED.password, direct = EXCLUDED.direct, updated_at = now()",
    )
    .bind(&p.url)
    .bind(&p.username)
    .bind(&p.password)
    .bind(&p.direct)
    .execute(ex)
    .await?;
    Ok(())
}

/// For key rotation: false when the password changed meanwhile.
pub async fn replace_sealed<'e>(ex: impl PgExecutor<'e>, old: &str, new: &str) -> DbResult<bool> {
    let r = sqlx::query("UPDATE outbound_proxy SET password = $2 WHERE password = $1")
        .bind(old)
        .bind(new)
        .execute(ex)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// Read the setting and use it in this process. A password that `open`
/// cannot read is left out: the proxy then refuses, and nothing goes around
/// it.
pub async fn apply(pool: &PgPool, open: impl Fn(&str) -> Result<String, String>) -> DbResult<()> {
    let Some(p) = get(pool).await? else {
        if invoker_egress::set(None) {
            tracing::info!("outbound proxy removed");
        }
        return Ok(());
    };
    let password = match p.password.as_deref().map(open) {
        Some(Err(error)) => {
            tracing::error!(%error, "the password of the outbound proxy cannot be decrypted");
            None
        }
        Some(Ok(s)) => Some(s),
        None => None,
    };
    let login = p
        .username
        .as_deref()
        .map(|u| (u, password.as_deref().unwrap_or_default()));
    match invoker_egress::Proxy::new(&p.url, login, &p.direct) {
        Ok(proxy) => {
            let address = proxy.address();
            if invoker_egress::set(Some(proxy)) {
                tracing::info!(address, "outbound proxy in use");
            }
        }
        Err(error) => tracing::error!(%error, "the stored outbound proxy is not valid"),
    }
    Ok(())
}
