//! Database access: connection pool, embedded migrations and repositories.
//!
//! All queries use bound parameters (no string-built SQL with user input).

use std::time::Duration;

use invoker_config::DatabaseConfig;
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, PgPool};

pub mod repo;
pub mod scope;

pub use sqlx::{PgPool as Pool, Postgres, Transaction};

/// Migrations embedded at compile time from the workspace `migrations/` dir.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("record not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("constraint violated: {0}")]
    Constraint(String),
    #[error(
        "this installation has several customers, but the database role invoker_tenant is missing \
         or not granted to the database user"
    )]
    TenantRole,
    /// A search was ended because it took too long.
    #[error("the search took too long")]
    Timeout,
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl DbError {
    /// Map PostgreSQL constraint errors into typed variants.
    pub fn classify(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &err {
            let constraint = db.constraint().unwrap_or("unknown").to_owned();
            match db.code().as_deref() {
                Some("23505") => return DbError::Conflict(constraint),
                Some("23503") | Some("23514") => return DbError::Constraint(constraint),
                _ => {}
            }
        }
        if matches!(err, sqlx::Error::RowNotFound) {
            return DbError::NotFound;
        }
        DbError::Sqlx(err)
    }
}

pub type DbResult<T> = Result<T, DbError>;

/// Create the connection pool of the worker and the tools, which work for the
/// whole platform. The URL is never logged.
pub async fn connect(cfg: &DatabaseConfig) -> DbResult<PgPool> {
    connect_with(cfg, scope::open(PgPoolOptions::new())).await
}

/// Create the connection pool of the API. It sees a customer's data only
/// inside the scope of a request, see [`scope`].
pub async fn connect_scoped(cfg: &DatabaseConfig) -> DbResult<PgPool> {
    connect_with(cfg, scope::closed(PgPoolOptions::new())).await
}

async fn connect_with(cfg: &DatabaseConfig, options: PgPoolOptions) -> DbResult<PgPool> {
    let opts: PgConnectOptions = cfg
        .url
        .parse::<PgConnectOptions>()?
        .application_name("invoker-patch")
        .log_slow_statements(tracing::log::LevelFilter::Warn, Duration::from_millis(500));
    let pool = options
        .max_connections(cfg.max_connections)
        .min_connections(cfg.min_connections)
        .acquire_timeout(Duration::from_secs(cfg.acquire_timeout_secs))
        .idle_timeout(Duration::from_secs(600))
        .connect_with(opts)
        .await?;
    Ok(pool)
}

pub async fn migrate(pool: &PgPool) -> DbResult<()> {
    MIGRATOR.run(pool).await?;
    let mut conn = pool.acquire().await?;
    Ok(scope::prepare(&mut conn).await?)
}

/// Refuse to run with several customers when the database cannot keep them
/// apart.
pub async fn check_tenants(pool: &PgPool) -> DbResult<()> {
    let mut conn = pool.acquire().await?;
    if scope::is_enforced(&mut conn).await? {
        return Ok(());
    }
    let tenants: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants")
        .fetch_one(&mut *conn)
        .await?;
    if tenants > 1 {
        return Err(DbError::TenantRole);
    }
    tracing::warn!(
        "the database role invoker_tenant is missing or not granted: customers cannot be kept \
         apart by the database, so this installation can only have one"
    );
    Ok(())
}

/// Number of this build's migrations that the database does not have yet.
pub async fn pending_migrations(pool: &PgPool) -> DbResult<usize> {
    let applied: Vec<i64> =
        match sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(pool)
            .await
        {
            Ok(v) => v,
            // An empty database: the table comes with the first migration.
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42P01") => Vec::new(),
            Err(e) => return Err(e.into()),
        };
    Ok(MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration() && !applied.contains(&m.version))
        .count())
}

/// Wait until another process has applied all migrations. Queries that run
/// next to a migration fail, and their locks can make the migration fail.
pub async fn wait_for_migrations(pool: &PgPool, poll: Duration) -> DbResult<()> {
    let mut last = 0;
    loop {
        let pending = pending_migrations(pool).await?;
        if pending == 0 {
            return Ok(());
        }
        if pending != last {
            tracing::info!(pending, "waiting for the API server to apply migrations");
            last = pending;
        }
        tokio::time::sleep(poll).await;
    }
}

/// Readiness probe: a trivial round trip.
pub async fn ping(pool: &PgPool) -> DbResult<()> {
    sqlx::query("SELECT 1").execute(pool).await?;
    Ok(())
}

/// Offset pagination with hard upper bound on page size.
#[derive(Clone, Copy, Debug, Deserialize, utoipa::IntoParams)]
pub struct PageRequest {
    #[serde(default = "PageRequest::default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

impl PageRequest {
    pub const MAX_LIMIT: i64 = 200;
    const fn default_limit() -> i64 {
        50
    }
    pub fn clamped(self) -> Self {
        Self {
            limit: self.limit.clamp(1, Self::MAX_LIMIT),
            offset: self.offset.max(0),
        }
    }
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            limit: Self::default_limit(),
            offset: 0,
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Escape `%`, `_` and `\` for use in an ILIKE pattern.
pub fn like_pattern(term: &str) -> String {
    let mut out = String::with_capacity(term.len() + 2);
    out.push('%');
    for c in term.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_is_clamped() {
        let p = PageRequest {
            limit: 10_000,
            offset: -5,
        }
        .clamped();
        assert_eq!((p.limit, p.offset), (200, 0));
        let p = PageRequest {
            limit: 0,
            offset: 3,
        }
        .clamped();
        assert_eq!((p.limit, p.offset), (1, 3));
    }

    #[test]
    fn like_pattern_escapes_wildcards() {
        assert_eq!(like_pattern("a%b_c\\"), "%a\\%b\\_c\\\\%");
    }
}
