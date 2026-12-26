//! The customers of the installation. Only code that runs for the whole
//! platform can list or change them.

use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::scope::DEFAULT_TENANT;
use crate::{DbError, DbResult};

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Tenant {
    pub id: Uuid,
    pub name: String,
    /// While a customer is paused nobody of it can sign in, and nothing new
    /// runs on its hosts. They keep reporting.
    pub is_active: bool,
    /// The customer that runs this installation.
    pub is_operator: bool,
    pub users: i64,
    pub hosts: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

const SELECT: &str = "SELECT t.id, t.name, t.is_active, t.id = $1 AS is_operator, t.created_at, \
     (SELECT count(*) FROM users u WHERE u.tenant_id = t.id AND u.is_active) AS users, \
     (SELECT count(*) FROM agents a WHERE a.tenant_id = t.id AND a.status = 'active') AS hosts \
     FROM tenants t";

pub async fn list(db: impl PgExecutor<'_>) -> DbResult<Vec<Tenant>> {
    let sql = format!("{SELECT} ORDER BY t.id <> $1, lower(t.name)");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(DEFAULT_TENANT)
        .fetch_all(db)
        .await?)
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<Tenant> {
    let sql = format!("{SELECT} WHERE t.id = $2");
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(DEFAULT_TENANT)
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

pub async fn find_by_name(db: impl PgExecutor<'_>, name: &str) -> DbResult<Uuid> {
    sqlx::query_scalar("SELECT id FROM tenants WHERE lower(name) = lower($1)")
        .bind(name)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

pub async fn create(conn: &mut PgConnection, name: &str) -> DbResult<Uuid> {
    sqlx::query_scalar("INSERT INTO tenants (name) VALUES ($1) RETURNING id")
        .bind(name)
        .fetch_one(conn)
        .await
        .map_err(DbError::classify)
}

pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    name: Option<&str>,
    is_active: Option<bool>,
) -> DbResult<()> {
    let n = sqlx::query(
        "UPDATE tenants SET name = COALESCE($2, name), is_active = COALESCE($3, is_active) WHERE id = $1",
    )
    .bind(id)
    .bind(name)
    .bind(is_active)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn is_active(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<bool> {
    Ok(
        sqlx::query_scalar("SELECT COALESCE((SELECT is_active FROM tenants WHERE id = $1), FALSE)")
            .bind(id)
            .fetch_one(db)
            .await?,
    )
}
