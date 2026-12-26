use serde::Serialize;
// Dynamic SQL in this module is assembled only from compile-time constants;
// all user input is passed as bind parameters.
use sqlx::AssertSqlSafe;
use sqlx::{FromRow, PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Role {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub is_builtin: bool,
    pub permissions: Vec<String>,
    /// Users holding the role.
    pub user_count: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

const ROLE_SELECT: &str = "SELECT r.id, r.name, r.description, r.is_builtin, r.created_at, \
     COALESCE(array_agg(rp.permission_code ORDER BY rp.permission_code) \
              FILTER (WHERE rp.permission_code IS NOT NULL), '{}') AS permissions, \
     (SELECT count(*) FROM user_roles ur WHERE ur.role_id = r.id) AS user_count \
     FROM roles r LEFT JOIN role_permissions rp ON rp.role_id = r.id";

pub async fn list(pool: &PgPool) -> DbResult<Vec<Role>> {
    let sql = format!("{ROLE_SELECT} GROUP BY r.id ORDER BY r.is_builtin DESC, r.name");
    Ok(sqlx::query_as::<_, Role>(AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?)
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<Role> {
    let sql = format!("{ROLE_SELECT} WHERE r.id = $1 GROUP BY r.id");
    sqlx::query_as::<_, Role>(AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

pub async fn get_by_name(db: impl PgExecutor<'_>, name: &str) -> DbResult<Role> {
    let sql = format!("{ROLE_SELECT} WHERE r.name = $1 GROUP BY r.id");
    sqlx::query_as::<_, Role>(AssertSqlSafe(sql))
        .bind(name)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

/// Aggregated permission codes of the given roles. Missing ids are ignored by
/// the query; callers check existence separately with [`existing_ids`].
pub async fn permission_codes_of(
    db: impl PgExecutor<'_>,
    role_ids: &[Uuid],
) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT permission_code FROM role_permissions WHERE role_id = ANY($1)",
    )
    .bind(role_ids)
    .fetch_all(db)
    .await?)
}

pub async fn existing_ids(db: impl PgExecutor<'_>, role_ids: &[Uuid]) -> DbResult<Vec<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM roles WHERE id = ANY($1)")
            .bind(role_ids)
            .fetch_all(db)
            .await?,
    )
}

pub async fn create(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    description: &str,
    permissions: &[String],
) -> DbResult<Uuid> {
    // The index only compares the roles of one customer.
    let builtin: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM roles WHERE is_builtin AND name = $1)")
            .bind(name)
            .fetch_one(&mut **tx)
            .await?;
    if builtin {
        return Err(DbError::Conflict("roles_name_uq".into()));
    }
    let id: Uuid =
        sqlx::query_scalar("INSERT INTO roles (name, description) VALUES ($1, $2) RETURNING id")
            .bind(name)
            .bind(description)
            .fetch_one(&mut **tx)
            .await
            .map_err(DbError::classify)?;
    set_permissions(tx, id, permissions).await?;
    Ok(id)
}

/// Replace a custom role's permissions. Built-in roles are immutable.
pub async fn update(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    description: Option<&str>,
    permissions: Option<&[String]>,
) -> DbResult<()> {
    let builtin: Option<bool> = sqlx::query_scalar("SELECT is_builtin FROM roles WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    match builtin {
        None => return Err(DbError::NotFound),
        Some(true) => return Err(DbError::Constraint("builtin_role_immutable".into())),
        Some(false) => {}
    }
    sqlx::query("SELECT 1 FROM roles WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    if let Some(d) = description {
        sqlx::query("UPDATE roles SET description = $2, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(d)
            .execute(&mut **tx)
            .await
            .map_err(DbError::classify)?;
    }
    if let Some(p) = permissions {
        set_permissions(tx, id, p).await?;
    }
    Ok(())
}

async fn set_permissions(
    tx: &mut Transaction<'_, Postgres>,
    role_id: Uuid,
    permissions: &[String],
) -> DbResult<()> {
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_code) \
         SELECT $1, p FROM unnest($2::text[]) AS p",
    )
    .bind(role_id)
    .bind(permissions)
    .execute(&mut **tx)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Delete a custom role that is not assigned to anyone.
pub async fn delete(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> DbResult<()> {
    let res = sqlx::query("DELETE FROM roles WHERE id = $1 AND NOT is_builtin")
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(DbError::classify)?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn all_permission_codes(pool: &PgPool) -> DbResult<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT code FROM permissions ORDER BY code")
            .fetch_all(pool)
            .await?,
    )
}
