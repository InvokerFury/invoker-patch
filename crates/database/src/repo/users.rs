use serde::Serialize;
// Dynamic SQL in this module is assembled only from compile-time constants;
// all user input is passed as bind parameters.
use sqlx::AssertSqlSafe;
use sqlx::{FromRow, PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

/// A user account without credential material.
#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct User {
    pub id: Uuid,
    #[serde(skip)]
    #[schema(ignore)]
    pub tenant_id: Uuid,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub is_active: bool,
    /// The customer is not paused.
    #[serde(skip)]
    pub tenant_active: bool,
    pub must_change_password: bool,
    pub two_factor_enabled: bool,
    /// Limited to the hosts of `host_group_ids` (none: no host).
    pub restricted_to_groups: bool,
    pub host_group_ids: Vec<Uuid>,
    /// False for an account created by single sign-on that got no password.
    pub has_password: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

const USER_COLS: &str = "id, tenant_id, username, email, display_name, is_active, must_change_password, \
                         EXISTS (SELECT 1 FROM tenants t WHERE t.id = users.tenant_id AND t.is_active) AS tenant_active, \
                         has_password, restricted_to_groups, \
                         ARRAY(SELECT h.group_id FROM user_host_groups h WHERE h.user_id = users.id \
                               ORDER BY h.group_id) AS host_group_ids, last_login_at, created_at, updated_at, \
                         EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = users.id \
                                 AND t.confirmed_at IS NOT NULL) AS two_factor_enabled";

impl User {
    pub fn may_sign_in(&self) -> bool {
        self.is_active && self.tenant_active
    }
}

#[derive(Debug)]
pub struct NewUser<'a> {
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub password_hash: &'a str,
    pub must_change_password: bool,
}

#[derive(Debug, Default)]
pub struct UserUpdate<'a> {
    pub email: Option<Option<&'a str>>,
    pub display_name: Option<Option<&'a str>>,
    pub is_active: Option<bool>,
}

pub async fn create(tx: &mut Transaction<'_, Postgres>, new: &NewUser<'_>) -> DbResult<User> {
    let sql = format!(
        "INSERT INTO users (username, email, display_name, password_hash, must_change_password) \
         VALUES ($1, $2, $3, $4, $5) RETURNING {USER_COLS}"
    );
    sqlx::query_as::<_, User>(AssertSqlSafe(sql))
        .bind(new.username)
        .bind(new.email)
        .bind(new.display_name)
        .bind(new.password_hash)
        .bind(new.must_change_password)
        .fetch_one(&mut **tx)
        .await
        .map_err(DbError::classify)
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<User> {
    let sql = format!("SELECT {USER_COLS} FROM users WHERE id = $1");
    sqlx::query_as::<_, User>(AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

/// Returns the user and password hash for login. Case-insensitive username.
pub async fn find_for_login(pool: &PgPool, username: &str) -> DbResult<Option<(User, String)>> {
    #[derive(FromRow)]
    struct Row {
        #[sqlx(flatten)]
        user: User,
        password_hash: String,
    }
    let sql =
        format!("SELECT {USER_COLS}, password_hash FROM users WHERE lower(username) = lower($1)");
    let row = sqlx::query_as::<_, Row>(AssertSqlSafe(sql))
        .bind(username)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| (r.user, r.password_hash)))
}

pub async fn password_hash(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<String> {
    sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(DbError::NotFound)
}

pub async fn list(pool: &PgPool, search: Option<&str>, page: PageRequest) -> DbResult<Page<User>> {
    let page = page.clamped();
    let pattern = search
        .filter(|s| !s.trim().is_empty())
        .map(|s| like_pattern(s.trim()));
    let sql = format!(
        "SELECT {USER_COLS} FROM users \
         WHERE ($1::text IS NULL OR username ILIKE $1 OR email ILIKE $1 OR display_name ILIKE $1) \
         ORDER BY lower(username) LIMIT $2 OFFSET $3"
    );
    let items = sqlx::query_as::<_, User>(AssertSqlSafe(sql))
        .bind(&pattern)
        .bind(page.limit)
        .bind(page.offset)
        .fetch_all(pool)
        .await?;
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users \
         WHERE ($1::text IS NULL OR username ILIKE $1 OR email ILIKE $1 OR display_name ILIKE $1)",
    )
    .bind(&pattern)
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}

/// Role names of several users, as (user, role) pairs.
pub async fn role_names_of(pool: &PgPool, ids: &[Uuid]) -> DbResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT ur.user_id, r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
         WHERE ur.user_id = ANY($1) ORDER BY r.name",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?)
}

pub async fn update(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    upd: &UserUpdate<'_>,
) -> DbResult<User> {
    let sql = format!(
        "UPDATE users SET \
           email = CASE WHEN $2 THEN $3 ELSE email END, \
           display_name = CASE WHEN $4 THEN $5 ELSE display_name END, \
           is_active = COALESCE($6, is_active), \
           updated_at = now() \
         WHERE id = $1 RETURNING {USER_COLS}"
    );
    sqlx::query_as::<_, User>(AssertSqlSafe(sql))
        .bind(id)
        .bind(upd.email.is_some())
        .bind(upd.email.flatten())
        .bind(upd.display_name.is_some())
        .bind(upd.display_name.flatten())
        .bind(upd.is_active)
        .fetch_optional(&mut **tx)
        .await
        .map_err(DbError::classify)?
        .ok_or(DbError::NotFound)
}

pub async fn set_password(
    db: impl PgExecutor<'_>,
    id: Uuid,
    password_hash: &str,
    must_change: bool,
) -> DbResult<()> {
    let res = sqlx::query(
        "UPDATE users SET password_hash = $2, has_password = TRUE, must_change_password = $3, \
         password_changed_at = now(), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(password_hash)
    .bind(must_change)
    .execute(db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Mark an account whose password nobody knows.
pub async fn clear_password(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<()> {
    sqlx::query("UPDATE users SET has_password = FALSE WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn email_in_use(db: impl PgExecutor<'_>, email: &str) -> DbResult<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1))")
            .bind(email)
            .fetch_one(db)
            .await?,
    )
}

pub async fn record_login(db: impl PgExecutor<'_>, id: Uuid) -> DbResult<()> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Replace a user's role assignments. Unknown role ids fail with a constraint error.
pub async fn set_roles(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    role_ids: &[Uuid],
    granted_by: Option<Uuid>,
) -> DbResult<()> {
    sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND NOT (role_id = ANY($2))")
        .bind(user_id)
        .bind(role_ids)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id, granted_by) \
         SELECT $1, r, $3 FROM unnest($2::uuid[]) AS r ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(role_ids)
    .bind(granted_by)
    .execute(&mut **tx)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

pub async fn role_names(db: impl PgExecutor<'_>, user_id: Uuid) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
         WHERE ur.user_id = $1 ORDER BY r.name",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// What a user limited to host groups can still do. Everything else covers
/// the whole fleet or the platform itself, such as alerts, the audit log,
/// users or the groups that define the limit.
pub const RESTRICTED_PERMISSIONS: &[&str] = &[
    "hosts.read",
    "inventory.read",
    "metrics.read",
    "cves.read",
    "vulnerabilities.read",
    "vulnerabilities.triage",
    "patches.read",
    "patches.plan",
    "patches.approve",
    "patches.execute",
    "reboot.authorize",
    "reports.read",
    "security_events.read",
    "incidents.write",
    "ai.use",
];

/// Union of permission codes from all roles of an active user, without
/// those a user limited to host groups cannot use.
pub async fn permission_codes(db: impl PgExecutor<'_>, user_id: Uuid) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT rp.permission_code FROM user_roles ur \
         JOIN role_permissions rp ON rp.role_id = ur.role_id \
         JOIN users u ON u.id = ur.user_id \
         WHERE ur.user_id = $1 AND u.is_active \
           AND (NOT u.restricted_to_groups OR rp.permission_code = ANY($2))",
    )
    .bind(user_id)
    .bind(RESTRICTED_PERMISSIONS)
    .fetch_all(db)
    .await?)
}

/// Permission codes of the user's roles, before any limit to host groups and
/// also for a disabled user. Use it to decide who may act on an account: the
/// limit can be lifted later.
pub async fn role_permission_codes(
    db: impl PgExecutor<'_>,
    user_id: Uuid,
) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT rp.permission_code FROM user_roles ur \
         JOIN role_permissions rp ON rp.role_id = ur.role_id WHERE ur.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// Hosts a user limited to host groups can see.
pub async fn allowed_hosts(db: impl PgExecutor<'_>, user_id: Uuid) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT m.agent_id FROM user_host_groups u \
         JOIN host_group_members m ON m.group_id = u.group_id WHERE u.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// Limit a user to the hosts of these groups, or lift the limit.
pub async fn set_host_access(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    restricted: bool,
    groups: &[Uuid],
) -> DbResult<()> {
    let n =
        sqlx::query("UPDATE users SET restricted_to_groups = $2, updated_at = now() WHERE id = $1")
            .bind(user_id)
            .bind(restricted)
            .execute(&mut **tx)
            .await?
            .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    sqlx::query("DELETE FROM user_host_groups WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_host_groups (user_id, group_id) SELECT DISTINCT $1::uuid, g FROM unnest($2::uuid[]) g",
    )
    .bind(user_id)
    .bind(groups)
    .execute(&mut **tx)
    .await
    .map_err(DbError::classify)?;
    Ok(())
}

/// Number of active, unlimited users holding the built-in administrator role.
/// Used to refuse changes that would lock everyone out.
pub async fn count_active_admins(db: impl PgExecutor<'_>) -> DbResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(DISTINCT u.id) FROM users u \
         JOIN user_roles ur ON ur.user_id = u.id \
         JOIN roles r ON r.id = ur.role_id \
         WHERE u.is_active AND NOT u.restricted_to_groups AND r.name = 'administrator'",
    )
    .fetch_one(db)
    .await?)
}

pub async fn count(db: impl PgExecutor<'_>) -> DbResult<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await?)
}
