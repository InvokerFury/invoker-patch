//! Host groups and environments: used to filter hosts and reports and to
//! route alerts. A host can belong to several groups.

use invoker_agent_protocol::health::HealthCheck;
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostGroup {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    /// Enrolled (not revoked) hosts in the group.
    pub host_count: i64,
    /// Checked on each host before and after patching, at most 20:
    /// `{"kind": "service", "name": "nginx"}` or `{"kind": "port", "port": 443}`.
    #[schema(value_type = Vec<Object>)]
    pub health_checks: Json<Vec<HealthCheck>>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

const SELECT: &str = "SELECT g.id, g.name, g.description, \
    (SELECT count(*) FROM host_group_members m JOIN agents a ON a.id = m.agent_id \
     WHERE m.group_id = g.id AND a.status <> 'revoked') AS host_count, g.health_checks, \
    g.created_at, g.updated_at FROM host_groups g";

/// `production`, `staging`, ...: lowercase letter first, then letters,
/// digits, `-` or `_`, at most 32 characters (matches the column check).
pub fn valid_environment(e: &str) -> bool {
    let mut chars = e.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && e.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub async fn list(pool: &PgPool) -> DbResult<Vec<HostGroup>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} ORDER BY lower(g.name)"
    )))
    .fetch_all(pool)
    .await?)
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> DbResult<HostGroup> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE g.id = $1")))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound)
}

pub async fn create(conn: &mut PgConnection, name: &str, description: &str) -> DbResult<Uuid> {
    sqlx::query_scalar("INSERT INTO host_groups (name, description) VALUES ($1, $2) RETURNING id")
        .bind(name)
        .bind(description)
        .fetch_one(conn)
        .await
        .map_err(DbError::classify)
}

pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    description: &str,
) -> DbResult<()> {
    let n = sqlx::query(
        "UPDATE host_groups SET name = $2, description = $3, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(name)
    .bind(description)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn set_health_checks(
    conn: &mut PgConnection,
    id: Uuid,
    checks: &[HealthCheck],
) -> DbResult<()> {
    let n =
        sqlx::query("UPDATE host_groups SET health_checks = $2, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(Json(checks))
            .execute(conn)
            .await?
            .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Delete a group. Alert rules that named it stop matching on it (the id
/// is removed from them), so a rule never silently widens to "any group":
/// a rule left with no groups is disabled. Returns the rules disabled.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<Vec<String>> {
    // Without its group the report would cover every host.
    let used: Option<String> =
        sqlx::query_scalar("SELECT name FROM report_schedules WHERE group_id = $1 LIMIT 1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the scheduled report \"{name}\" covers this group; change or delete it first"
        )));
    }
    let used: Option<String> =
        sqlx::query_scalar("SELECT name FROM patch_schedules WHERE group_id = $1 LIMIT 1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the patch schedule \"{name}\" patches this group; change or delete it first"
        )));
    }
    let used: Option<String> =
        sqlx::query_scalar("SELECT name FROM action_policies WHERE group_id = $1 LIMIT 1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the policy \"{name}\" covers this group; change or delete it first"
        )));
    }
    let used: Option<String> =
        sqlx::query_scalar("SELECT name FROM service_checks WHERE group_id = $1 LIMIT 1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the service check \"{name}\" runs on this group; change or delete it first"
        )));
    }
    // Its hosts would alert at other limits without a word.
    let used: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM alert_limits WHERE group_id = $1)")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
    if used {
        return Err(DbError::Conflict(
            "this group has its own alert limits; remove them first".into(),
        ));
    }
    // Its hosts would lose their maintenance without a word.
    let used: Option<String> = sqlx::query_scalar(
        "SELECT name FROM maintenance_periods WHERE $1 = ANY(group_ids) \
           AND (ends_at IS NULL OR ends_at > now()) LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(name) = used {
        return Err(DbError::Conflict(format!(
            "the maintenance \"{name}\" covers this group; change or delete it first"
        )));
    }
    // The messages about its hosts would come one by one again.
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_dependencies WHERE $1 = ANY(group_ids))",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if used {
        return Err(DbError::Conflict(
            "an alert dependency names this group; change or delete it first".into(),
        ));
    }
    let disabled: Vec<Option<String>> = sqlx::query_scalar(
        "UPDATE alert_rules SET group_ids = array_remove(group_ids, $1), \
           enabled = CASE WHEN group_ids = ARRAY[$1]::uuid[] THEN FALSE ELSE enabled END, \
           updated_at = now() \
         WHERE $1 = ANY(group_ids) \
         RETURNING CASE WHEN cardinality(group_ids) = 0 THEN name END",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let disabled = disabled.into_iter().flatten().collect();
    let n = sqlx::query("DELETE FROM host_groups WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(disabled)
}

/// Replace the group's members. Returns (added, removed).
pub async fn set_members(
    conn: &mut PgConnection,
    id: Uuid,
    agent_ids: &[Uuid],
) -> DbResult<(u64, u64)> {
    let removed = sqlx::query(
        "DELETE FROM host_group_members WHERE group_id = $1 AND NOT (agent_id = ANY($2))",
    )
    .bind(id)
    .bind(agent_ids)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let added = sqlx::query(
        "INSERT INTO host_group_members (group_id, agent_id) \
         SELECT $1, x FROM unnest($2::uuid[]) x ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(agent_ids)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    Ok((added, removed))
}

/// Replace a host's groups. Returns (added, removed).
pub async fn set_host_groups(
    conn: &mut PgConnection,
    agent_id: Uuid,
    group_ids: &[Uuid],
) -> DbResult<(u64, u64)> {
    let removed = sqlx::query(
        "DELETE FROM host_group_members WHERE agent_id = $1 AND NOT (group_id = ANY($2))",
    )
    .bind(agent_id)
    .bind(group_ids)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let added = sqlx::query(
        "INSERT INTO host_group_members (group_id, agent_id) \
         SELECT x, $1 FROM unnest($2::uuid[]) x ON CONFLICT DO NOTHING",
    )
    .bind(agent_id)
    .bind(group_ids)
    .execute(conn)
    .await
    .map_err(DbError::classify)?
    .rows_affected();
    Ok((added, removed))
}

pub async fn set_environment(
    conn: &mut PgConnection,
    agent_id: Uuid,
    environment: Option<&str>,
) -> DbResult<bool> {
    Ok(
        sqlx::query("UPDATE agents SET environment = $2, updated_at = now() WHERE id = $1")
            .bind(agent_id)
            .bind(environment)
            .execute(conn)
            .await
            .map_err(DbError::classify)?
            .rows_affected()
            == 1,
    )
}

/// Ids in `ids` that are not host groups.
pub async fn unknown_groups(conn: &mut PgConnection, ids: &[Uuid]) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT x FROM unnest($1::uuid[]) x WHERE NOT EXISTS (SELECT 1 FROM host_groups g WHERE g.id = x)",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?)
}

/// Ids in `ids` that are not hosts.
pub async fn unknown_hosts(conn: &mut PgConnection, ids: &[Uuid]) -> DbResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT x FROM unnest($1::uuid[]) x WHERE NOT EXISTS (SELECT 1 FROM agents a WHERE a.id = x)",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?)
}

/// Environments in use on the hosts in `allowed` (all hosts: `None`).
pub async fn environments(pool: &PgPool, allowed: Option<&[Uuid]>) -> DbResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT environment FROM agents WHERE environment IS NOT NULL \
           AND ($1::uuid[] IS NULL OR id = ANY($1)) ORDER BY 1",
    )
    .bind(allowed)
    .fetch_all(pool)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::valid_environment;

    #[test]
    fn environment_names() {
        for ok in ["production", "staging", "dr-site_2", "x"] {
            assert!(valid_environment(ok), "{ok}");
        }
        for bad in ["", "Prod", "1prod", "prod env", "-x", &"a".repeat(33)] {
            assert!(!valid_environment(bad), "{bad}");
        }
    }
}
