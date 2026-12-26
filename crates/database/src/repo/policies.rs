//! Policies that say how an action is approved. The rules themselves are in
//! `invoker_policy`; this module stores policies and collects the facts.

use invoker_patch_engine::Window;
use invoker_policy::{Host, Mode, Rule};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::patches::window_rule;
use crate::{DbError, DbResult};

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct ActionPolicy {
    pub id: Uuid,
    pub name: String,
    /// `service.restart` or `patch.apply`.
    pub action: String,
    /// `recommend` (nothing is carried out), `approval` (a person approves)
    /// or `autonomous` (approved by the policy within its limits).
    pub mode: String,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub environment: Option<String>,
    pub maintenance_window_id: Option<Uuid>,
    pub window_name: Option<String>,
    pub max_per_day: i32,
    /// Approved by this policy in the last 24 hours.
    pub used_today: i64,
    /// `waiting` for a second person, `active`, `rejected` or `disabled`.
    pub status: String,
    #[serde(skip)]
    pub updated_by: Option<Uuid>,
    /// Who last changed it; this person cannot approve it.
    pub updater_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
    pub decider_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub decided_at: Option<OffsetDateTime>,
}

const USED: &str = "(SELECT count(*) FROM decisions d WHERE d.policy_id = p.id \
    AND d.basis = 'policy' AND d.decided_at > now() - interval '1 day')";

fn select() -> String {
    format!(
        "SELECT p.id, p.name, p.action, p.mode, p.group_id, g.name AS group_name, p.environment, \
           p.maintenance_window_id, w.name AS window_name, p.max_per_day, {USED} AS used_today, p.status, \
           p.updated_by, p.updater_name, p.updated_at, p.decider_name, p.decided_at \
         FROM action_policies p LEFT JOIN host_groups g ON g.id = p.group_id \
         LEFT JOIN maintenance_windows w ON w.id = p.maintenance_window_id"
    )
}

pub async fn list(pool: &PgPool) -> DbResult<Vec<ActionPolicy>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY p.status = 'waiting' DESC, lower(p.name)",
        select()
    )))
    .fetch_all(pool)
    .await?)
}

/// One policy, locked against changes by others.
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> DbResult<ActionPolicy> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE p.id = $1 FOR UPDATE OF p",
        select()
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

#[derive(Debug)]
pub struct PolicyInput<'a> {
    pub name: &'a str,
    pub action: &'a str,
    pub mode: &'a str,
    pub group_id: Option<Uuid>,
    pub environment: Option<&'a str>,
    pub maintenance_window_id: Option<Uuid>,
    pub max_per_day: i32,
    pub status: &'a str,
}

/// Create (`id` is `None`) or replace a policy. Either way an earlier
/// approval no longer counts.
pub async fn save(
    conn: &mut PgConnection,
    id: Option<Uuid>,
    p: &PolicyInput<'_>,
    user: (Uuid, &str),
) -> DbResult<Uuid> {
    let sql = if id.is_some() {
        "UPDATE action_policies SET name = $2, action = $3, mode = $4, group_id = $5, environment = $6, \
           maintenance_window_id = $7, max_per_day = $8, status = $9, updated_by = $10, updater_name = $11, \
           updated_at = now(), decider_name = NULL, decided_at = NULL WHERE id = $1 RETURNING id"
    } else {
        "INSERT INTO action_policies (id, name, action, mode, group_id, environment, maintenance_window_id, \
           max_per_day, status, updated_by, updater_name) \
         VALUES (COALESCE($1, gen_random_uuid()), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .bind(p.name)
        .bind(p.action)
        .bind(p.mode)
        .bind(p.group_id)
        .bind(p.environment)
        .bind(p.maintenance_window_id)
        .bind(p.max_per_day)
        .bind(p.status)
        .bind(user.0)
        .bind(user.1)
        .fetch_optional(conn)
        .await
        .map_err(DbError::classify)?
        .ok_or(DbError::NotFound)
}

/// Approve or reject a waiting policy. The caller holds its lock.
pub async fn decide(
    conn: &mut PgConnection,
    id: Uuid,
    approve: bool,
    decider: &str,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE action_policies SET status = $2, decider_name = $3, decided_at = now() \
         WHERE id = $1 AND status = 'waiting'",
    )
    .bind(id)
    .bind(if approve { "active" } else { "rejected" })
    .bind(decider)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn delete(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query("DELETE FROM action_policies WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// The active policies for an action. They stay locked until the transaction
/// ends, so two requests at the same time cannot both use the last approval
/// of the day.
pub async fn active(conn: &mut PgConnection, action: &str) -> DbResult<Vec<Rule>> {
    #[derive(FromRow)]
    struct Row {
        id: Uuid,
        name: String,
        mode: String,
        group_id: Option<Uuid>,
        environment: Option<String>,
        maintenance_window_id: Option<Uuid>,
        max_per_day: i32,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, name, mode, group_id, environment, maintenance_window_id, max_per_day \
         FROM action_policies WHERE action = $1 AND status = 'active' ORDER BY id FOR UPDATE",
    )
    .bind(action)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        // Counted after the lock: a statement does not see what was
        // committed while it waited.
        let used_today: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {USED} FROM action_policies p WHERE p.id = $1"
        )))
        .bind(r.id)
        .fetch_one(&mut *conn)
        .await?;
        let (window_open, closes_at) = match r.maintenance_window_id {
            None => (true, None),
            Some(w) => {
                let w = window_rule(&mut *conn, w).await?;
                let closes_at = Window {
                    days: w.days_of_week.iter().map(|d| *d as u8).collect(),
                    start: w.start_time,
                    duration_minutes: w.duration_minutes.into(),
                    utc_offset_minutes: w.utc_offset_minutes,
                }
                .open_until(OffsetDateTime::now_utc())
                .filter(|_| w.enabled);
                (closes_at.is_some(), closes_at)
            }
        };
        out.push(Rule {
            id: r.id,
            name: r.name,
            mode: Mode::parse(&r.mode).unwrap_or(Mode::Approval),
            group: r.group_id,
            environment: r.environment,
            window_open,
            closes_at,
            max_per_day: r.max_per_day.into(),
            used_today,
        });
    }
    Ok(out)
}

/// What the rules look at, for each host.
pub async fn hosts(conn: &mut PgConnection, ids: &[Uuid]) -> DbResult<Vec<Host>> {
    let rows: Vec<(Option<String>, String, Vec<Uuid>)> = sqlx::query_as(
        "SELECT a.environment, a.criticality, \
           ARRAY(SELECT m.group_id FROM host_group_members m WHERE m.agent_id = a.id) \
         FROM agents a WHERE a.id = ANY ($1)",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(environment, criticality, groups)| Host {
            environment,
            criticality,
            groups,
        })
        .collect())
}

/// The policy that stops a patch job, if one does.
pub async fn blocks_patch_job(conn: &mut PgConnection, job: Uuid) -> DbResult<Option<String>> {
    let rules = active(&mut *conn, "patch.apply").await?;
    if rules.is_empty() {
        return Ok(None);
    }
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT agent_id FROM patch_job_targets WHERE job_id = $1 AND status = 'planned'",
    )
    .bind(job)
    .fetch_all(&mut *conn)
    .await?;
    let hosts = hosts(conn, &ids).await?;
    Ok(invoker_policy::blocked(&rules, &hosts).map(|r| r.name.clone()))
}
