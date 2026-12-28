//! Docker containers and images reported by agents.

use invoker_agent_protocol::docker::DockerReport;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DbError, DbResult, Page, PageRequest, like_pattern};

/// Restarting in a loop, or running but failing its own health check. Same
/// rule as `Container::has_problem` in the agent protocol.
pub const PROBLEM: &str = "(c.state = 'restarting' OR (c.state = 'running' AND c.health IS NOT DISTINCT FROM 'unhealthy'))";

fn time(unix: i64) -> Option<OffsetDateTime> {
    // Reproducible builds have no date: 0 or the year 1.
    (unix > 0)
        .then(|| OffsetDateTime::from_unix_timestamp(unix).ok())
        .flatten()
}

/// Stores a report. Without Docker everything is removed; when Docker did
/// not answer, the rows of the report before stay and the error is kept.
pub(crate) async fn replace(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    report: Option<&DockerReport>,
) -> DbResult<()> {
    if let Some(e) = report.and_then(|r| r.error.as_deref()) {
        sqlx::query(
            "UPDATE agents SET docker_reported_at = now(), docker_error = $2 WHERE id = $1",
        )
        .bind(agent_id)
        .bind(e)
        .execute(&mut **tx)
        .await?;
        return Ok(());
    }
    let none = DockerReport::default();
    let r = report.unwrap_or(&none);
    sqlx::query(
        "UPDATE agents SET docker_reported_at = CASE WHEN $2 THEN now() END, docker_version = $3, \
           docker_error = NULL WHERE id = $1 AND ($2 OR docker_reported_at IS NOT NULL)",
    )
    .bind(agent_id)
    .bind(report.is_some())
    .bind(report.map(|r| r.version.as_str()))
    .execute(&mut **tx)
    .await?;

    let ids: Vec<&str> = r.containers.iter().map(|c| c.id.as_str()).collect();
    sqlx::query("DELETE FROM host_containers WHERE agent_id = $1 AND container_id <> ALL($2)")
        .bind(agent_id)
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    // unnest() flattens nested arrays, so each list travels as one text.
    // Validated text contains no control characters.
    let col = |f: fn(&invoker_agent_protocol::docker::Container) -> Option<&str>| {
        r.containers
            .iter()
            .map(|c| f(c).map(str::to_owned))
            .collect::<Vec<Option<String>>>()
    };
    sqlx::query(
        "INSERT INTO host_containers AS h (agent_id, container_id, name, image, image_id, state, \
           health, project, ports, created_at) \
         SELECT DISTINCT ON (c.id) $1, c.id, c.name, c.image, c.image_id, c.state, c.health, \
           c.project, string_to_array(c.ports, E'\\n'), c.created_at \
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], \
           $8::text[], $9::text[], $10::timestamptz[]) \
           AS c(id, name, image, image_id, state, health, project, ports, created_at) \
         ON CONFLICT (agent_id, container_id) DO UPDATE SET \
           name = EXCLUDED.name, image = EXCLUDED.image, image_id = EXCLUDED.image_id, \
           state = EXCLUDED.state, health = EXCLUDED.health, project = EXCLUDED.project, \
           ports = EXCLUDED.ports, created_at = EXCLUDED.created_at, \
           since = CASE WHEN (h.state, h.health) IS NOT DISTINCT FROM (EXCLUDED.state, EXCLUDED.health) \
             THEN h.since ELSE now() END \
         WHERE (h.name, h.image, h.image_id, h.state, h.health, h.project, h.ports, h.created_at) \
           IS DISTINCT FROM (EXCLUDED.name, EXCLUDED.image, EXCLUDED.image_id, EXCLUDED.state, \
             EXCLUDED.health, EXCLUDED.project, EXCLUDED.ports, EXCLUDED.created_at)",
    )
    .bind(agent_id)
    .bind(&ids)
    .bind(col(|c| Some(&c.name)))
    .bind(col(|c| Some(&c.image)))
    .bind(col(|c| Some(&c.image_id)))
    .bind(col(|c| Some(c.state.as_str())))
    .bind(col(|c| c.health.map(|h| h.as_str())))
    .bind(col(|c| c.project.as_deref()))
    .bind(
        r.containers
            .iter()
            .map(|c| c.ports.join("\n"))
            .collect::<Vec<_>>(),
    )
    .bind(
        r.containers
            .iter()
            .map(|c| time(c.created_at))
            .collect::<Vec<_>>(),
    )
    .execute(&mut **tx)
    .await?;

    let ids: Vec<&str> = r.images.iter().map(|i| i.id.as_str()).collect();
    sqlx::query("DELETE FROM host_images WHERE agent_id = $1 AND image_id <> ALL($2)")
        .bind(agent_id)
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO host_images AS h (agent_id, image_id, tags, size_bytes, created_at) \
         SELECT DISTINCT ON (i.id) $1, i.id, string_to_array(i.tags, E'\\n'), i.size, i.created_at \
         FROM unnest($2::text[], $3::text[], $4::bigint[], $5::timestamptz[]) \
           AS i(id, tags, size, created_at) \
         ON CONFLICT (agent_id, image_id) DO UPDATE SET tags = EXCLUDED.tags, \
           size_bytes = EXCLUDED.size_bytes, created_at = EXCLUDED.created_at \
         WHERE (h.tags, h.size_bytes, h.created_at) \
           IS DISTINCT FROM (EXCLUDED.tags, EXCLUDED.size_bytes, EXCLUDED.created_at)",
    )
    .bind(agent_id)
    .bind(&ids)
    .bind(
        r.images
            .iter()
            .map(|i| i.tags.join("\n"))
            .collect::<Vec<_>>(),
    )
    .bind(r.images.iter().map(|i| i.size_bytes).collect::<Vec<_>>())
    .bind(
        r.images
            .iter()
            .map(|i| time(i.created_at))
            .collect::<Vec<_>>(),
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Container {
    pub agent_id: Uuid,
    pub hostname: String,
    pub container_id: String,
    pub name: String,
    /// As given when the container was created; an image id once the tag has
    /// moved to a newer image.
    pub image: String,
    /// When the image was built; null when unknown.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub image_created_at: Option<OffsetDateTime>,
    /// `created`, `running`, `paused`, `restarting`, `removing`, `exited` or `dead`.
    pub state: String,
    /// `starting`, `healthy` or `unhealthy`; null without a health check.
    pub health: Option<String>,
    /// Restarting in a loop, or failing its health check.
    pub problem: bool,
    /// Docker Compose project.
    pub project: Option<String>,
    pub ports: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub created_at: Option<OffsetDateTime>,
    /// When this state and health were first reported.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub since: OffsetDateTime,
    /// Percent of all processor time of the host, in the newest sample.
    /// Null, like the ones below, when the container does not run, the agent
    /// is older than 0.8, or the reader may not see metrics.
    pub cpu: Option<f32>,
    /// Without file cache.
    pub memory_bytes: Option<i64>,
    /// Null for a container without a limit.
    pub memory_limit_bytes: Option<i64>,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Image {
    pub image_id: String,
    pub tags: Vec<String>,
    pub size_bytes: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub created_at: Option<OffsetDateTime>,
    /// Containers on this host that use it, running or not.
    pub containers: i64,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct HostDocker {
    /// Null when the host has no Docker, or an agent that does not report it.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub reported_at: Option<OffsetDateTime>,
    pub version: Option<String>,
    /// Why Docker did not answer last time; the lists are then older.
    pub error: Option<String>,
    /// Containers with a problem first.
    pub containers: Vec<Container>,
    pub images: Vec<Image>,
}

/// The newest figures of containers, not older than `$1` seconds; none when it
/// is NULL. `$2`: only of these hosts, or NULL.
const USAGE: &str = "WITH usage AS MATERIALIZED ( \
    SELECT l.agent_id, u.id, u.cpu, u.memory_bytes, u.memory_limit_bytes \
    FROM host_metrics_latest l, jsonb_to_recordset(l.sample->'containers') \
      AS u(id text, cpu real, memory_bytes bigint, memory_limit_bytes bigint) \
    WHERE l.sampled_at > now() - make_interval(secs => $1) AND ($2::uuid[] IS NULL OR l.agent_id = ANY($2)))";

fn columns() -> String {
    format!(
        "c.agent_id, a.hostname, c.container_id, c.name, c.image, i.created_at AS image_created_at, \
         c.state, c.health, {PROBLEM} AS problem, c.project, c.ports, c.created_at, c.since, \
         u.cpu, u.memory_bytes, u.memory_limit_bytes \
         FROM host_containers c JOIN agents a ON a.id = c.agent_id \
         LEFT JOIN host_images i ON i.agent_id = c.agent_id AND i.image_id = c.image_id \
         LEFT JOIN usage u ON u.agent_id = c.agent_id AND u.id = c.container_id AND c.state IN ('running', 'paused')"
    )
}

/// `usage_secs`: how old the figures of containers may be; `None` leaves them
/// out.
pub async fn host(pool: &PgPool, agent_id: Uuid, usage_secs: Option<i64>) -> DbResult<HostDocker> {
    let (reported_at, version, error) = sqlx::query_as(
        "SELECT docker_reported_at, docker_version, docker_error FROM agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)?;
    let containers = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{USAGE} SELECT {} WHERE c.agent_id = ANY($2) ORDER BY problem DESC, c.state <> 'running', c.name",
        columns()
    )))
    .bind(usage_secs.map(|s| s as f64))
    .bind(&[agent_id][..])
    .fetch_all(pool)
    .await?;
    let images = sqlx::query_as(
        "SELECT i.image_id, i.tags, i.size_bytes, i.created_at, \
           (SELECT count(*) FROM host_containers c WHERE c.agent_id = i.agent_id \
             AND c.image_id = i.image_id) AS containers \
         FROM host_images i WHERE i.agent_id = $1 ORDER BY i.tags, i.image_id",
    )
    .bind(agent_id)
    .fetch_all(pool)
    .await?;
    Ok(HostDocker {
        reported_at,
        version,
        error,
        containers,
        images,
    })
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct ContainerFilter {
    /// Part of the container's name, image, Compose project or host name.
    pub search: Option<String>,
    /// `problem`, `running` or `stopped`.
    pub status: Option<String>,
    /// `cpu` or `memory`: the highest use first, instead of problems.
    pub sort: Option<String>,
}

pub const SORTS: &[&str] = &["cpu", "memory"];

pub const STATUSES: &[&str] = &["problem", "running", "stopped"];

pub async fn list(
    pool: &PgPool,
    f: &ContainerFilter,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
    usage_secs: Option<i64>,
) -> DbResult<Page<Container>> {
    let page = page.clamped();
    let pattern = f
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(like_pattern);
    let filter = format!(
        "a.status = 'active' AND ($2::uuid[] IS NULL OR a.id = ANY($2)) \
         AND ($3::text IS NULL OR c.name ILIKE $3 OR c.image ILIKE $3 OR c.project ILIKE $3 \
           OR a.hostname ILIKE $3) \
         AND CASE $4::text WHEN 'problem' THEN {PROBLEM} WHEN 'running' THEN c.state = 'running' \
           WHEN 'stopped' THEN c.state IN ('created', 'exited', 'dead') ELSE true END"
    );
    let order = match f.sort.as_deref() {
        Some("cpu") => "u.cpu DESC NULLS LAST, ",
        Some("memory") => "u.memory_bytes DESC NULLS LAST, ",
        _ => "",
    };
    let usage_secs = usage_secs.map(|s| s as f64);
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{USAGE} SELECT {} WHERE {filter} \
         ORDER BY {order}problem DESC, c.name, lower(a.hostname), c.container_id LIMIT $5 OFFSET $6",
        columns()
    )))
    .bind(usage_secs)
    .bind(allowed)
    .bind(&pattern)
    .bind(f.status.as_deref())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM host_containers c JOIN agents a ON a.id = c.agent_id WHERE {filter}"
    )))
    .bind(usage_secs)
    .bind(allowed)
    .bind(&pattern)
    .bind(f.status.as_deref())
    .fetch_one(pool)
    .await?;
    Ok(Page {
        items,
        total,
        limit: page.limit,
        offset: page.offset,
    })
}
