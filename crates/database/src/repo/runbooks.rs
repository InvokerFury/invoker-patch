//! Runbooks and their runs. The platform brings some runbooks of its own;
//! the others belong to a customer and keep every version. A run stores the
//! steps as they were asked for, so a later change of the runbook does not
//! change what was approved.

use std::sync::LazyLock;

use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation};
use invoker_agent_protocol::runbook::{MAX_STEPS, Step, StepResult};
use invoker_agent_protocol::services::{ServiceName, kept_on, refused_in_runbook};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::decisions::{self, By, NewDecision};
use super::patches::enqueue_approved;
use crate::{DbError, DbResult, Page, PageRequest};

/// Stands in the steps of a runbook where each run names its service.
pub const SERVICE: &str = "{service}";

/// As for restarts: an approval is for now.
const COLLECT_WITHIN: Duration = Duration::hours(1);
/// Ten steps with at most six minutes each, and some room.
const LOST_AFTER: Duration = Duration::hours(2);
/// Requests nobody decided are closed after this many days.
const DECIDE_WITHIN_DAYS: i32 = 7;

// ------------------------------------------------------------------- steps

fn is_service_field(key: &str) -> bool {
    matches!(key, "service" | "name")
}

/// Whether a run has to name a service.
pub fn needs_service(steps: &Value) -> bool {
    match steps {
        Value::Array(a) => a.iter().any(needs_service),
        Value::Object(o) => o
            .iter()
            .any(|(k, v)| (is_service_field(k) && v == SERVICE) || needs_service(v)),
        _ => false,
    }
}

fn fill(steps: &mut Value, service: &str) {
    match steps {
        Value::Array(a) => a.iter_mut().for_each(|v| fill(v, service)),
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                if is_service_field(k) && v == SERVICE {
                    *v = json!(service);
                } else {
                    fill(v, service);
                }
            }
        }
        _ => {}
    }
}

/// The steps with their service, checked as the agent checks them. The text
/// of an error is for the person who asked.
pub fn resolve(steps: &Value, service: Option<&ServiceName>) -> Result<Vec<Step>, String> {
    let mut steps = steps.clone();
    match service {
        Some(s) => fill(&mut steps, s.as_str()),
        None if needs_service(&steps) => return Err("this runbook needs a service".into()),
        None => {}
    }
    let Value::Array(items) = steps else {
        return Err("steps must be a list".into());
    };
    if items.is_empty() || items.len() > MAX_STEPS {
        return Err(format!("a runbook has 1 to {MAX_STEPS} steps"));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        let step: Step =
            serde_json::from_value(item).map_err(|e| format!("step {}: {e}", i + 1))?;
        if let Step::RestartService { service } = &step
            && let Some(why) = refused_in_runbook(service.as_str())
        {
            return Err(format!(
                "step {}: {} is not restarted from here: {why}",
                i + 1,
                service.as_str()
            ));
        }
        if let Some(service) = step.switches()
            && let Some(why) = kept_on(service.as_str())
        {
            return Err(format!(
                "step {}: {} is not turned on or off from here: {why}",
                i + 1,
                service.as_str()
            ));
        }
        out.push(step);
    }
    Ok(out)
}

/// Check the steps of a runbook that may leave the service open.
pub fn check_template(steps: &Value) -> Result<Vec<Step>, String> {
    let any = ServiceName::try_from("example".to_owned()).map_err(|e| e.to_string())?;
    resolve(steps, Some(&any))
}

pub fn changes_host(steps: &[Step]) -> bool {
    steps.iter().any(Step::changes_host)
}

/// Whether the steps change more than a restart does.
pub fn repairs(steps: &[Step]) -> bool {
    steps.iter().any(Step::repairs)
}

/// The services that the steps change.
pub fn touched(steps: &[Step]) -> Vec<String> {
    steps
        .iter()
        .filter_map(|s| match s {
            Step::RestartService { service } => Some(service),
            _ => s.switches(),
        })
        .map(|s| s.as_str().to_owned())
        .collect()
}

/// What the steps change, for the person who decides.
pub fn effects(steps: &[Step]) -> String {
    let all: Vec<String> = steps
        .iter()
        .filter_map(|s| match s {
            Step::RestartService { service } => Some(format!("restarts {}", service.as_str())),
            Step::TurnOffService { service } => Some(format!("turns off {}", service.as_str())),
            Step::TurnOnService { service } => Some(format!("turns on {}", service.as_str())),
            Step::CleanPackageCache {} => Some("deletes downloaded packages".into()),
            Step::TrimJournal {} => Some("deletes old lines of the system log".into()),
            Step::SyncClock {} => Some("sets the clock".into()),
            _ => None,
        })
        .collect();
    all.join(", ")
}

// ----------------------------------------------------------------- runbooks

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Runbook {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub version: i32,
    /// Comes with the platform and cannot be changed.
    pub builtin: bool,
    /// Each with `step` and its fields. `{service}` stands where a run names
    /// the service.
    #[schema(value_type = Vec<Object>)]
    pub steps: Value,
    /// Whether a run has to name a service.
    pub needs_service: bool,
    /// Whether a run changes the host, so that a second person or a policy
    /// decides.
    pub changes_host: bool,
    pub updater_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub updated_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    name: String,
    description: String,
    version: i32,
    steps: Json<Value>,
    updater_name: String,
    updated_at: OffsetDateTime,
}

impl From<Row> for Runbook {
    fn from(r: Row) -> Self {
        Runbook {
            id: r.id,
            needs_service: needs_service(&r.steps),
            // What this version cannot read counts as a change.
            changes_host: check_template(&r.steps).map_or(true, |s| changes_host(&s)),
            name: r.name,
            description: r.description,
            version: r.version,
            builtin: false,
            steps: r.steps.0,
            updater_name: Some(r.updater_name),
            updated_at: Some(r.updated_at),
        }
    }
}

const fn library_id(n: u128) -> Uuid {
    Uuid::from_u128(0x1_0000 + n)
}

/// Runbooks of the platform that the advice about problems offers.
pub const LOOK: Uuid = library_id(1);
pub const RECOVER: Uuid = library_id(2);
pub const BUSY: Uuid = library_id(3);
pub const SPACE: Uuid = library_id(4);
pub const TURN_OFF: Uuid = library_id(9);
pub const MAKE_ROOM: Uuid = library_id(11);
pub const CLOCK: Uuid = library_id(12);

/// Runbooks of the platform. Raise the version when the steps change.
static LIBRARY: LazyLock<Vec<Runbook>> = LazyLock::new(|| {
    let log = |service: &str, lines: u16| json!({"step": "service_log", "service": service, "lines": lines});
    let status = |service: &str| json!({"step": "service_status", "service": service});
    let test = |program: &str| json!({"step": "test_config", "program": program});
    let runs =
        |service: &str| json!({"step": "check", "check": {"kind": "service", "name": service}});
    let usage = |directory: &str| json!({"step": "disk_usage", "directory": directory});
    let top = || json!({"step": "top_processes"});
    [
        (
            1,
            "Look into a service",
            "State and newest log lines of a service, and what uses the host most.",
            json!([status(SERVICE), log(SERVICE, 200), top()]),
        ),
        (
            2,
            "Recover a service",
            "Keeps the log from before, restarts the service and checks that it runs.",
            json!([
                status(SERVICE),
                log(SERVICE, 200),
                {"step": "restart_service", "service": SERVICE},
                runs(SERVICE),
                log(SERVICE, 50)
            ]),
        ),
        (
            3,
            "High CPU or memory",
            "The processes with the highest use, twice, and what systemd-oomd stopped for lack of memory.",
            json!([top(), log("systemd-oomd", 50), top()]),
        ),
        (
            4,
            "Disk is filling up",
            "The largest directories, and whether the rotation of logs worked. Nothing is deleted.",
            json!([
                usage("/var/log"),
                usage("/var"),
                usage("/home"),
                log("logrotate", 50)
            ]),
        ),
        (
            5,
            "Nginx",
            "Checks the configuration, the service and its log.",
            json!([status("nginx"), log("nginx", 100), test("nginx"), runs("nginx")]),
        ),
        (
            6,
            "PHP-FPM",
            "Checks the configuration, the service and its log. Name the service: it carries the version on Debian and Ubuntu.",
            json!([status(SERVICE), log(SERVICE, 100), test("php_fpm"), top()]),
        ),
        (
            7,
            "Database service",
            "State, log, processes and disk use of a database. It does not sign in to the database.",
            json!([status(SERVICE), log(SERVICE, 200), top(), usage("/var/lib")]),
        ),
        (
            8,
            "Restart Nginx safely",
            "Tests the configuration and restarts Nginx only when it is valid, then checks that it runs.",
            json!([
                test("nginx"),
                {"step": "restart_service", "service": "nginx"},
                runs("nginx")
            ]),
        ),
        (
            9,
            "Turn off a failed service",
            "Keeps the log, then stops the service from starting with the host. For a service that this host does not need or cannot run. Refused while it runs. Nothing is removed.",
            json!([
                status(SERVICE),
                log(SERVICE, 100),
                {"step": "turn_off_service", "service": SERVICE}
            ]),
        ),
        (
            10,
            "Turn on a service",
            "Starts a service, now and with the host, and checks that it runs. The way back from turning it off.",
            json!([
                {"step": "turn_on_service", "service": SERVICE},
                runs(SERVICE),
                log(SERVICE, 50)
            ]),
        ),
        (
            11,
            "Make room on the disk",
            "Deletes downloaded packages, which can be downloaded again, and the oldest lines of the system log until 500 MB are left. Log lines are gone for good: copy them first if you have to keep them.",
            json!([{"step": "clean_package_cache"}, {"step": "trim_journal"}]),
        ),
        (
            12,
            "Set the clock right",
            "Turns on the synchronization with the time servers that the host is set up for, and waits until it works.",
            json!([{"step": "sync_clock"}]),
        ),
    ]
    .into_iter()
    .map(|(n, name, description, steps)| Runbook {
        id: library_id(n),
        name: name.into(),
        description: description.into(),
        version: 1,
        builtin: true,
        needs_service: needs_service(&steps),
        changes_host: check_template(&steps).map_or(true, |s| changes_host(&s)),
        steps,
        updater_name: None,
        updated_at: None,
    })
    .collect()
});

const RUNBOOK: &str =
    "SELECT id, name, description, version, steps, updater_name, updated_at FROM runbooks";

/// Those of the customer by name, then those of the platform.
pub async fn list(pool: &PgPool, tenant: Uuid) -> DbResult<Vec<Runbook>> {
    let own: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{RUNBOOK} WHERE tenant_id = $1 ORDER BY lower(name), id"
    )))
    .bind(tenant)
    .fetch_all(pool)
    .await?;
    let own = own.into_iter().map(Runbook::from);
    Ok(own.chain(LIBRARY.iter().cloned()).collect())
}

pub async fn count(conn: &mut PgConnection, tenant: Uuid) -> DbResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM runbooks WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(conn)
            .await?,
    )
}

/// One runbook, which nobody changes until the transaction ends.
pub async fn get(conn: &mut PgConnection, tenant: Uuid, id: Uuid) -> DbResult<Runbook> {
    if let Some(r) = LIBRARY.iter().find(|r| r.id == id) {
        return Ok(r.clone());
    }
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{RUNBOOK} WHERE id = $1 AND tenant_id = $2 FOR UPDATE"
    )))
    .bind(id)
    .bind(tenant)
    .fetch_optional(conn)
    .await?;
    row.map(Runbook::from).ok_or(DbError::NotFound)
}

pub struct RunbookInput<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub steps: &'a Value,
}

/// Create a runbook, or a new version of `id`.
pub async fn save(
    conn: &mut PgConnection,
    tenant: Uuid,
    id: Option<Uuid>,
    r: &RunbookInput<'_>,
    author: &str,
) -> DbResult<Uuid> {
    if LIBRARY.iter().any(|l| l.name.eq_ignore_ascii_case(r.name)) {
        return Err(DbError::Conflict("name of the library".into()));
    }
    let saved: Option<(Uuid, i32)> = match id {
        None => {
            sqlx::query_as(
                "INSERT INTO runbooks (tenant_id, name, description, steps, updater_name) \
                 VALUES ($1, $2, $3, $4, $5) RETURNING id, version",
            )
            .bind(tenant)
            .bind(r.name)
            .bind(r.description)
            .bind(Json(r.steps))
            .bind(author)
            .fetch_optional(&mut *conn)
            .await
        }
        Some(id) => {
            sqlx::query_as(
                "UPDATE runbooks SET name = $3, description = $4, steps = $5, updater_name = $6, \
                   updated_at = now(), version = version + 1 WHERE id = $1 AND tenant_id = $2 RETURNING id, version",
            )
            .bind(id)
            .bind(tenant)
            .bind(r.name)
            .bind(r.description)
            .bind(Json(r.steps))
            .bind(author)
            .fetch_optional(&mut *conn)
            .await
        }
    }
    .map_err(DbError::classify)?;
    let (id, version) = saved.ok_or(DbError::NotFound)?;
    sqlx::query(
        "INSERT INTO runbook_versions (runbook_id, version, name, description, steps, author_name) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(version)
    .bind(r.name)
    .bind(r.description)
    .bind(Json(r.steps))
    .bind(author)
    .execute(conn)
    .await?;
    Ok(id)
}

pub async fn delete(conn: &mut PgConnection, tenant: Uuid, id: Uuid) -> DbResult<()> {
    let n = sqlx::query("DELETE FROM runbooks WHERE id = $1 AND tenant_id = $2")
        .bind(id)
        .bind(tenant)
        .execute(conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct RunbookVersion {
    pub version: i32,
    pub name: String,
    pub description: String,
    #[schema(value_type = Vec<Object>)]
    pub steps: Json<Value>,
    pub author_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
}

/// The newest 100 versions.
pub async fn versions(pool: &PgPool, tenant: Uuid, id: Uuid) -> DbResult<Vec<RunbookVersion>> {
    Ok(sqlx::query_as(
        "SELECT v.version, v.name, v.description, v.steps, v.author_name, v.created_at \
         FROM runbook_versions v JOIN runbooks r ON r.id = v.runbook_id \
         WHERE r.id = $1 AND r.tenant_id = $2 ORDER BY v.version DESC LIMIT 100",
    )
    .bind(id)
    .bind(tenant)
    .fetch_all(pool)
    .await?)
}

// --------------------------------------------------------------------- runs

pub const STATUSES: &[&str] = super::restarts::STATUSES;

#[derive(Debug, Clone, Serialize, FromRow, utoipa::ToSchema)]
pub struct RunbookRun {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub hostname: String,
    pub runbook_id: Uuid,
    /// Name and version of the runbook at that time.
    pub name: String,
    pub version: i32,
    /// The steps as the host gets them.
    #[schema(value_type = Vec<Object>)]
    pub steps: Json<Value>,
    pub changes_host: bool,
    pub note: Option<String>,
    /// `requested`, `rejected`, `cancelled`, `expired`, `queued`, `running`,
    /// `completed` or `failed` (at least one step did not work).
    pub status: String,
    /// `medium` or `high`.
    pub risk: String,
    /// Why a person must decide although a policy covers the host.
    pub policy_note: Option<String>,
    pub requested_by: Option<Uuid>,
    pub requester_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub requested_at: OffsetDateTime,
    pub decider_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub decided_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
    pub error: Option<String>,
    /// One entry for each step that the host reached: `ok`, `output` and
    /// `detail`. Empty in a list of runs.
    #[schema(value_type = Vec<Object>)]
    pub results: Json<Value>,
    /// The output was deleted after its retention time.
    pub output_deleted: bool,
}

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct RunFilter {
    /// One status, or `open` for requested, queued and running.
    pub status: Option<String>,
    pub agent_id: Option<Uuid>,
}

fn select(results: &str) -> String {
    format!(
        "SELECT r.id, r.agent_id, a.hostname, r.runbook_id, r.name, r.version, r.steps, r.changes_host, r.note, \
           r.status, r.risk, r.policy_note, r.requested_by, r.requester_name, r.requested_at, r.decider_name, \
           r.decided_at, r.finished_at, r.error, {results} AS results, r.output_deleted \
         FROM runbook_runs r JOIN agents a ON a.id = r.agent_id"
    )
}

/// Runs, undecided ones first. `with_results` also reads what they found.
pub async fn runs(
    pool: &PgPool,
    f: &RunFilter,
    page: PageRequest,
    allowed: Option<&[Uuid]>,
    with_results: bool,
) -> DbResult<Page<RunbookRun>> {
    const FILTER: &str = "($1::uuid[] IS NULL OR r.agent_id = ANY($1)) AND ($2::uuid IS NULL OR r.agent_id = $2) \
        AND (CASE WHEN $3::text IS NULL THEN TRUE \
          WHEN $3 = 'open' THEN r.status IN ('requested', 'queued', 'running') ELSE r.status = $3 END)";
    let page = page.clamped();
    let select = select(if with_results {
        "r.results"
    } else {
        "'[]'::jsonb"
    });
    let items = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{select} WHERE {FILTER} ORDER BY r.status = 'requested' DESC, r.requested_at DESC, r.id LIMIT $4 OFFSET $5"
    )))
    .bind(allowed)
    .bind(f.agent_id)
    .bind(f.status.as_deref())
    .bind(page.limit)
    .bind(page.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM runbook_runs r WHERE {FILTER}"
    )))
    .bind(allowed)
    .bind(f.agent_id)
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

/// One run; `lock` keeps others from changing it meanwhile.
pub async fn run(conn: &mut PgConnection, id: Uuid, lock: bool) -> DbResult<RunbookRun> {
    let lock = if lock { "FOR UPDATE OF r" } else { "" };
    let select = select("r.results");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{select} WHERE r.id = $1 {lock}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound)
}

/// Lock the job of a run. Before [`run`] with a lock, because the agent also
/// takes the job first.
pub async fn lock_job(conn: &mut PgConnection, id: Uuid) -> DbResult<()> {
    sqlx::query(
        "SELECT 1 FROM agent_jobs WHERE id = (SELECT job_id FROM runbook_runs WHERE id = $1) FOR UPDATE",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// What the agent of a host can do.
#[derive(Debug, Clone, Copy, FromRow)]
pub struct Able {
    pub runs_steps: bool,
    pub repairs_host: bool,
}

impl Able {
    /// Why it cannot carry out the steps, for the person who asks.
    pub fn refuses(self, repairs: bool) -> Option<&'static str> {
        if !self.runs_steps {
            Some(
                "the agent of this host cannot run runbooks: update it to 0.7 or later on a host with systemd",
            )
        } else if repairs && !self.repairs_host {
            Some("the agent of this host cannot make this change: update it to 0.10 or later")
        } else {
            None
        }
    }
}

/// A runbook of the platform.
pub fn builtin(id: Uuid) -> Option<&'static Runbook> {
    LIBRARY.iter().find(|r| r.id == id)
}

/// The run that waits or runs on a host. There is one at most.
pub async fn open_run(conn: &mut PgConnection, agent_id: Uuid) -> DbResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM runbook_runs WHERE agent_id = $1 AND status IN ('requested', 'queued', 'running')",
    )
    .bind(agent_id)
    .fetch_optional(conn)
    .await?)
}

/// What the newest sample of a host says about its clock (seconds off) and
/// where its filesystems are.
#[derive(Debug, Default, FromRow)]
pub struct Seen {
    pub clock_offset: Option<i32>,
    pub mounts: Vec<String>,
}

impl Seen {
    /// Whether what is in `path` uses the space of the filesystem `mount`.
    pub fn uses(&self, path: &str, mount: &str) -> bool {
        let within = |m: &&String| {
            let rest = path.strip_prefix(m.trim_end_matches('/'));
            rest.is_some_and(|r| r.is_empty() || r.starts_with('/'))
        };
        let on = self.mounts.iter().filter(within).max_by_key(|m| m.len());
        on.is_some_and(|m| m == mount)
    }
}

pub async fn seen(conn: &mut PgConnection, agent_id: Uuid) -> DbResult<Seen> {
    let r = sqlx::query_as(
        "SELECT clock_offset, ARRAY(SELECT f ->> 'mount_point' FROM jsonb_array_elements( \
           CASE jsonb_typeof(sample -> 'filesystems') WHEN 'array' THEN sample -> 'filesystems' ELSE '[]' END) f \
           WHERE f ->> 'mount_point' IS NOT NULL) AS mounts \
         FROM host_metrics_latest WHERE agent_id = $1",
    )
    .bind(agent_id)
    .fetch_optional(conn)
    .await?;
    Ok(r.unwrap_or_default())
}

/// `None` for an unknown or revoked host.
pub async fn able(conn: &mut PgConnection, agent_id: Uuid) -> DbResult<Option<Able>> {
    Ok(sqlx::query_as(
        "SELECT runs_steps, repairs_host FROM agents WHERE id = $1 AND status = 'active'",
    )
    .bind(agent_id)
    .fetch_optional(conn)
    .await?)
}

pub struct NewRun<'a> {
    pub agent_id: Uuid,
    pub runbook: &'a Runbook,
    pub steps: &'a [Step],
    pub note: Option<&'a str>,
    pub user: (Uuid, &'a str),
    pub high_risk: bool,
    pub policy_note: Option<&'a str>,
}

/// A conflict when the host already has an open run.
pub async fn request(conn: &mut PgConnection, r: &NewRun<'_>) -> DbResult<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO runbook_runs (agent_id, runbook_id, name, version, steps, changes_host, note, \
           requested_by, requester_name, risk, policy_note) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
    )
    .bind(r.agent_id)
    .bind(r.runbook.id)
    .bind(&r.runbook.name)
    .bind(r.runbook.version)
    .bind(Json(r.steps))
    .bind(changes_host(r.steps))
    .bind(r.note)
    .bind(r.user.0)
    .bind(r.user.1)
    .bind(if r.high_risk { "high" } else { "medium" })
    .bind(r.policy_note)
    .fetch_one(conn)
    .await
    .map_err(DbError::classify)
}

async fn decide(
    conn: &mut PgConnection,
    r: &RunbookRun,
    approve: bool,
    by: By<'_>,
) -> DbResult<Uuid> {
    let (user, name) = match by {
        By::Person(id, name) => (Some(id), Some(name.to_owned())),
        // Nobody else decided.
        By::Direct(..) => (None, None),
        By::Policy(_, name) => (None, Some(format!("policy {name}"))),
    };
    sqlx::query(
        "UPDATE runbook_runs SET status = $2, decided_by = $3, decider_name = $4, \
           decided_at = CASE WHEN $4::text IS NULL THEN NULL ELSE now() END, \
           finished_at = CASE WHEN $2 = 'queued' THEN NULL ELSE now() END WHERE id = $1",
    )
    .bind(r.id)
    .bind(if approve { "queued" } else { "rejected" })
    .bind(user)
    .bind(name)
    .execute(&mut *conn)
    .await?;
    decisions::record(
        conn,
        &NewDecision {
            action: "runbook.run",
            subject: r.id,
            title: &format!("{}: {}", r.hostname, r.name),
            high_risk: r.risk != "medium",
            approved: approve,
            by,
            requested_by: r.requested_by,
            requester_name: &r.requester_name,
            comment: None,
            scope: json!({ r.agent_id.to_string(): r.steps }),
            reboot: false,
        },
    )
    .await
}

/// Approve and queue the job, which the host must collect before `until`. The
/// caller holds the lock on the run.
pub async fn approve(
    conn: &mut PgConnection,
    r: &RunbookRun,
    by: By<'_>,
    until: Option<OffsetDateTime>,
) -> DbResult<Uuid> {
    let within = until.map_or(COLLECT_WITHIN, |t| {
        COLLECT_WITHIN.min(Duration::seconds(
            (t - OffsetDateTime::now_utc()).whole_seconds(),
        ))
    });
    let steps = resolve(&r.steps, None).map_err(DbError::Conflict)?;
    let decision = decide(&mut *conn, r, true, by).await?;
    let op = Operation::RunSteps { steps };
    let job = enqueue_approved(&mut *conn, r.agent_id, None, &op, within, decision).await?;
    sqlx::query("UPDATE runbook_runs SET job_id = $2 WHERE id = $1")
        .bind(r.id)
        .bind(job)
        .execute(conn)
        .await?;
    Ok(job)
}

pub async fn reject(conn: &mut PgConnection, r: &RunbookRun, by: By<'_>) -> DbResult<()> {
    decide(conn, r, false, by).await.map(drop)
}

/// Withdraw a request, or a run the host has not collected yet. False when
/// the host already has it.
pub async fn cancel(conn: &mut PgConnection, id: Uuid) -> DbResult<bool> {
    sqlx::query(
        "UPDATE agent_jobs SET status = 'cancelled', completed_at = now() WHERE status = 'queued' \
           AND id = (SELECT job_id FROM runbook_runs WHERE id = $1)",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query(
        "UPDATE runbook_runs r SET status = 'cancelled', finished_at = now() \
         WHERE r.id = $1 AND (r.status = 'requested' OR (r.status = 'queued' \
           AND EXISTS (SELECT 1 FROM agent_jobs j WHERE j.id = r.job_id AND j.status = 'cancelled')))",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// The agent collected the job.
pub(super) async fn started(conn: &mut PgConnection, job_id: Uuid) -> DbResult<()> {
    sqlx::query(
        "UPDATE runbook_runs SET status = 'running' WHERE job_id = $1 AND status = 'queued'",
    )
    .bind(job_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub(super) async fn finish(conn: &mut PgConnection, r: &JobResult) -> DbResult<()> {
    let asked: Option<i32> =
        sqlx::query_scalar("SELECT jsonb_array_length(steps) FROM runbook_runs WHERE job_id = $1")
            .bind(r.job_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(asked) = asked.and_then(|n| usize::try_from(n).ok()) else {
        return Ok(());
    };
    // Do not take the agent's word for steps it says nothing about.
    let done: Vec<&StepResult> = r.steps.iter().take(asked).collect();
    let ok = r.outcome == JobOutcome::Succeeded && done.len() == asked && done.iter().all(|s| s.ok);
    // What a step printed can be in the agent's own text, and this one is
    // sent in alerts and kept longer than the output.
    let error = (!ok).then(|| match done.iter().position(|s| !s.ok) {
        Some(i) if done.len() < asked => {
            format!("Step {} failed, {} left out.", i + 1, asked - done.len())
        }
        Some(i) => format!("Step {} failed.", i + 1),
        None => r
            .error
            .clone()
            .unwrap_or_else(|| "The host did not confirm every step.".into()),
    });
    sqlx::query("UPDATE agent_jobs SET result = result - 'error' WHERE id = $1")
        .bind(r.job_id)
        .execute(&mut *conn)
        .await?;
    let results =
        serde_json::to_value(&done).map_err(|e| DbError::Conflict(format!("steps: {e}")))?;
    sqlx::query(
        "UPDATE runbook_runs SET status = $2, finished_at = now(), results = $3, error = $4 \
         WHERE job_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(r.job_id)
    .bind(if ok { "completed" } else { "failed" })
    .bind(Json(results))
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

/// Close what will not finish any more: requests nobody decided, jobs no
/// host collected in time, and jobs without an answer.
pub async fn close_stale(conn: &mut PgConnection) -> DbResult<u64> {
    super::patches::expire_queued(&mut *conn, None).await?;
    sqlx::query(
        "UPDATE agent_jobs SET status = 'expired', completed_at = now() \
         WHERE kind = 'run_steps' AND status = 'delivered' AND delivered_at + $1 < now()",
    )
    .bind(LOST_AFTER)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query(
        "UPDATE runbook_runs r SET finished_at = now(), \
           status = CASE WHEN r.status = 'requested' THEN 'expired' ELSE 'failed' END, \
           error = CASE r.status \
             WHEN 'requested' THEN 'Nobody decided in time, or the host was revoked.' \
             WHEN 'queued' THEN 'The host did not collect the job in time (offline?). No step was carried out.' \
             ELSE 'The host took the job but sent no result (restarted or offline?). Some steps may have been carried out.' END \
         FROM agents a WHERE a.id = r.agent_id AND ( \
           (r.status = 'requested' AND (a.status <> 'active' OR r.requested_at < now() - make_interval(days => $1))) \
           OR (r.status = 'queued' AND NOT EXISTS (SELECT 1 FROM agent_jobs j \
             WHERE j.id = r.job_id AND j.status = 'queued')) \
           OR (r.status = 'running' AND NOT EXISTS (SELECT 1 FROM agent_jobs j \
             WHERE j.id = r.job_id AND j.status = 'delivered')))",
    )
    .bind(DECIDE_WITHIN_DAYS)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Runs that were to change a host and failed since they were last looked at,
/// for alerts. Who starts a run that only reads looks at it anyway.
pub async fn take_failed(conn: &mut PgConnection) -> DbResult<Vec<RunbookRun>> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE runbook_runs SET failure_notified = TRUE \
         WHERE status = 'failed' AND changes_host AND NOT failure_notified RETURNING id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(run(conn, id, false).await?);
    }
    Ok(out)
}

/// Delete what runs printed more than `days` ago. The run, its decision and
/// whether each step worked stay.
pub async fn purge_output_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(sqlx::query(
        "UPDATE runbook_runs SET output_deleted = TRUE, \
           results = COALESCE((SELECT jsonb_agg(jsonb_build_object('ok', x.r -> 'ok') ORDER BY x.n) \
             FROM jsonb_array_elements(results) WITH ORDINALITY AS x(r, n)), '[]') \
         WHERE NOT output_deleted AND finished_at < now() - make_interval(days => $1::int)",
    )
    .bind(days)
    .execute(pool)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_library_holds_valid_steps() {
        for r in LIBRARY.iter() {
            check_template(&r.steps).unwrap_or_else(|e| panic!("{}: {e}", r.name));
            assert_eq!(
                resolve(&r.steps, None).is_err(),
                r.needs_service,
                "{}",
                r.name
            );
        }
        let changing: Vec<&str> = LIBRARY
            .iter()
            .filter(|r| r.changes_host)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(
            changing,
            [
                "Recover a service",
                "Restart Nginx safely",
                "Turn off a failed service",
                "Turn on a service",
                "Make room on the disk",
                "Set the clock right"
            ]
        );
    }

    #[test]
    fn a_service_only_fills_its_own_field() {
        let dbus = ServiceName::try_from("dbus".to_owned()).expect("name");
        let steps = json!([{"step": "restart_service", "service": SERVICE}]);
        assert!(resolve(&steps, Some(&dbus)).is_err(), "protected");
        for bad in [
            json!([{"step": SERVICE}]),
            json!([{"step": "service_status", "service": "a{service}"}]),
            json!([]),
            json!({"step": "top_processes"}),
            json!(vec![json!({"step": "top_processes"}); MAX_STEPS + 1]),
        ] {
            assert!(check_template(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_path_is_on_the_closest_mount() {
        let on = |mounts: &[&str]| Seen {
            clock_offset: None,
            mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
        };
        assert!(on(&["/", "/home"]).uses("/var/log", "/"));
        assert!(on(&["/", "/var"]).uses("/var/log", "/var"));
        assert!(!on(&["/", "/var"]).uses("/var/log", "/"));
        assert!(!on(&["/", "/va"]).uses("/var/log", "/va"));
        assert!(on(&["/var/log", "/"]).uses("/var/log", "/var/log"));
        assert!(!on(&[]).uses("/var/log", "/"));
    }
}
