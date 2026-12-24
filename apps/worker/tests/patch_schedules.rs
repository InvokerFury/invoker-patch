//! Patch schedules: a due schedule creates one planned job for its group,
//! never starts it, and says why when it cannot.

use invoker_database::repo::patch_schedules::{self as repo, Definition, Schedule};
use invoker_database::repo::{groups, patches};
use invoker_worker::patch_schedules::{announce, tick};
use sqlx::PgPool;
use time::Duration;
use uuid::Uuid;

const HOUR: Duration = Duration::hours(1);

async fn user(pool: &PgPool, name: &str, role: &str) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash) VALUES ($1, 'x') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("user");
    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = $2",
    )
    .bind(id)
    .bind(role)
    .execute(pool)
    .await
    .expect("role");
    id
}

async fn host(pool: &PgPool, name: &str, pm: Option<&str>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, package_manager) \
         VALUES (md5($1), $1, '0.4.0', $2) RETURNING id",
    )
    .bind(name)
    .bind(pm)
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn group(pool: &PgPool, name: &str, hosts: &[Uuid]) -> Uuid {
    let mut c = pool.acquire().await.expect("conn");
    let g = groups::create(&mut c, name, "").await.expect("group");
    groups::set_members(&mut c, g, hosts)
        .await
        .expect("members");
    g
}

fn definition(name: &str, group_id: Uuid) -> Definition {
    Definition {
        name: name.into(),
        enabled: true,
        group_id,
        selection: "security".into(),
        allow_removals: false,
        reboot: "never".into(),
        maintenance_window_id: None,
        canary_count: 1,
        batch_size: 10,
        max_parallel: 5,
        max_failures: 0,
        apply_timeout_minutes: 120,
        auto_start: false,
        frequency: "weekly".into(),
        weekday: Some(5),
        month_day: None,
        hour: 9,
        minute: 0,
        timezone: "Asia/Jakarta".into(),
    }
}

async fn schedule(pool: &PgPool, d: &Definition, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let mut c = pool.acquire().await.expect("conn");
    assert!(
        repo::save(&mut c, id, d, owner, true)
            .await
            .expect("schedule")
    );
    id
}

async fn run(pool: &PgPool, id: Uuid) -> (usize, Schedule) {
    let mut c = pool.acquire().await.expect("conn");
    assert!(repo::run_now(&mut c, id).await.expect("due"));
    let n = tick(pool, HOUR).await.expect("tick");
    (n, repo::get(&mut *c, id).await.expect("get"))
}

async fn set_status(pool: &PgPool, job: Uuid, status: &str) {
    sqlx::query("UPDATE patch_jobs SET status = $2 WHERE id = $1")
        .bind(job)
        .bind(status)
        .execute(pool)
        .await
        .expect("status");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_due_schedule_plans_one_job_and_starts_nothing(pool: PgPool) {
    let admin = user(&pool, "admin", "administrator").await;
    let (a, b) = (
        host(&pool, "a", Some("dnf")).await,
        host(&pool, "b", Some("apt")).await,
    );
    let new = host(&pool, "new", None).await;
    let revoked = host(&pool, "gone", Some("dnf")).await;
    sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
        .bind(revoked)
        .execute(&pool)
        .await
        .expect("revoke");
    host(&pool, "outside", Some("dnf")).await;
    let g = group(&pool, "web", &[a, b, new, revoked]).await;
    let id = schedule(&pool, &definition("Weekly", g), admin).await;

    assert_eq!(tick(&pool, HOUR).await.expect("tick"), 0, "not due yet");
    let (n, s) = run(&pool, id).await;
    assert_eq!((n, s.last_status.as_deref()), (1, Some("planned")));
    assert!(s.next_run_at > time::OffsetDateTime::now_utc());
    assert_eq!(
        tick(&pool, HOUR).await.expect("tick"),
        0,
        "once per occurrence"
    );

    let job = patches::get(&pool, s.last_job_id.expect("job"))
        .await
        .expect("job");
    assert!(job.name.starts_with("Weekly 20"), "{}", job.name);
    assert_eq!((job.status.as_str(), job.target_count), ("planning", 2));
    assert_eq!(
        (job.created_by, job.schedule.as_deref()),
        (admin, Some("Weekly"))
    );
    assert!(job.description.expect("text").contains("1 host(s)"));
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM agent_jobs")
        .fetch_all(&pool)
        .await
        .expect("queue");
    assert_eq!(kinds, ["dry_run", "dry_run"], "only dry-runs are queued");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_run_replaces_unapproved_jobs_and_waits_for_approved_ones(pool: PgPool) {
    let admin = user(&pool, "admin", "administrator").await;
    let a = host(&pool, "a", Some("dnf")).await;
    let g = group(&pool, "web", &[a]).await;
    let id = schedule(&pool, &definition("Weekly", g), admin).await;
    let first = run(&pool, id).await.1.last_job_id.expect("job");
    set_status(&pool, first, "awaiting_approval").await;

    let (n, s) = run(&pool, id).await;
    let second = s.last_job_id.expect("job");
    assert_eq!(n, 1);
    assert_ne!(first, second);
    let old = patches::get(&pool, first).await.expect("job");
    assert_eq!(old.status, "cancelled");
    assert!(old.status_detail.expect("why").contains("replaced"));
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_jobs WHERE status = 'queued'")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(queued, 1, "the old dry-run was withdrawn");

    for busy in ["approved", "running"] {
        set_status(&pool, second, busy).await;
        let (n, s) = run(&pool, id).await;
        assert_eq!((n, s.last_status.as_deref()), (0, Some("skipped")));
        assert!(s.last_error.expect("why").contains(busy));
        assert_eq!(s.last_job_id, Some(second), "left alone");
    }
    let alerts: Vec<String> = sqlx::query_scalar(
        "SELECT severity FROM alert_events WHERE kind = 'patch.schedule_missed'",
    )
    .fetch_all(&pool)
    .await
    .expect("alerts");
    assert_eq!(alerts, ["medium", "medium"]);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_schedule_that_cannot_run_says_why(pool: PgPool) {
    let admin = user(&pool, "admin", "administrator").await;
    let empty = group(&pool, "empty", &[]).await;
    let id = schedule(&pool, &definition("Empty", empty), admin).await;
    let (n, s) = run(&pool, id).await;
    assert_eq!((n, s.last_status.as_deref()), (0, Some("failed")));
    assert!(s.last_error.expect("why").contains("no active host"));

    // The owner lost the right to plan: the schedule must not act for them.
    let a = host(&pool, "a", Some("dnf")).await;
    let g = group(&pool, "web", &[a]).await;
    let id = schedule(&pool, &definition("Orphan", g), admin).await;
    sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1")
        .bind(admin)
        .execute(&pool)
        .await
        .expect("deactivate");
    let (n, s) = run(&pool, id).await;
    assert_eq!((n, s.last_status.as_deref()), (0, Some("failed")));
    assert!(s.last_error.expect("why").contains("admin"));
    let high: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_events WHERE kind = 'patch.schedule_missed' AND severity = 'high'",
    )
    .fetch_one(&pool)
    .await
    .expect("alerts");
    assert_eq!(high, 2);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn two_workers_create_one_job(pool: PgPool) {
    let admin = user(&pool, "admin", "administrator").await;
    let a = host(&pool, "a", Some("dnf")).await;
    let g = group(&pool, "web", &[a]).await;
    let id = schedule(&pool, &definition("Weekly", g), admin).await;
    let mut c = pool.acquire().await.expect("conn");
    repo::run_now(&mut c, id).await.expect("due");
    let (x, y) = tokio::join!(tick(&pool, HOUR), tick(&pool, HOUR));
    assert_eq!(x.expect("tick") + y.expect("tick"), 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn approvers_are_told_once_per_planning(pool: PgPool) {
    let admin = user(&pool, "admin", "administrator").await;
    let a = host(&pool, "a", Some("dnf")).await;
    let g = group(&pool, "web", &[a]).await;
    let id = schedule(&pool, &definition("Weekly", g), admin).await;
    let job = run(&pool, id).await.1.last_job_id.expect("job");
    assert_eq!(
        announce(&pool).await.expect("announce"),
        0,
        "still planning"
    );
    set_status(&pool, job, "awaiting_approval").await;
    assert_eq!(announce(&pool).await.expect("announce"), 1);
    assert_eq!(announce(&pool).await.expect("announce"), 0);
    let summary: String = sqlx::query_scalar(
        "SELECT summary FROM alert_events WHERE kind = 'patch.approval_needed' AND patch_job_id = $1",
    )
    .bind(job)
    .fetch_one(&pool)
    .await
    .expect("alert");
    assert!(summary.contains("other than admin"), "{summary}");

    let mut c = pool.acquire().await.expect("conn");
    patches::replan(&mut c, job, HOUR).await.expect("replan");
    set_status(&pool, job, "awaiting_approval").await;
    assert_eq!(announce(&pool).await.expect("announce"), 1, "new plans");
}
