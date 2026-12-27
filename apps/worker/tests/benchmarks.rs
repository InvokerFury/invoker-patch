//! Scheduled CIS benchmark scans.

use invoker_agent_protocol::benchmark::{BenchmarkProfile, ScanReport};
use invoker_agent_protocol::jobs::{JobOutcome, JobResult, Operation};
use invoker_database::repo::{benchmarks, patches};
use invoker_worker::benchmarks::tick;
use sqlx::PgPool;
use uuid::Uuid;

async fn host(pool: &PgPool, name: &str, ready: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, last_seen_at, scanner_openscap, scanner_content) \
         VALUES (md5($1), $1, '0.5.0', now(), $2, 'ssg-rl9-ds.xml') RETURNING id",
    )
    .bind(name)
    .bind(ready)
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn sql(pool: &PgPool, q: &'static str) {
    sqlx::query(q).execute(pool).await.expect(q);
}

async fn statuses(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT status FROM benchmark_scans ORDER BY requested_at")
        .fetch_all(pool)
        .await
        .expect("scans")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn hosts_are_scanned_once_per_interval(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    host(&pool, "without-openscap", false).await;
    let off = host(&pool, "offline", true).await;
    sqlx::query("UPDATE agents SET last_seen_at = now() - interval '1 hour' WHERE id = $1")
        .bind(off)
        .execute(&pool)
        .await
        .expect("offline");
    assert_eq!(tick(&pool).await.expect("tick"), 0, "no schedule");
    let weekly = benchmarks::Schedule {
        profile: "cis_level2_server".into(),
        interval_days: 7,
    };
    benchmarks::set_schedule(&pool, Some(&weekly))
        .await
        .expect("schedule");
    assert_eq!(tick(&pool).await.expect("tick"), 1);
    assert_eq!(tick(&pool).await.expect("tick"), 0, "still queued");
    sql(&pool, "UPDATE benchmark_scans SET status = 'failed'").await;
    assert_eq!(tick(&pool).await.expect("tick"), 0, "a failure waits too");
    sql(
        &pool,
        "UPDATE benchmark_scans SET requested_at = now() - interval '8 days'",
    )
    .await;
    assert_eq!(tick(&pool).await.expect("tick"), 1);
    let who: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT agent_id FROM benchmark_scans")
        .fetch_all(&pool)
        .await
        .expect("hosts");
    assert_eq!(who, [a]);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn unanswered_scans_are_closed_and_patch_jobs_go_first(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    let mut tx = pool.begin().await.expect("tx");
    let profile = BenchmarkProfile::CisLevel1Server;
    let r = benchmarks::request(&mut tx, profile, Some(&[a]), None)
        .await
        .expect("request");
    assert_eq!(r.queued, 1);
    patches::enqueue(
        &mut tx,
        a,
        None,
        &Operation::RefreshMetadata,
        time::Duration::HOUR,
    )
    .await
    .expect("other job");
    let (_, first, _) = patches::take_next(&mut tx, a)
        .await
        .expect("take")
        .expect("job");
    assert_eq!(first, Operation::RefreshMetadata);
    let (_, second, _) = patches::take_next(&mut tx, a)
        .await
        .expect("take")
        .expect("job");
    assert_eq!(second, Operation::BenchmarkScan { profile });
    tx.commit().await.expect("commit");

    tick(&pool).await.expect("tick");
    assert_eq!(statuses(&pool).await, ["running"]);
    sql(
        &pool,
        "UPDATE agent_jobs SET delivered_at = now() - interval '3 hours'",
    )
    .await;
    tick(&pool).await.expect("tick");
    assert_eq!(statuses(&pool).await, ["failed"]);

    let mut tx = pool.begin().await.expect("tx");
    benchmarks::request(&mut tx, profile, None, None)
        .await
        .expect("request");
    tx.commit().await.expect("commit");
    sql(
        &pool,
        "UPDATE agent_jobs SET deadline = now() - interval '1 minute' WHERE status = 'queued'",
    )
    .await;
    tick(&pool).await.expect("tick");
    assert_eq!(statuses(&pool).await, ["failed", "failed"]);
}

const PROFILE: BenchmarkProfile = BenchmarkProfile::CisLevel1Server;

/// Request a scan, let the host collect it and answer with `scan`.
async fn scan(pool: &PgPool, agent: Uuid, scan: Option<BenchmarkProfile>) {
    let mut tx = pool.begin().await.expect("tx");
    benchmarks::request(&mut tx, PROFILE, Some(&[agent]), None)
        .await
        .expect("request");
    let (job_id, ..) = patches::take_next(&mut tx, agent)
        .await
        .expect("take")
        .expect("job");
    tx.commit().await.expect("commit");
    answer(pool, agent, job_id, scan).await;
}

async fn answer(pool: &PgPool, agent: Uuid, job_id: Uuid, scan: Option<BenchmarkProfile>) {
    let r = JobResult {
        restarts: vec![],
        health: vec![],
        steps: vec![],
        job_id,
        outcome: JobOutcome::Succeeded,
        started_at: 1,
        finished_at: 2,
        exit_code: None,
        plan: None,
        transaction: vec![],
        reboot_required: false,
        output: String::new(),
        error: None,
        scan: scan.map(|profile| ScanReport {
            profile,
            benchmark: "Guide".into(),
            content_version: "1".into(),
            score: 50.0,
            not_applicable: 0,
            rules: vec![],
        }),
    };
    let mut tx = pool.begin().await.expect("tx");
    patches::complete(&mut tx, agent, &r)
        .await
        .expect("complete")
        .expect("stored");
    tx.commit().await.expect("commit");
}

async fn patch_target(pool: &PgPool, agent: Uuid, job_status: &str) -> i64 {
    let job: Uuid = sqlx::query_scalar(
        "WITH u AS (INSERT INTO users (username, password_hash) VALUES ('patcher', 'x') RETURNING id) \
         INSERT INTO patch_jobs (name, selection, status, created_by) \
         SELECT 'p', '{\"kind\":\"all\"}', $1, id FROM u RETURNING id",
    )
    .bind(job_status)
    .fetch_one(pool)
    .await
    .expect("job");
    sqlx::query_scalar(
        "INSERT INTO patch_job_targets (job_id, agent_id, status) VALUES ($1, $2, 'planning') RETURNING id",
    )
    .bind(job)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("target")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn failures_never_remove_the_last_good_result(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    scan(&pool, a, Some(PROFILE)).await;
    for _ in 0..32 {
        scan(&pool, a, None).await;
    }
    let all = statuses(&pool).await;
    assert_eq!(all[0], "completed");
    assert_eq!(all.len(), 31);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_result_for_another_profile_is_a_failure(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    scan(&pool, a, Some(BenchmarkProfile::CisLevel2Server)).await;
    let (status, error, score): (String, String, Option<f64>) =
        sqlx::query_as("SELECT status, error, score FROM benchmark_scans")
            .fetch_one(&pool)
            .await
            .expect("scan");
    assert_eq!((status.as_str(), score), ("failed", None));
    assert!(error.contains("another profile"), "{error}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_second_request_at_the_same_moment_counts_the_host_as_busy(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    let mut first = pool.begin().await.expect("tx");
    benchmarks::request(&mut first, PROFILE, Some(&[a]), None)
        .await
        .expect("first");
    let other = pool.clone();
    let second = tokio::spawn(async move {
        let mut tx = other.begin().await.expect("tx");
        benchmarks::request(&mut tx, PROFILE, Some(&[a]), None).await
    });
    // The second one has to be waiting for the lock before the first commits.
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
             AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .expect("activity");
        if waiting > 0 {
            break;
        }
        assert!(!second.is_finished(), "the second request did not wait");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    first.commit().await.expect("commit");
    let r = second.await.expect("join").expect("second");
    assert_eq!((r.queued, r.busy), (0, 1));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn scheduled_scans_wait_for_patch_work(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    let daily = benchmarks::Schedule {
        profile: "cis_level1_server".into(),
        interval_days: 1,
    };
    benchmarks::set_schedule(&pool, Some(&daily))
        .await
        .expect("schedule");
    patch_target(&pool, a, "approved").await;
    assert_eq!(tick(&pool).await.expect("tick"), 0);
    sql(&pool, "UPDATE patch_jobs SET status = 'completed'").await;
    assert_eq!(tick(&pool).await.expect("tick"), 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_dry_run_outlives_a_running_scan(pool: PgPool) {
    let a = host(&pool, "a", true).await;
    let mut tx = pool.begin().await.expect("tx");
    benchmarks::request(&mut tx, PROFILE, Some(&[a]), None)
        .await
        .expect("request");
    let (scan_id, ..) = patches::take_next(&mut tx, a)
        .await
        .expect("take")
        .expect("scan");
    tx.commit().await.expect("commit");
    let target = patch_target(&pool, a, "planning").await;
    sqlx::query(
        "INSERT INTO agent_jobs (agent_id, target_id, kind, operation, deadline) \
         VALUES ($1, $2, 'dry_run', '{\"op\":\"refresh_metadata\"}', now() - interval '1 minute')",
    )
    .bind(a)
    .bind(target)
    .execute(&pool)
    .await
    .expect("dry-run");
    let mut c = pool.acquire().await.expect("conn");
    assert_eq!(
        patches::expire_queued(&mut c, None).await.expect("expire"),
        0
    );
    answer(&pool, a, scan_id, None).await;
    assert_eq!(
        patches::expire_queued(&mut c, None).await.expect("expire"),
        0
    );
    sql(
        &pool,
        "UPDATE agent_jobs SET deadline = now() - interval '1 minute' WHERE kind = 'dry_run'",
    )
    .await;
    assert_eq!(
        patches::expire_queued(&mut c, None).await.expect("expire"),
        1
    );
}
