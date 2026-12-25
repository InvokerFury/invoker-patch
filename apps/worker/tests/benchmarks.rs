//! Scheduled CIS benchmark scans.

use invoker_agent_protocol::benchmark::BenchmarkProfile;
use invoker_agent_protocol::jobs::Operation;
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
