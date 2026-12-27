//! Service restarts that will not finish any more, and the alert for
//! outdated services.

use invoker_worker::{alerting, restarts};
use sqlx::PgPool;
use uuid::Uuid;

async fn host(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, restarts_services) \
         VALUES (md5(random()::text), $1, '0.6.0', true) RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn exec(pool: &PgPool, sql: &'static str, id: Uuid) {
    sqlx::query(sql).bind(id).execute(pool).await.expect("sql");
}

async fn status(pool: &PgPool, host: Uuid) -> String {
    sqlx::query_scalar(
        "SELECT status FROM service_restarts WHERE agent_id = $1 ORDER BY requested_at DESC LIMIT 1",
    )
    .bind(host)
    .fetch_one(pool)
    .await
    .expect("status")
}

/// The decision that a restart of nginx on host `$1` needs.
const APPROVED: &str = "INSERT INTO decisions (action, subject_id, title, risk, outcome, basis, scope, \
       requester_name, decider_name) \
     VALUES ('service.restart', $1, 'nginx', 'high', 'approved', 'person', \
       jsonb_build_object($1::text, '[\"nginx\"]'::jsonb), 'alice', 'bob')";

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn unanswered_restarts_are_closed(pool: PgPool) {
    let (web, db, app) = (
        host(&pool, "web").await,
        host(&pool, "db").await,
        host(&pool, "app").await,
    );
    let queued = "WITH j AS (INSERT INTO agent_jobs (agent_id, kind, operation, deadline, decision_id) \
           SELECT $1, 'restart_services', '{\"services\": [\"nginx\"]}', now() + interval '1 hour', id \
           FROM decisions WHERE subject_id = $1 RETURNING id) \
         INSERT INTO service_restarts (agent_id, services, requester_name, status, job_id) \
         SELECT $1, '{nginx}', 'alice', 'queued', id FROM j";
    exec(&pool, APPROVED, web).await;
    exec(&pool, APPROVED, db).await;
    exec(&pool, queued, web).await;
    exec(&pool, queued, db).await;
    exec(
        &pool,
        "INSERT INTO service_restarts (agent_id, services, requester_name) VALUES ($1, '{nginx}', 'alice')",
        app,
    )
    .await;
    assert_eq!(restarts::tick(&pool).await.expect("tick"), 0);
    assert_eq!(status(&pool, web).await, "queued");

    // Not collected, collected without an answer, never decided.
    exec(
        &pool,
        "UPDATE agent_jobs SET deadline = now() - interval '1 minute' WHERE agent_id = $1",
        web,
    )
    .await;
    exec(
        &pool,
        "UPDATE agent_jobs SET status = 'delivered', delivered_at = now() - interval '6 hours' WHERE agent_id = $1",
        db,
    )
    .await;
    exec(
        &pool,
        "UPDATE service_restarts SET status = 'running' WHERE agent_id = $1",
        db,
    )
    .await;
    exec(
        &pool,
        "UPDATE service_restarts SET requested_at = now() - interval '8 days' WHERE agent_id = $1",
        app,
    )
    .await;
    assert_eq!(restarts::tick(&pool).await.expect("tick"), 2);
    assert_eq!(restarts::tick(&pool).await.expect("tick"), 0, "told once");
    for (h, want) in [(web, "failed"), (db, "failed"), (app, "expired")] {
        assert_eq!(status(&pool, h).await, want);
    }
    let told: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_events WHERE kind = 'service_restart.failed'",
    )
    .fetch_one(&pool)
    .await
    .expect("events");
    assert_eq!(told, 2);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn outdated_services_alert_until_restarted(pool: PgPool) {
    let web = host(&pool, "web").await;
    exec(
        &pool,
        "INSERT INTO host_services (agent_id, name, description, state, outdated_files) VALUES \
           ($1, 'nginx', '', 'running', '{/usr/lib64/libssl.so.3}'), ($1, 'php-fpm', '', 'running', '{/usr/lib64/libssl.so.3}'), \
           ($1, 'crond', '', 'running', '{}'), ($1, 'old', '', 'running', NULL)",
        web,
    )
    .await;
    let scan = async || alerting::scan(&pool, 0.5, &[]).await.expect("scan");
    assert_eq!(scan().await.raised, 1);
    exec(
        &pool,
        "UPDATE host_services SET outdated_files = '{}' WHERE agent_id = $1 AND name = 'nginx'",
        web,
    )
    .await;
    assert_eq!(scan().await, Default::default(), "one alert per host");
    exec(
        &pool,
        "UPDATE host_services SET outdated_files = NULL WHERE agent_id = $1",
        web,
    )
    .await;
    assert_eq!(
        scan().await,
        Default::default(),
        "a failed check is no recovery"
    );
    exec(
        &pool,
        "UPDATE host_services SET outdated_files = '{}' WHERE agent_id = $1",
        web,
    )
    .await;
    assert_eq!(scan().await.resolved, 1);
    let title: String = sqlx::query_scalar(
        "SELECT title FROM alert_events WHERE kind = 'host.services_outdated' ORDER BY id LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("event");
    assert_eq!(title, "web: 2 service(s) need a restart");
}

/// The agent runs one job at a time.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_busy_host_is_not_late(pool: PgPool) {
    let web = host(&pool, "web").await;
    exec(&pool, APPROVED, web).await;
    exec(
        &pool,
        "WITH busy AS (INSERT INTO agent_jobs (agent_id, kind, operation, deadline, status, delivered_at) \
           VALUES ($1, 'benchmark_scan', '{}', now(), 'delivered', now() - interval '2 hours')), \
         j AS (INSERT INTO agent_jobs (agent_id, kind, operation, deadline, decision_id) \
           SELECT $1, 'restart_services', '{\"services\": [\"nginx\"]}', now() - interval '1 hour', id \
           FROM decisions WHERE subject_id = $1 RETURNING id) \
         INSERT INTO service_restarts (agent_id, services, requester_name, status, job_id) \
         SELECT $1, '{nginx}', 'alice', 'queued', id FROM j",
        web,
    )
    .await;
    assert_eq!(restarts::tick(&pool).await.expect("tick"), 0);
    assert_eq!(status(&pool, web).await, "queued");
    exec(
        &pool,
        "UPDATE agent_jobs SET status = 'completed' WHERE agent_id = $1 AND kind = 'benchmark_scan'",
        web,
    )
    .await;
    assert_eq!(restarts::tick(&pool).await.expect("tick"), 1);
}
