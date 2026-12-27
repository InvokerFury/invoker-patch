//! Runs of runbooks that will not finish, their alerts, and the retention of
//! what they printed.

use invoker_config::RetentionConfig;
use sqlx::PgPool;

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn lost_runs_are_closed_and_output_is_deleted(pool: PgPool) {
    let run = async |host: &str, status: &str, changes: bool, age: &str| {
        sqlx::query(
            "WITH a AS (INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5($1), $1, '0.7.0') RETURNING id) \
             INSERT INTO runbook_runs (agent_id, runbook_id, name, version, steps, changes_host, risk, requester_name, \
               status, requested_at, finished_at, results) \
             SELECT id, gen_random_uuid(), 'Book', 1, '[{\"step\": \"top_processes\"}]', $3, 'medium', 'alice', $2, \
               now() - $4::interval, CASE WHEN $2 = 'completed' THEN now() - $4::interval END, \
               '[{\"ok\": true, \"output\": \"secret things\"}, {\"ok\": false, \"detail\": \"why\"}]' FROM a",
        )
        .bind(host)
        .bind(status)
        .bind(changes)
        .bind(age)
        .execute(&pool)
        .await
        .expect(host);
    };
    // Their jobs are gone.
    run("changes", "running", true, "1 hour").await;
    run("reads", "queued", false, "1 hour").await;
    run("undecided", "requested", true, "8 days").await;
    run("waits", "requested", true, "1 day").await;
    run("old", "completed", false, "40 days").await;
    run("new", "completed", false, "2 days").await;

    assert_eq!(
        invoker_worker::runbooks::tick(&pool).await.expect("tick"),
        1
    );
    assert_eq!(
        invoker_worker::runbooks::tick(&pool).await.expect("again"),
        0
    );
    let states: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.hostname, r.status FROM runbook_runs r JOIN agents a ON a.id = r.agent_id ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("states");
    let states: Vec<(&str, &str)> = states
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(
        states,
        [
            ("changes", "failed"),
            ("new", "completed"),
            ("old", "completed"),
            ("reads", "failed"),
            ("undecided", "expired"),
            ("waits", "requested"),
        ]
    );
    let alert: String =
        sqlx::query_scalar("SELECT title FROM alert_events WHERE kind = 'runbook.failed'")
            .fetch_one(&pool)
            .await
            .expect("one alert");
    assert!(alert.starts_with("changes:"), "{alert}");

    let p = invoker_worker::retention::run_once(&pool, &RetentionConfig::default())
        .await
        .expect("retention");
    assert_eq!(p.runbook_outputs, 1);
    let old: serde_json::Value = sqlx::query_scalar(
        "SELECT r.results FROM runbook_runs r JOIN agents a ON a.id = r.agent_id WHERE a.hostname = 'old' AND output_deleted",
    )
    .fetch_one(&pool)
    .await
    .expect("old");
    assert_eq!(old, serde_json::json!([{"ok": true}, {"ok": false}]));
}
