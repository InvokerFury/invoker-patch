//! The worker leaves the schema alone until the API server has created it.

use std::time::Duration;

use invoker_database::{MIGRATOR, pending_migrations, wait_for_migrations};
use sqlx::PgPool;

#[sqlx::test(migrations = false)]
async fn waits_until_the_schema_is_complete(pool: PgPool) {
    let all = MIGRATOR.iter().count();
    assert_eq!(pending_migrations(&pool).await.expect("empty"), all);

    let waiter = tokio::spawn({
        let pool = pool.clone();
        async move { wait_for_migrations(&pool, Duration::from_millis(20)).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiter.is_finished(), "started on an empty database");

    invoker_database::migrate(&pool).await.expect("migrate");
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("still waiting")
        .expect("task")
        .expect("wait");

    // An upgrade: the newest migration is missing.
    sqlx::query(
        "DELETE FROM _sqlx_migrations WHERE version = (SELECT max(version) FROM _sqlx_migrations)",
    )
    .execute(&pool)
    .await
    .expect("delete");
    assert_eq!(pending_migrations(&pool).await.expect("upgrade"), 1);
}

/// At the upgrade, channels of a customer without any rule get every alert,
/// and what is open goes out. So does what a rule names and "KEV only" held
/// back. Nothing else changes for those who have rules, nor for channels that
/// only send reports or open tickets.
#[sqlx::test(migrations = false)]
async fn channels_without_rules_get_every_alert(pool: PgPool) {
    const UPGRADE: i64 = 20270309000001;
    // One of the migrations names this table of the migrator.
    sqlx::raw_sql("CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY)")
        .execute(&pool)
        .await
        .expect("table");
    for m in MIGRATOR.iter().filter(|m| m.version < UPGRADE) {
        sqlx::raw_sql(m.sql.clone())
            .execute(&pool)
            .await
            .expect("older");
    }
    sqlx::raw_sql(
        "INSERT INTO tenants (id, name) VALUES ('00000000-0000-0000-0000-000000000002', 'Has rules'), \
           ('00000000-0000-0000-0000-000000000003', 'KEV only'); \
         INSERT INTO notification_channels (id, name, kind, settings, tenant_id, enabled) VALUES \
           ('00000000-0000-0000-0000-00000000000a', 'mail', 'email', '{}', '00000000-0000-0000-0000-000000000001', TRUE), \
           ('00000000-0000-0000-0000-00000000000b', 'tickets', 'jira', '{}', '00000000-0000-0000-0000-000000000001', TRUE), \
           ('00000000-0000-0000-0000-00000000000c', 'off', 'email', '{}', '00000000-0000-0000-0000-000000000001', FALSE), \
           ('00000000-0000-0000-0000-00000000000d', 'theirs', 'email', '{}', '00000000-0000-0000-0000-000000000002', TRUE), \
           ('00000000-0000-0000-0000-00000000000e', 'kev', 'email', '{}', '00000000-0000-0000-0000-000000000003', TRUE); \
         INSERT INTO alert_rules (name, channel_ids, enabled, tenant_id) VALUES \
           ('off on purpose', ARRAY['00000000-0000-0000-0000-00000000000d'::uuid], FALSE, '00000000-0000-0000-0000-000000000002'); \
         INSERT INTO alert_rules (name, channel_ids, kev_only, event_kinds, tenant_id) VALUES \
           ('kev', ARRAY['00000000-0000-0000-0000-00000000000e'::uuid], TRUE, \
            '{host.offline,vulnerability.critical}', '00000000-0000-0000-0000-000000000003'); \
         INSERT INTO alert_events (kind, severity, dedup_key, title, summary, routed_at, tenant_id) VALUES \
           ('host.offline', 'high', 'a', 'mine', 's', now(), '00000000-0000-0000-0000-000000000001'), \
           ('host.offline', 'high', 'b', 'theirs', 's', now(), '00000000-0000-0000-0000-000000000002'), \
           ('host.offline', 'high', 'c', 'named', 's', now(), '00000000-0000-0000-0000-000000000003'), \
           ('host.disk_full', 'high', 'd', 'not named', 's', now(), '00000000-0000-0000-0000-000000000003'), \
           ('vulnerability.critical', 'high', 'e', 'not exploited', 's', now(), '00000000-0000-0000-0000-000000000003')",
    )
    .execute(&pool)
    .await
    .expect("data");
    let m = MIGRATOR
        .iter()
        .find(|m| m.version == UPGRADE)
        .expect("migration");
    sqlx::raw_sql(m.sql.clone())
        .execute(&pool)
        .await
        .expect("upgrade");
    let rules: Vec<(String, String)> =
        sqlx::query_as("SELECT name, min_severity FROM alert_rules WHERE automatic")
            .fetch_all(&pool)
            .await
            .expect("rules");
    assert_eq!(
        rules,
        [("All alerts: mail 00000000".to_owned(), "info".to_owned())]
    );
    let again: Vec<String> =
        sqlx::query_scalar("SELECT title FROM alert_events WHERE routed_at IS NULL ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("alerts");
    assert_eq!(again, ["mine", "named"]);
}
