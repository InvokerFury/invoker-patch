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
