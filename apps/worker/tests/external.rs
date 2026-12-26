//! External checks: from the due check to the alert, against a real database.

use invoker_database::repo::external_checks::{self as repo, CheckInput};
use invoker_external_checks::Registries;
use invoker_worker::alerting::ScanStats;
use invoker_worker::external::{one, scan};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

async fn save(pool: &PgPool, id: Option<Uuid>, target: Value, enabled: bool) -> Uuid {
    let mut c = pool.acquire().await.expect("connection");
    let input = CheckInput {
        name: "Shop",
        target,
        severity: "high",
        interval_secs: 300,
        enabled,
    };
    repo::save(&mut c, id, &input, "admin").await.expect("save")
}

/// Everything that is due, and how much that was.
async fn round(pool: &PgPool) -> usize {
    let due = repo::claim_due(pool, 10).await.expect("claim");
    for d in &due {
        one(pool, &Registries::default(), false, d).await;
    }
    due.len()
}

async fn make_due(pool: &PgPool) {
    sqlx::query("UPDATE external_checks SET next_run_at = now()")
        .execute(pool)
        .await
        .expect("due");
}

/// Due as planned, `secs` after the last check.
async fn after(pool: &PgPool, secs: i32) {
    sqlx::query(
        "UPDATE external_checks SET checked_at = now() - make_interval(secs => $1), next_run_at = now()",
    )
    .bind(f64::from(secs))
    .execute(pool)
    .await
    .expect("after");
}

async fn alerts(pool: &PgPool) -> (usize, usize) {
    let mut s = ScanStats::default();
    scan(pool, &mut s).await.expect("scan");
    (s.raised, s.resolved)
}

async fn state(pool: &PgPool) -> repo::ExternalCheck {
    repo::list(pool).await.expect("list").remove(0)
}

async fn wait_secs(pool: &PgPool) -> i32 {
    sqlx::query_scalar(
        "SELECT round(extract(epoch FROM next_run_at - now()))::int FROM external_checks",
    )
    .fetch_one(pool)
    .await
    .expect("wait")
}

fn port(port: u16) -> Value {
    json!({"kind": "port", "host": "127.0.0.1", "port": port})
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn two_failures_raise_one_alert_that_ends_by_itself(pool: PgPool) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let at = l.local_addr().expect("address");
    let id = save(&pool, None, port(at.port()), true).await;
    assert_eq!(round(&pool).await, 1);
    assert_eq!(round(&pool).await, 0, "not due again");
    let c = state(&pool).await;
    assert_eq!(c.state.as_deref(), Some("ok"), "{:?}", c.detail);
    assert_eq!(c.uptime_day, None, "no time has passed");
    assert!(c.response_ms.is_some());
    assert_eq!(alerts(&pool).await, (0, 0));

    drop(l);
    after(&pool, 300).await;
    round(&pool).await;
    assert_eq!(alerts(&pool).await, (0, 0), "one failure can be chance");
    assert!(
        (55..=60).contains(&wait_secs(&pool).await),
        "tried again soon"
    );
    after(&pool, 60).await;
    round(&pool).await;
    assert!(wait_secs(&pool).await > 250, "then as often as usual");
    assert_eq!(alerts(&pool).await, (1, 0));
    assert_eq!(alerts(&pool).await, (0, 0), "only one");
    let c = state(&pool).await;
    assert_eq!(c.detail.as_deref(), Some("the connection was refused"));
    // Up for 300 seconds, then down for 60. Asking again and again adds nothing.
    for _ in 0..3 {
        make_due(&pool).await;
        round(&pool).await;
    }
    let up = state(&pool).await.uptime_day.expect("uptime");
    assert!((up - 100.0 * 300.0 / 360.0).abs() < 1.5, "{up}");

    let _l = TcpListener::bind(at).await.expect("bind again");
    make_due(&pool).await;
    round(&pool).await;
    assert_eq!(alerts(&pool).await, (0, 1));

    // Turned off, an open alert ends as well.
    save(&pool, Some(id), port(1), true).await;
    assert_eq!(state(&pool).await.uptime_day, None, "another target");
    for _ in 0..2 {
        make_due(&pool).await;
        round(&pool).await;
    }
    assert_eq!(alerts(&pool).await, (1, 0));
    save(&pool, Some(id), port(1), false).await;
    make_due(&pool).await;
    assert_eq!(round(&pool).await, 0);
    assert_eq!(alerts(&pool).await, (0, 1));
    save(&pool, Some(id), port(1), true).await;
    assert_eq!(state(&pool).await.state, None);
    assert_eq!(alerts(&pool).await, (0, 0), "the old result is no alert");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_changed_check_does_not_take_an_old_result(pool: PgPool) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let id = save(&pool, None, port(l.local_addr().expect("a").port()), true).await;
    let old = repo::claim_due(&pool, 10).await.expect("claim").remove(0);
    assert!(repo::claim_due(&pool, 10).await.expect("claim").is_empty());
    save(&pool, Some(id), port(1), true).await;
    let new = repo::claim_due(&pool, 10).await.expect("claim").remove(0);
    one(&pool, &Registries::default(), false, &old).await;
    assert_eq!(state(&pool).await.state, None);
    one(&pool, &Registries::default(), false, &new).await;
    assert_eq!(state(&pool).await.state.as_deref(), Some("failing"));
}

/// Another customer cannot look into the network of the server, and its
/// alerts stay with it.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn other_customers_reach_only_public_addresses(pool: PgPool) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tenant: Uuid =
        sqlx::query_scalar("INSERT INTO tenants (name) VALUES ('Other') RETURNING id")
            .fetch_one(&pool)
            .await
            .expect("tenant");
    save(&pool, None, port(l.local_addr().expect("a").port()), true).await;
    sqlx::query("UPDATE external_checks SET tenant_id = $1")
        .bind(tenant)
        .execute(&pool)
        .await
        .expect("move");
    for _ in 0..2 {
        make_due(&pool).await;
        assert_eq!(round(&pool).await, 1);
    }
    let c = state(&pool).await;
    assert!(
        c.detail
            .as_deref()
            .is_some_and(|d| d.contains("private network")),
        "{c:?}"
    );
    assert_eq!(alerts(&pool).await, (1, 0));
    let of: Uuid = sqlx::query_scalar("SELECT tenant_id FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("alert");
    assert_eq!(of, tenant);
    sqlx::query("UPDATE tenants SET is_active = false WHERE id = $1")
        .bind(tenant)
        .execute(&pool)
        .await
        .expect("pause");
    make_due(&pool).await;
    assert_eq!(round(&pool).await, 0, "a paused customer");
}
