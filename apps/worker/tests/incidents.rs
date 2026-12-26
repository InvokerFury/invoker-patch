//! One alert per open incident, which ends when a person closes it.

use invoker_database::repo::incidents::{self as repo, ALERTS_PER_HOUR, place_waiting};
use invoker_database::repo::security_events as events;
use invoker_security_events::json as parser;
use invoker_worker::alerting::ScanStats;
use invoker_worker::incidents::scan;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

async fn source(pool: &PgPool, tenant: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO security_sources (tenant_id, name, kind, format) VALUES ($1, 'S', 'webhook', 'json') RETURNING id",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
    .expect("source")
}

async fn event(pool: &PgPool, source: Uuid, host: &str, severity: &str) {
    let v = json!({"id": Uuid::new_v4(), "title": "Attack", "rule_id": "1", "host": host, "severity": severity});
    let tenant: Uuid = sqlx::query_scalar("SELECT tenant_id FROM security_sources WHERE id = $1")
        .bind(source)
        .fetch_one(pool)
        .await
        .expect("tenant");
    // The way events arrive: in the scope of their customer.
    let limited = invoker_database::scope::closed_copy(pool);
    invoker_database::scope::tenant(tenant, async {
        let mut c = limited.acquire().await.expect("connection");
        events::store(
            &mut c,
            source,
            &[parser::parse(&v).expect("event")],
            0,
            None,
        )
        .await
        .expect("store");
    })
    .await;
    limited.close().await;
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_long_title_does_not_stop_the_alerts(pool: PgPool) {
    let src = source(&pool, invoker_database::scope::DEFAULT_TENANT).await;
    event(&pool, src, "web-1", "high").await;
    sqlx::query("UPDATE security_events SET title = repeat('é', 400)")
        .execute(&pool)
        .await
        .expect("title");
    assert_eq!(round(&pool).await, (1, 0));
    let bytes: i32 = sqlx::query_scalar("SELECT max(octet_length(title)) FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("alert");
    // Some databases count bytes.
    assert!(bytes <= 300, "{bytes}");
}

async fn round(pool: &PgPool) -> (usize, usize) {
    while place_waiting(pool, 100).await.expect("place").events > 0 {}
    let mut s = ScanStats::default();
    scan(pool, &mut s).await.expect("scan");
    (s.raised, s.resolved)
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_incident_alerts_until_it_is_closed(pool: PgPool) {
    let src = source(&pool, invoker_database::scope::DEFAULT_TENANT).await;
    event(&pool, src, "web-1", "high").await;
    assert_eq!(round(&pool).await, (1, 0));
    event(&pool, src, "web-1", "high").await;
    assert_eq!(round(&pool).await, (0, 0), "the same incident");
    event(&pool, src, "web-1", "critical").await;
    assert_eq!(round(&pool).await, (1, 0), "more severe");
    let id: Uuid = sqlx::query_scalar("SELECT id FROM security_incidents")
        .fetch_one(&pool)
        .await
        .expect("one incident");
    let mut c = pool.acquire().await.expect("connection");
    repo::set_status(&mut c, id, "closed", Some("benign"))
        .await
        .expect("close");
    assert_eq!(round(&pool).await, (0, 1));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_flood_of_incidents_does_not_flood_people(pool: PgPool) {
    let other: Uuid =
        sqlx::query_scalar("INSERT INTO tenants (name) VALUES ('Other') RETURNING id")
            .fetch_one(&pool)
            .await
            .expect("tenant");
    let flood = source(&pool, invoker_database::scope::DEFAULT_TENANT).await;
    let calm = source(&pool, other).await;
    for n in 0..ALERTS_PER_HOUR * 2 + 5 {
        event(&pool, flood, &format!("web-{n}"), "high").await;
    }
    event(&pool, calm, "web-1", "high").await;
    let most = usize::try_from(ALERTS_PER_HOUR).expect("small");
    assert_eq!(round(&pool).await, (most + 1, 0));
    let of: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_events WHERE tenant_id = $1")
        .bind(other)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(of, 1);
    // The others do not hide a critical one.
    event(&pool, flood, "db-1", "critical").await;
    assert_eq!(round(&pool).await, (1, 0));
    // Later the others get theirs, if they are still open, again so many.
    // Closing some makes no place for more.
    for expected in [most, 5] {
        sqlx::query("UPDATE alert_events SET created_at = created_at - interval '2 hours'")
            .execute(&pool)
            .await
            .expect("later");
        assert_eq!(round(&pool).await, (expected, 0));
        sqlx::query("UPDATE security_incidents SET status = 'closed', verdict = 'benign', closed_at = now() \
             WHERE id IN (SELECT (details->>'incident_id')::uuid FROM alert_events WHERE severity = 'high' LIMIT 3)")
            .execute(&pool)
            .await
            .expect("close");
        assert_eq!(round(&pool).await.0, 0);
    }
}
