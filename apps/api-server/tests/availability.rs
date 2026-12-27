//! Availability (SLA): figures, target, scope and the downloads.

mod common;

use axum::http::StatusCode;
use common::Harness;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// A host enrolled at the start of December 2025, with days of uptime.
async fn host(pool: &PgPool, name: &str, env: &str, days: &[(i32, f64, f64, f64, i32)]) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, environment, enrolled_at) \
         VALUES (md5($1), $1, '0.7.0', $2, '2025-11-01') RETURNING id",
    )
    .bind(name)
    .bind(env)
    .fetch_one(pool)
    .await
    .expect("agent");
    for (day, up, down, planned, outages) in days {
        sqlx::query(
            "INSERT INTO host_availability_daily VALUES ($1, make_date(2025, 12, $2), $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(day)
        .bind(up)
        .bind(down)
        .bind(planned)
        .bind(outages)
        .execute(pool)
        .await
        .expect("day");
    }
    id
}

async fn seed(pool: &PgPool) {
    host(
        pool,
        "steady",
        "production",
        &[(1, 86_400.0, 0.0, 0.0, 0), (2, 86_400.0, 0.0, 0.0, 0)],
    )
    .await;
    // Exactly at the target of 99.9%, and an hour of patching.
    host(
        pool,
        "edge",
        "production",
        &[(1, 99_900.0, 100.0, 3600.0, 1)],
    )
    .await;
    host(
        pool,
        "poor",
        "staging",
        &[(1, 43_200.0, 43_200.0, 0.0, 2), (31, 86_400.0, 0.0, 0.0, 0)],
    )
    .await;
    host(pool, "=silent", "staging", &[]).await;
    sqlx::query(
        "WITH c AS (INSERT INTO external_checks (name, target, severity, interval_secs, updater_name) VALUES \
             ('Shop', '{\"kind\": \"website\", \"url\": \"https://shop.example/\"}', 'high', 60, 'x'), \
             ('Registration', '{\"kind\": \"domain\", \"domain\": \"shop.example\"}', 'high', 86400, 'x') RETURNING id, name) \
         INSERT INTO external_check_hours SELECT id, h, 3540, 60, 1, 1, 1 FROM c, \
           generate_series('2025-11-30 23:00Z'::timestamptz, '2025-12-01 01:00Z', '1 hour') h WHERE name = 'Shop'",
    )
    .execute(pool)
    .await
    .expect("checks");
}

/// The body of a download as text.
async fn text(h: &Harness, uri: &str) -> (StatusCode, String) {
    use tower::ServiceExt;
    let req = axum::http::Request::get(uri)
        .header("cookie", &h.cookie)
        .body(axum::body::Body::empty())
        .expect("request");
    let r = h.app.clone().oneshot(req).await.expect("answer");
    let status = r.status();
    let body = axum::body::to_bytes(r.into_body(), 1 << 24).await;
    (
        status,
        String::from_utf8_lossy(&body.expect("body")).into_owned(),
    )
}

fn names(v: &Value) -> Vec<&str> {
    v["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["name"].as_str().expect("name"))
        .collect()
}

const DECEMBER: &str = "from=2025-12-01&to=2025-12-31";

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn uptime_against_a_target(pool: PgPool) {
    let h = Harness::new(&pool).await;
    seed(&pool).await;
    let get = async |q: String| {
        h.admin("GET", &format!("/api/v1/availability?{q}"), None)
            .await
    };

    let (s, v) = get(format!("{DECEMBER}&target=99.9")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Worst first; without figures last; a domain has no uptime.
    assert_eq!(names(&v), ["poor", "Shop", "edge", "steady", "=silent"]);
    let i = &v["items"];
    let status: Vec<_> = i
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["status"].clone())
        .collect();
    assert_eq!(status, ["missed", "missed", "met", "met", "not_measured"]);
    assert_eq!(i[0]["uptime"], 75.0);
    assert_eq!(i[0]["outages"], 2);
    assert_eq!(i[0]["days"].as_array().expect("days").len(), 31);
    assert_eq!(
        (&i[0]["days"][0], &i[0]["days"][1], &i[0]["days"][30]),
        (&json!(50.0), &Value::Null, &json!(100.0))
    );
    // The hour before the period is left out.
    assert_eq!(
        (&i[1]["down_secs"], &i[1]["outages"]),
        (&json!(120.0), &Value::Null)
    );
    assert_eq!(i[2]["planned_secs"], 3600.0);
    assert_eq!(i[4]["uptime"], Value::Null);
    let t = &v["totals"];
    assert_eq!(
        (&t["met"], &t["missed"], &t["not_measured"]),
        (&json!(2), &json!(2), &json!(1))
    );
    assert_eq!(v["since"], "2025-12-01");

    // The same time misses a higher target. Hosts of one environment only.
    let (_, v) = get(format!("{DECEMBER}&target=99.95&environment=production")).await;
    assert_eq!(names(&v), ["edge", "steady"]);
    assert_eq!(v["items"][0]["status"], "missed");
    // Revoked later: the finished month stays as it was, a later one is without it.
    sqlx::query("UPDATE agents SET status = 'revoked' WHERE hostname = 'edge'")
        .execute(&pool)
        .await
        .expect("revoke");
    let (_, v) = get(format!("{DECEMBER}&environment=production")).await;
    assert_eq!(names(&v), ["edge", "steady"]);
    let (_, v) = get("from=2025-11-01&to=2025-11-30&environment=production".into()).await;
    assert_eq!(names(&v), ["steady"]);
    let (_, v) = get(format!("{DECEMBER}&limit=1&offset=1")).await;
    assert_eq!((names(&v), &v["total"]), (vec!["Shop"], &json!(5)));

    for bad in [
        "target=101",
        "target=49.9",
        "target=NaN",
        "from=2025-12-02&to=2025-12-01",
        "from=2024-01-01&to=2025-12-31",
        "from=x",
    ] {
        let (s, _) = get(bad.into()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_report_can_be_downloaded(pool: PgPool) {
    let h = Harness::new(&pool).await;
    seed(&pool).await;
    let get = async |q: &str| text(&h, &format!("/api/v1/reports/availability?{q}")).await;
    let (s, csv) = get(&format!("{DECEMBER}&target=99.9")).await;
    assert_eq!(s, StatusCode::OK, "{csv}");
    let line = |name: &str| {
        csv.lines()
            .find(|l| l.contains(name))
            .unwrap_or_else(|| panic!("{name} in {csv}"))
            .to_owned()
    };
    assert!(
        line("poor").contains("75.000%") && line("poor").contains("Missed"),
        "{csv}"
    );
    assert!(
        line("edge").contains("99.900%") && line("edge").contains("Met"),
        "{csv}"
    );
    assert!(line("silent").contains("not measured"), "{csv}");
    // A name is never a formula in a spreadsheet.
    assert!(!csv.lines().any(|l| l.starts_with('=')), "{csv}");
    let (s, pdf) = get(&format!("{DECEMBER}&format=pdf")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(pdf.starts_with("%PDF"));
    for bad in ["target=20", "from=2020-01-01&to=2025-12-31"] {
        assert_eq!(get(bad).await.0, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    let (s, _) = text(&h, "/api/v1/reports/inventory?target=99").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // The figures need the permission for figures, in a report too.
    sqlx::query("DELETE FROM role_permissions WHERE permission_code = 'metrics.read'")
        .execute(&pool)
        .await
        .expect("permission");
    let (s, _) = text(&h, "/api/v1/reports/availability").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        text(&h, "/api/v1/reports/inventory").await.0,
        StatusCode::OK
    );
}
