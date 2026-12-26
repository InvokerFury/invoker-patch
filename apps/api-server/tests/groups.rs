//! Host groups and environments: CRUD, membership, host filters, audit,
//! and alert routing limited to groups and environments.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use invoker_api::AppState;
use invoker_database::repo::alerts::{self, NewEvent};
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

async fn host(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5($1), $1, '0.1.0') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("agent")
}

struct T {
    h: Harness,
    app: axum::Router,
}

impl T {
    async fn call(&self, m: &str, uri: &str, b: Option<Value>) -> (StatusCode, Value) {
        json_req(&self.app, m, uri, b, Some((&self.h.cookie, &self.h.csrf))).await
    }
}

async fn setup(pool: &PgPool) -> T {
    let h = Harness::new(pool).await;
    let state = AppState::new(
        invoker_database::scope::closed_copy(pool),
        (*h.state.cfg).clone(),
        None,
    )
    .with_secrets(SecretBox::new(Some(&SecretBox::generate_key().expect("ok")), &[]).expect("ok"));
    let app = invoker_api::router(state);
    T { h, app }
}

#[sqlx::test(migrations = "../../migrations")]
async fn groups_environments_and_filters(pool: PgPool) {
    let t = setup(&pool).await;
    let web = host(&pool, "web-01").await;
    let db = host(&pool, "db-01").await;
    let _lab = host(&pool, "lab-01").await;

    // Create, validate, reject duplicates (case-insensitive).
    let (s, g) = t
        .call(
            "POST",
            "/api/v1/host-groups",
            Some(json!({"name": "Web tier", "description": "Public web servers"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let web_group = g["id"].as_str().expect("id").to_owned();
    let (s, e) = t
        .call(
            "POST",
            "/api/v1/host-groups",
            Some(json!({"name": "web TIER"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let (s, _) = t
        .call("POST", "/api/v1/host-groups", Some(json!({"name": "  "})))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, g) = t
        .call(
            "POST",
            "/api/v1/host-groups",
            Some(json!({"name": "Databases"})),
        )
        .await;
    let db_group = g["id"].as_str().expect("id").to_owned();

    // Membership from the group side, and from the host side.
    let (s, g) = t
        .call(
            "PUT",
            &format!("/api/v1/host-groups/{web_group}/members"),
            Some(json!({"agent_ids": [web, web]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["host_count"], 1);
    let (s, _) = t
        .call(
            "PUT",
            &format!("/api/v1/host-groups/{web_group}/members"),
            Some(json!({"agent_ids": [Uuid::new_v4()]})),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, e) = t
        .call(
            "PATCH",
            &format!("/api/v1/hosts/{db}/context"),
            Some(json!({"environment": "production", "group_ids": [db_group, web_group]})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    for bad in [
        json!({"environment": "Prod Env"}),
        json!({"group_ids": [Uuid::new_v4()]}),
    ] {
        let (s, _) = t
            .call("PATCH", &format!("/api/v1/hosts/{db}/context"), Some(bad))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }
    t.call(
        "PATCH",
        &format!("/api/v1/hosts/{web}/context"),
        Some(json!({"environment": "staging"})),
    )
    .await;

    // Hosts carry their groups and environment; filters work.
    let (_, page) = t
        .call("GET", &format!("/api/v1/hosts?group_id={web_group}"), None)
        .await;
    let names: Vec<&str> = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|h| h["hostname"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["db-01", "web-01"]);
    let (_, page) = t
        .call("GET", "/api/v1/hosts?environment=production", None)
        .await;
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["hostname"], "db-01");
    assert_eq!(
        page["items"][0]["group_names"],
        json!(["Databases", "Web tier"])
    );
    let (_, envs) = t.call("GET", "/api/v1/host-environments", None).await;
    assert_eq!(envs, json!(["production", "staging"]));

    // Clearing the environment with null.
    t.call(
        "PATCH",
        &format!("/api/v1/hosts/{web}/context"),
        Some(json!({"environment": null})),
    )
    .await;
    let (_, d) = t.call("GET", &format!("/api/v1/hosts/{web}"), None).await;
    assert_eq!(d["environment"], Value::Null);

    let (_, list) = t.call("GET", "/api/v1/host-groups", None).await;
    assert_eq!(list[0]["name"], "Databases");
    assert_eq!(list[1]["host_count"], 2);

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action LIKE 'host_group.%' OR action = 'host.context_update'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert!(audited >= 6, "{audited}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn alert_rules_route_by_group_and_environment(pool: PgPool) {
    let t = setup(&pool).await;
    let web = host(&pool, "web-01").await;
    let db = host(&pool, "db-01").await;
    let (_, ch) = t
        .call(
            "POST",
            "/api/v1/notification-channels",
            Some(json!({
                "name": "Web team",
                "settings": {"kind": "telegram", "chat_id": "-1001"},
                "secret": "123456:AAF-test_token_value_abcdefghijk"
            })),
        )
        .await;
    let ch = ch["id"].as_str().expect("id").to_owned();
    let (_, g) = t
        .call("POST", "/api/v1/host-groups", Some(json!({"name": "Web"})))
        .await;
    let group = g["id"].as_str().expect("id").to_owned();
    t.call(
        "PUT",
        &format!("/api/v1/host-groups/{group}/members"),
        Some(json!({"agent_ids": [web]})),
    )
    .await;
    let checks = format!("/api/v1/host-groups/{group}/health-checks");
    let web_checks = json!([{"kind": "service", "name": "nginx"}, {"kind": "port", "port": 443}]);
    let (s, g) = t
        .call("PUT", &checks, Some(json!({"checks": web_checks})))
        .await;
    assert_eq!((s, &g["health_checks"]), (StatusCode::OK, &web_checks));
    let many: Vec<_> = (1..=21)
        .map(|p| json!({"kind": "port", "port": p}))
        .collect();
    for bad in [
        json!(many),
        json!([{"kind": "port", "port": 0}]),
        json!([{"kind": "port", "port": 80, "host": "10.0.0.1"}]),
        json!([{"kind": "service", "name": "nginx; reboot"}]),
        json!([{"kind": "command", "command": "true"}]),
    ] {
        let (s, r) = t.call("PUT", &checks, Some(json!({"checks": bad}))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {r}");
        assert!(r["error"]["message"].is_string(), "{bad}: {r}");
    }
    t.call(
        "PATCH",
        &format!("/api/v1/hosts/{db}/context"),
        Some(json!({"environment": "production"})),
    )
    .await;

    for (body, why) in [
        (json!({"group_ids": [Uuid::new_v4()]}), "unknown group"),
        (json!({"environments": ["Prod!"]}), "bad environment"),
    ] {
        let mut b = json!({"name": "x", "min_severity": "high", "channel_ids": [ch]});
        b.as_object_mut()
            .expect("obj")
            .extend(body.as_object().expect("obj").clone());
        let (s, _) = t.call("POST", "/api/v1/alert-rules", Some(b)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{why}");
    }
    let (s, r) = t
        .call(
            "POST",
            "/api/v1/alert-rules",
            Some(json!({"name": "Web only", "min_severity": "high", "channel_ids": [ch], "group_ids": [group]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["group_ids"], json!([group]));
    let (s, r2) = t
        .call(
            "POST",
            "/api/v1/alert-rules",
            Some(json!({"name": "Production", "min_severity": "high", "channel_ids": [ch], "environments": ["production"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r2}");

    let mut tx = pool.begin().await.expect("tx");
    for (agent, key) in [(web, "w"), (db, "d")] {
        alerts::emit(
            &mut tx,
            &NewEvent {
                kind: "vulnerability.new".into(),
                severity: "critical".into(),
                dedup_key: key.into(),
                title: key.into(),
                summary: "s".into(),
                details: json!({}),
                agent_id: Some(agent),
                ..NewEvent::default()
            },
        )
        .await
        .expect("emit");
    }
    tx.commit().await.expect("commit");
    alerts::route_pending(&pool, 10).await.expect("route");
    let routed: Vec<(String, String)> = sqlx::query_as(
        "SELECT e.dedup_key, r.name FROM notification_deliveries d \
         JOIN alert_events e ON e.id = d.event_id JOIN alert_rules r ON r.id = d.rule_id ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("deliveries");
    assert_eq!(
        routed,
        [
            ("d".to_owned(), "Production".to_owned()),
            ("w".to_owned(), "Web only".to_owned())
        ]
    );

    // Deleting the group disables the rule that only matched it, instead
    // of letting it match every host.
    let (s, del) = t
        .call("DELETE", &format!("/api/v1/host-groups/{group}"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(del["disabled_rules"], json!(["Web only"]));
    let (enabled, groups): (bool, Vec<Uuid>) =
        sqlx::query_as("SELECT enabled, group_ids FROM alert_rules WHERE name = 'Web only'")
            .fetch_one(&pool)
            .await
            .expect("rule");
    assert!(!enabled);
    assert!(groups.is_empty());
}
