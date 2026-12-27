//! Integrations API: write-only credentials, validation, permissions,
//! correlation results, manual links and a host's external context.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use invoker_api::AppState;
use invoker_database::repo::integrations as repo;
use invoker_integrations::{ExternalEvent, ExternalHost};
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

const TOKEN: &str = "0424bd59b807674191e7d77572075f33";

async fn host(pool: &PgPool, name: &str, ip: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, facts) \
         VALUES (md5($1), $1, '0.1.0', jsonb_build_object('ip_addresses', jsonb_build_array($2::text))) RETURNING id",
    )
    .bind(name)
    .bind(ip)
    .fetch_one(pool)
    .await
    .expect("agent")
}

fn ext(id: &str, name: &str, ip: &str) -> ExternalHost {
    ExternalHost {
        external_id: id.into(),
        name: name.into(),
        display_name: None,
        ips: vec![ip.into()],
        availability: "available",
        status: None,
        disabled: false,
    }
}

fn problem(id: &str, host: &str) -> ExternalEvent {
    ExternalEvent {
        external_id: id.into(),
        external_host_id: host.into(),
        severity: "high",
        title: "Disk /var is 95% full".into(),
        rule_id: Some("23296".into()),
        occurred_at: OffsetDateTime::now_utc(),
        acknowledged: false,
        point_in_time: false,
        data: json!({"priority": 4}),
    }
}

async fn apply(
    pool: &PgPool,
    id: Uuid,
    hosts: &[ExternalHost],
    events: &[ExternalEvent],
) -> repo::ApplyStats {
    let mut tx = pool.begin().await.expect("tx");
    let s = repo::apply_snapshot(&mut tx, id, hosts, events, true)
        .await
        .expect("apply");
    tx.commit().await.expect("commit");
    s
}

#[sqlx::test(migrations = "../../migrations")]
async fn configure_correlate_and_link(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let state = AppState::new(
        invoker_database::scope::closed_copy(&pool),
        (*h.state.cfg).clone(),
        None,
    )
    .with_secrets(
        SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box"),
    );
    let app = invoker_api::router(state);
    let admin = |m: &'static str, uri: String, b: Option<Value>| {
        let app = app.clone();
        let (c, x) = (h.cookie.clone(), h.csrf.clone());
        async move { json_req(&app, m, &uri, b, Some((&c, &x))).await }
    };

    // Validation.
    for (settings, secret, why) in [
        (
            json!({"kind": "zabbix", "url": "http://zabbix.example.com"}),
            Some(TOKEN),
            "plain http",
        ),
        (
            json!({"kind": "zabbix", "url": "https://zabbix.example.com"}),
            Some("bad token"),
            "token",
        ),
        (
            json!({"kind": "zabbix", "url": "https://zabbix.example.com"}),
            None,
            "no token",
        ),
        (
            json!({"kind": "zabbix", "url": "https://zabbix.example.com", "min_severity": 9}),
            Some(TOKEN),
            "severity",
        ),
        (
            json!({"kind": "nagios", "url": "https://x.example.com"}),
            Some(TOKEN),
            "kind",
        ),
    ] {
        let (s, e) = admin(
            "POST",
            "/api/v1/integrations".into(),
            Some(json!({"name": "Zabbix", "settings": settings, "secret": secret})),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{why}: {e}");
    }

    let (s, i) = admin(
        "POST",
        "/api/v1/integrations".into(),
        Some(json!({"name": "Zabbix prod",
            "settings": {"kind": "zabbix", "url": "https://zabbix.example.com", "min_severity": 3},
            "secret": TOKEN})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{i}");
    assert_eq!(i["has_secret"], true);
    assert_eq!(i["secret_hint"], "••••5f33");
    assert_eq!(i["status"], "never");
    assert!(!i.to_string().contains(TOKEN), "credential never returned");
    let id: Uuid = i["id"].as_str().expect("id").parse().expect("uuid");
    let stored: String = sqlx::query_scalar("SELECT secret FROM integrations WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("secret");
    assert!(!stored.contains(TOKEN), "stored sealed");
    let audit: String = sqlx::query_scalar(
        "SELECT details::text FROM audit_logs WHERE action = 'integration.create'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert!(!audit.contains(TOKEN));

    // Kind cannot change; credential kept when left out.
    let (s, _) = admin(
        "PUT",
        format!("/api/v1/integrations/{id}"),
        Some(json!({"name": "Zabbix prod", "settings": {"kind": "zabbix", "url": "https://zabbix2.example.com"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, i) = admin("GET", format!("/api/v1/integrations/{id}"), None).await;
    assert_eq!(i["has_secret"], true);
    assert_eq!(i["settings"]["url"], "https://zabbix2.example.com");

    // Correlation: by host name (short form) and by IP; unknown stays unlinked.
    let web = host(&pool, "web-01.prod.example.com", "10.0.0.5").await;
    let db = host(&pool, "db-01", "10.0.0.6").await;
    let stats = apply(
        &pool,
        id,
        &[
            ext("1", "WEB-01", "10.9.9.9"),
            ext("2", "database", "10.0.0.6"),
            ext("3", "printer", "10.0.0.99"),
        ],
        &[problem("991:1", "1"), problem("992:3", "3")],
    )
    .await;
    assert_eq!(stats.new_links, 2);
    let (s, page) = admin(
        "GET",
        format!("/api/v1/integrations/{id}/hosts?link=linked"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 2);
    let (_, page) = admin(
        "GET",
        format!("/api/v1/integrations/{id}/hosts?link=unlinked"),
        None,
    )
    .await;
    assert_eq!(page["items"][0]["name"], "printer");
    assert_eq!(page["items"][0]["open_events"], 1);

    let (s, ctx) = admin("GET", format!("/api/v1/hosts/{web}/external-context"), None).await;
    assert_eq!(s, StatusCode::OK, "{ctx}");
    assert_eq!(ctx["links"][0]["link_method"], "hostname");
    assert_eq!(ctx["links"][0]["integration_name"], "Zabbix prod");
    assert_eq!(ctx["events"][0]["title"], "Disk /var is 95% full");
    let (_, ctx) = admin("GET", format!("/api/v1/hosts/{db}/external-context"), None).await;
    assert_eq!(ctx["links"][0]["link_method"], "ip");

    // Manual link moves the printer's alerts to db-01 and frees the old link.
    let (s, e) = admin(
        "PUT",
        format!("/api/v1/integrations/{id}/hosts/3/link"),
        Some(json!({"mode": "agent", "agent_id": db})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let (_, ctx) = admin("GET", format!("/api/v1/hosts/{db}/external-context"), None).await;
    assert_eq!(ctx["links"][0]["link_method"], "manual");
    assert_eq!(ctx["events"].as_array().map(Vec::len), Some(1));
    // The host previously linked to db-01 is excluded, not re-linked automatically.
    apply(
        &pool,
        id,
        &[
            ext("1", "web-01", ""),
            ext("2", "database", "10.0.0.6"),
            ext("3", "printer", ""),
        ],
        &[],
    )
    .await;
    let (_, page) = admin(
        "GET",
        format!("/api/v1/integrations/{id}/hosts?q=database"),
        None,
    )
    .await;
    assert_eq!(page["items"][0]["link_method"], "excluded");
    assert_eq!(page["items"][0]["agent_id"], Value::Null);

    // Exclude web, then back to automatic: correlation links it again.
    let (s, _) = admin(
        "PUT",
        format!("/api/v1/integrations/{id}/hosts/1/link"),
        Some(json!({"mode": "exclude"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, ctx) = admin("GET", format!("/api/v1/hosts/{web}/external-context"), None).await;
    assert_eq!(ctx["links"], json!([]));
    assert_eq!(ctx["events"], json!([]), "events follow the link");
    admin(
        "PUT",
        format!("/api/v1/integrations/{id}/hosts/1/link"),
        Some(json!({"mode": "automatic"})),
    )
    .await;
    apply(
        &pool,
        id,
        &[
            ext("1", "web-01", ""),
            ext("2", "database", "10.0.0.6"),
            ext("3", "printer", ""),
        ],
        &[],
    )
    .await;
    let (_, ctx) = admin("GET", format!("/api/v1/hosts/{web}/external-context"), None).await;
    assert_eq!(ctx["links"][0]["link_method"], "hostname");
    // The empty, complete poll resolved the earlier problem.
    assert!(ctx["events"][0]["resolved_at"].is_string(), "{ctx}");

    let (s, _) = admin(
        "PUT",
        format!("/api/v1/integrations/{id}/hosts/1/link"),
        Some(json!({"mode": "agent", "agent_id": Uuid::new_v4()})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "unknown agent");
    let (s, _) = admin(
        "PUT",
        format!("/api/v1/integrations/{id}/hosts/nope/link"),
        Some(json!({"mode": "exclude"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Sync request and delete.
    let (s, _) = admin("POST", format!("/api/v1/integrations/{id}/sync"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin("DELETE", format!("/api/v1/integrations/{id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, ctx) = admin("GET", format!("/api/v1/hosts/{web}/external-context"), None).await;
    assert_eq!(ctx, json!({"links": [], "events": []}));
}

#[sqlx::test(migrations = "../../migrations")]
async fn auditor_reads_but_cannot_configure(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let auditor: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'auditor'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let (s, u) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "audrey", "password": "Temporary-Pass-991", "role_ids": [auditor]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'audrey'")
        .execute(&pool)
        .await
        .expect("pw");
    let (c, x) = common::login(&h.app, "audrey", "Temporary-Pass-991").await;
    let (s, _) = json_req(&h.app, "GET", "/api/v1/integrations", None, Some((&c, &x))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, e) = json_req(
        &h.app,
        "POST",
        "/api/v1/integrations",
        Some(json!({"name": "Z", "settings": {"kind": "zabbix", "url": "https://z.example.com"}, "secret": TOKEN})),
        Some((&c, &x)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert_eq!(
        e["error"]["message"],
        "missing permission `integrations.write`"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn wazuh_alerts_are_point_in_time(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let state = AppState::new(
        invoker_database::scope::closed_copy(&pool),
        (*h.state.cfg).clone(),
        None,
    )
    .with_secrets(
        SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box"),
    );
    let app = invoker_api::router(state);
    let call = |m: &'static str, uri: String, b: Option<Value>| {
        let app = app.clone();
        let (c, x) = (h.cookie.clone(), h.csrf.clone());
        async move { json_req(&app, m, &uri, b, Some((&c, &x))).await }
    };
    let settings = json!({"kind": "wazuh", "api_url": "https://wazuh.example.com:55000",
        "api_username": "invoker-ro", "indexer_url": "https://wazuh.example.com:9200",
        "indexer_username": "invoker-ro"});
    let (s, e) = call(
        "POST",
        "/api/v1/integrations".into(),
        Some(json!({"name": "Wazuh", "settings": settings, "secret": "api-pass"})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNPROCESSABLE_ENTITY,
        "credential must be JSON: {e}"
    );
    let (s, e) = call(
        "POST",
        "/api/v1/integrations".into(),
        Some(json!({"name": "Wazuh", "settings": settings, "secret": r#"{"api_password": "a"}"#})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNPROCESSABLE_ENTITY,
        "indexer password needed: {e}"
    );
    let secret = r#"{"api_password": "api-pass", "indexer_password": "idx-pass"}"#;
    let (s, i) = call(
        "POST",
        "/api/v1/integrations".into(),
        Some(json!({"name": "Wazuh", "settings": settings, "secret": secret})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{i}");
    assert!(!i.to_string().contains("api-pass") && !i.to_string().contains("idx-pass"));
    let id: Uuid = i["id"].as_str().expect("id").parse().expect("uuid");

    let web = host(&pool, "web-01", "10.0.0.5").await;
    let alert = ExternalEvent {
        point_in_time: true,
        severity: "critical",
        title: "sshd: brute force".into(),
        ..problem("AY1", "001")
    };
    let mut wazuh_host = ext("001", "web-01", "10.0.0.5");
    wazuh_host.status = Some("active".into());
    for _ in 0..2 {
        let mut tx = pool.begin().await.expect("tx");
        repo::apply_snapshot(
            &mut tx,
            id,
            std::slice::from_ref(&wazuh_host),
            std::slice::from_ref(&alert),
            false,
        )
        .await
        .expect("apply");
        tx.commit().await.expect("commit");
    }
    let (_, i) = call("GET", format!("/api/v1/integrations/{id}"), None).await;
    assert_eq!(i["open_events"], 0, "alerts are not open problems");
    let (_, ctx) = call("GET", format!("/api/v1/hosts/{web}/external-context"), None).await;
    assert_eq!(ctx["links"][0]["external_status"], "active");
    assert_eq!(
        ctx["events"].as_array().map(Vec::len),
        Some(1),
        "deduplicated by id"
    );
    assert_eq!(
        ctx["events"][0]["resolved_at"],
        ctx["events"][0]["occurred_at"]
    );
}
