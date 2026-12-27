//! Network devices: what may be entered, who may do so, and that a login is
//! never shown again.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const DEVICES: &str = "/api/v1/aiops/network-devices";

fn v2c(host: &str) -> Value {
    json!({"name": "Core", "access": {"host": host, "login": {"version": "v2c"}},
        "secret": {"community": "very-secret"}})
}

/// Without a new login.
fn keep(mut body: Value) -> Value {
    body.as_object_mut().expect("object").remove("secret");
    body
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_login_is_sealed_and_needed_again_for_another_address(pool: PgPool) {
    let key = SecretBox::generate_key().expect("key");
    let mut h = Harness::new(&pool).await;
    h.state = h
        .state
        .with_secrets(SecretBox::new(Some(&key), &[]).expect("box"));
    h.app = invoker_api::router(h.state.clone());
    let (s, d) = h.admin("POST", DEVICES, Some(v2c("SW1.Example.com"))).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    assert_eq!(d["access"]["host"], "sw1.example.com");
    assert_eq!(
        (&d["access"]["port"], &d["interval_secs"]),
        (&json!(161), &json!(300))
    );
    let id: Uuid = d["id"].as_str().expect("id").parse().expect("id");
    let one = format!("{DEVICES}/{id}");
    let (s, _) = h.admin("POST", DEVICES, Some(v2c("sw2"))).await;
    assert_eq!(s, StatusCode::CONFLICT, "the name is used");

    let with = |patch: Value| {
        let mut b = v2c("sw1");
        b["name"] = "x".into();
        for (k, v) in patch.as_object().expect("patch") {
            b[k] = v.clone();
        }
        b
    };
    let v3 = |cipher: Value| json!({"host": "sw1", "login": {"version": "v3", "user": "m", "digest": "sha256", "cipher": cipher}});
    for bad in [
        keep(with(json!({}))),
        with(json!({"name": " "})),
        with(json!({"access": {"host": "http://sw1/", "login": {"version": "v2c"}}})),
        with(json!({"access": {"host": "sw1", "port": 0, "login": {"version": "v2c"}}})),
        with(json!({"access": {"host": "sw1", "login": {"version": "v1"}}})),
        with(json!({"access": {"host": "sw1", "login": {"version": "v2c"}, "write": true}})),
        with(json!({"access": v3(Value::Null)})),
        with(json!({"access": v3(Value::Null), "secret": {"password": "short"}})),
        with(json!({"access": v3(json!("aes128")), "secret": {"password": "long-enough"}})),
        with(
            json!({"access": v3(json!("des")), "secret": {"password": "long-enough", "cipher_password": "long-enough"}}),
        ),
        with(json!({"severity": "info"})),
        with(json!({"interval_secs": 59})),
        with(json!({"tenant_id": id})),
    ] {
        let (s, v) = h.admin("POST", DEVICES, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }

    // The stored login goes nowhere else.
    let (s, v) = h.admin("PUT", &one, Some(keep(v2c("evil.example")))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let mut same = keep(v2c("sw1.example.com"));
    same["enabled"] = false.into();
    let (s, v) = h.admin("PUT", &one, Some(same)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = h.admin("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "it is off: {v}");
    let (s, v) = h.admin("PUT", &one, Some(v2c("sw9"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = h.admin("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);

    let (_, list) = h.admin("GET", DEVICES, None).await;
    let (_, detail) = h.admin("GET", &one, None).await;
    let logs: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, details FROM audit_logs WHERE action LIKE 'network_device.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    let secrets: Vec<_> = logs.iter().map(|(_, d)| d["secret"].clone()).collect();
    assert_eq!(secrets, ["set", "unchanged", "set"]);
    let sealed: String = sqlx::query_scalar("SELECT secret FROM snmp_devices")
        .fetch_one(&pool)
        .await
        .expect("sealed");
    let all = format!("{d} {list} {detail} {logs:?} {sealed}");
    assert!(!all.contains("very-secret"), "{all}");
    assert!(!format!("{list} {detail}").contains(&sealed));

    // A new master key also seals these logins.
    let new = SecretBox::generate_key().expect("key");
    let both = SecretBox::new(Some(&new), &[key]).expect("box");
    let key_id = both.key_id().expect("id").to_owned();
    let n = invoker_api::bootstrap::rotate_secrets(&pool, &both, &key_id).await;
    assert_eq!(n.expect("rotate"), 1);
    let sealed: String = sqlx::query_scalar("SELECT secret FROM snmp_devices")
        .fetch_one(&pool)
        .await
        .expect("sealed");
    let alone = SecretBox::new(Some(&new), &[]).expect("box");
    let open = alone.open(&invoker_snmp::secret_context(id), &sealed);
    assert_eq!(&*open.expect("open"), r#"{"community":"very-secret"}"#);

    let (s, _) = h.admin("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = h.admin("GET", &one, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn ports_are_watched_by_those_who_may(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let mut ids: Vec<(Uuid, i64)> = vec![];
    for name in ["a", "b"] {
        ids.push(
            sqlx::query_as(
                "WITH d AS (INSERT INTO snmp_devices (name, access, secret, severity, interval_secs, updater_name) \
                   VALUES ($1, '{\"host\": \"x\"}', 'x', 'high', 300, 'x') RETURNING id) \
                 INSERT INTO snmp_ports (device_id, name, if_index, enabled, state) \
                   SELECT id, 'ge1', 1, true, 'up' FROM d RETURNING device_id, id",
            )
            .bind(name)
            .fetch_one(&pool)
            .await
            .expect("device"),
        );
    }
    let ((a, port), (_, foreign)) = (ids[0], ids[1]);
    let one = format!("{DEVICES}/{a}");
    let body = json!({"ports": [port, foreign], "watched": true});
    for _ in 0..2 {
        let uri = format!("{one}/ports");
        let (s, v) = h.admin("PUT", &uri, Some(body.clone())).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    }
    let watched: Vec<i64> = sqlx::query_scalar("SELECT id FROM snmp_ports WHERE watched")
        .fetch_all(&pool)
        .await
        .expect("ports");
    assert_eq!(watched, [port], "not those of another device");
    let audited: Vec<Value> =
        sqlx::query_scalar("SELECT details FROM audit_logs WHERE action = 'network_device.watch'")
            .fetch_all(&pool)
            .await
            .expect("audit");
    assert_eq!(audited.len(), 1, "a change that changes nothing is none");
    assert_eq!(audited[0]["ports"], json!(["ge1"]));
    for (uri, status) in [
        (format!("{one}/traffic?port={port}"), StatusCode::OK),
        (
            format!("{one}/traffic?port={foreign}"),
            StatusCode::NOT_FOUND,
        ),
        (
            format!("{one}/traffic?port={port}&days=91"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        assert_eq!(h.admin("GET", &uri, None).await.0, status, "{uri}");
    }

    let role: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'security_analyst'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let new = json!({"username": "reader", "password": "Initial-Passw0rd-123", "role_ids": [role]});
    let (s, u) = h.admin("POST", "/api/v1/users", Some(new)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "reader", "Initial-Passw0rd-123").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let (s, d) = json_req(&h.app, "GET", &one, None, auth).await;
    assert_eq!((s, &d["ports"][0]["name"]), (StatusCode::OK, &json!("ge1")));
    for (method, uri, body) in [
        ("POST", DEVICES.to_owned(), Some(v2c("x"))),
        ("PUT", one.clone(), Some(v2c("x"))),
        ("DELETE", one.clone(), None),
        ("POST", format!("{one}/run"), None),
        ("PUT", format!("{one}/ports"), Some(body)),
    ] {
        let (s, _) = json_req(&h.app, method, &uri, body, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}
