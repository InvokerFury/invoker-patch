//! Setting up audit forwarding: checks, permission, the test message, and
//! that turning it off is sent to the SIEM as well.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use serde_json::json;
use sqlx::PgPool;
use tokio::io::AsyncReadExt;

#[sqlx::test(migrations = "../../migrations")]
async fn audit_forwarding_setting(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let app = invoker_api::router(h.state.clone());
    let call =
        async |m: &str, uri: &str, b| json_req(&app, m, uri, b, Some((&h.cookie, &h.csrf))).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let good = json!({
        "enabled": true, "host": "127.0.0.1", "port": port, "transport": "tcp",
        "format": "cef", "framing": "newline",
    });
    for (field, bad) in [
        ("host", json!("")),
        ("host", json!("https://siem")),
        ("host", json!("a b")),
        ("port", json!(0)),
        ("port", json!(70000)),
        ("transport", json!("http")),
        ("format", json!("xml")),
        ("framing", json!("none")),
    ] {
        let mut body = good.clone();
        body[field] = bad;
        let (s, e) = call("PUT", "/api/v1/audit-forwarding", Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {e}");
    }
    let mut body = good.clone();
    body["transport"] = json!("tls");
    body["ca_pem"] = json!("nonsense");
    let (s, _) = call("PUT", "/api/v1/audit-forwarding", Some(body)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, t) = call("POST", "/api/v1/audit-forwarding/test", Some(good.clone())).await;
    assert_eq!((s, &t["sent"]), (StatusCode::OK, &json!(true)), "{t}");
    let (mut c, _) = l.accept().await.expect("accept");
    let mut got = String::new();
    c.read_to_string(&mut got).await.expect("read");
    assert!(got.contains("Test message from Invoker Patch"), "{got}");
    drop(l);
    let (_, t) = call("POST", "/api/v1/audit-forwarding/test", Some(good.clone())).await;
    assert_eq!(t["sent"], json!(false));
    assert!(
        t["error"].as_str().is_some_and(|e| e.contains("refused")),
        "{t}"
    );

    let (s, v) = call("PUT", "/api/v1/audit-forwarding", Some(good.clone())).await;
    assert_eq!(
        (s, &v["destination"]["port"]),
        (StatusCode::OK, &json!(port))
    );
    let mut off = good.clone();
    off["enabled"] = json!(false);
    let (s, v) = call("PUT", "/api/v1/audit-forwarding", Some(off)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v["status"]["waiting"],
        json!(2),
        "turned on, and turned off"
    );

    // Whoever may not read the audit log may not send it away either.
    sqlx::query("DELETE FROM role_permissions WHERE permission_code = 'audit.read'")
        .execute(&pool)
        .await
        .expect("permission");
    let (s, e) = call("PUT", "/api/v1/audit-forwarding", Some(good.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    sqlx::query("DELETE FROM user_roles")
        .execute(&pool)
        .await
        .expect("roles");
    for (m, uri) in [
        ("GET", "/api/v1/audit-forwarding"),
        ("PUT", "/api/v1/audit-forwarding"),
        ("POST", "/api/v1/audit-forwarding/test"),
    ] {
        let body = (m != "GET").then(|| good.clone());
        assert_eq!(
            call(m, uri, body).await.0,
            StatusCode::FORBIDDEN,
            "{m} {uri}"
        );
    }
}
