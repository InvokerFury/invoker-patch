//! The outbound proxy: who may change it, what is refused, and that its
//! password never comes back.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use invoker_api::AppState;
use invoker_secrets::SecretBox;
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrations = "../../migrations")]
async fn proxy_setting(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let key = SecretBox::generate_key().expect("key");
    let state = AppState::new(
        invoker_database::scope::closed_copy(&pool),
        (*h.state.cfg).clone(),
        None,
    )
    .with_secrets(SecretBox::new(Some(&key), &[]).expect("box"));
    let app = invoker_api::router(state);
    let call =
        async |m: &str, uri: &str, b| json_req(&app, m, uri, b, Some((&h.cookie, &h.csrf))).await;
    // A proxy that refuses everything and tells what it was asked.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let at = l.local_addr().expect("addr").to_string();
    let seen = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = l.accept().await.expect("accept");
        let mut buf = vec![0; 4096];
        let n = s.read(&mut buf).await.expect("read");
        s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n")
            .await
            .expect("write");
        String::from_utf8_lossy(&buf[..n]).to_lowercase()
    });

    let (s, v) = call("GET", "/api/v1/proxy", None).await;
    assert_eq!((s, &v["url"]), (StatusCode::OK, &json!(null)));
    let good = json!({
        "url": format!("http://{at}/"), "username": "svc", "password": "hunter2-secret",
        "direct": ["localhost", " 10.0.0.0/8 ", ".corp.example"],
    });
    for (field, bad) in [
        ("url", json!("proxy:3128")),
        ("url", json!("http://u:hunter2-secret@proxy:3128")),
        ("url", json!("http://proxy:3128/x?y")),
        ("username", json!(null)),
        ("username", json!("a:b")),
        ("password", json!("a\nb")),
        ("direct", json!(["10.0.0.0/64"])),
        ("direct", json!(["http://x"])),
    ] {
        let mut body = good.clone();
        body[field] = bad;
        let (s, e) = call("PUT", "/api/v1/proxy", Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {e}");
        assert!(!e.to_string().contains("hunter2"), "{e}");
    }

    let (s, v) = call("PUT", "/api/v1/proxy", Some(good.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call("GET", "/api/v1/proxy", None).await;
    assert_eq!(v["url"], json!(format!("http://{at}")));
    assert_eq!(v["has_password"], json!(true));
    assert_eq!(
        v["direct"],
        json!(["localhost", "10.0.0.0/8", ".corp.example"])
    );
    assert!(!v.to_string().contains("hunter2"), "{v}");
    let sealed: String = sqlx::query_scalar("SELECT password FROM outbound_proxy")
        .fetch_one(&pool)
        .await
        .expect("stored");
    assert!(!sealed.contains("hunter2"), "{sealed}");
    let audit: String = sqlx::query_scalar(
        "SELECT string_agg(details::text, ' ') FROM audit_logs WHERE action = 'proxy.update'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert!(
        audit.contains("password_set") && !audit.contains("hunter2"),
        "{audit}"
    );

    // The stored password stays with its address and user.
    let mut keep = good.clone();
    keep["password"] = json!(null);
    let (s, _) = call("PUT", "/api/v1/proxy", Some(keep.clone())).await;
    assert_eq!(s, StatusCode::OK);
    for (field, other) in [("url", "http://evil.example:3128"), ("username", "other")] {
        let mut body = keep.clone();
        body[field] = json!(other);
        let (s, e) = call("PUT", "/api/v1/proxy", Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{e}");
    }

    // The test goes through the proxy, with the login, and says why it fails.
    let (s, t) = call("POST", "/api/v1/proxy/test", None).await;
    assert_eq!((s, &t["ok"]), (StatusCode::OK, &json!(false)), "{t}");
    assert_eq!(t["via"], json!(at));
    assert!(
        t["detail"].as_str().is_some_and(|d| d.contains("proxy")),
        "{t}"
    );
    assert!(!t.to_string().contains("hunter2"), "{t}");
    let seen = seen.await.expect("seen");
    assert!(
        seen.starts_with("connect raw.githubusercontent.com:443 "),
        "{seen}"
    );
    assert!(seen.contains("proxy-authorization: basic"), "{seen}");

    // Key rotation includes the password.
    let next = SecretBox::generate_key().expect("key");
    let both = SecretBox::new(Some(&next), std::slice::from_ref(&key)).expect("box");
    let id = both.key_id().expect("id").to_owned();
    let n = invoker_api::bootstrap::rotate_secrets(&pool, &both, &id)
        .await
        .expect("rotate");
    assert_eq!(n, 1);
    let sealed: String = sqlx::query_scalar("SELECT password FROM outbound_proxy")
        .fetch_one(&pool)
        .await
        .expect("stored");
    let only_new = SecretBox::new(Some(&next), &[]).expect("box");
    assert_eq!(
        only_new.open("proxy", &sealed).expect("open"),
        "hunter2-secret"
    );

    let (s, v) = call("PUT", "/api/v1/proxy", Some(json!({"url": null}))).await;
    assert_eq!((s, &v["url"]), (StatusCode::OK, &json!(null)));

    // Without settings.write there is nothing to see or change.
    sqlx::query("DELETE FROM user_roles")
        .execute(&pool)
        .await
        .expect("roles");
    for (m, uri) in [
        ("GET", "/api/v1/proxy"),
        ("PUT", "/api/v1/proxy"),
        ("POST", "/api/v1/proxy/test"),
    ] {
        let body = (m == "PUT").then(|| json!({"url": null}));
        assert_eq!(
            call(m, uri, body).await.0,
            StatusCode::FORBIDDEN,
            "{m} {uri}"
        );
    }
}
