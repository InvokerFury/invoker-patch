//! The look for a newer release, against a local server.

use axum::Router;
use axum::routing::get;
use invoker_cve_intelligence::fetch::Fetcher;
use invoker_database::repo::server_release;
use invoker_worker::updates::check;
use sqlx::PgPool;

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_newest_release_is_remembered(pool: PgPool) {
    let app = Router::new()
        .route("/new", get(|| async { r#"{"tag_name":"v9.1.0"}"# }))
        .route("/newer", get(|| async { r#"{"tag_name":"v9.2.0"}"# }))
        .route("/odd", get(|| async { r#"{"tag_name":"v9.3.0<script>"}"# }))
        .route("/huge", get(|| async { "x".repeat(4096) }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let at = format!("http://{}", l.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(l, app).await });
    let fetcher = Fetcher::for_tests(1024, 1);
    let stored = async || {
        let r = server_release::get(&pool).await.expect("get");
        r.map(|r| r.version)
    };

    assert_eq!(stored().await, None);
    for (path, version) in [("new", "9.1.0"), ("newer", "9.2.0")] {
        check(&pool, &fetcher, &format!("{at}/{path}"))
            .await
            .expect("check");
        assert_eq!(stored().await.as_deref(), Some(version));
    }
    // A strange or missing answer keeps the last good one.
    for path in ["odd", "huge", "missing"] {
        let r = check(&pool, &fetcher, &format!("{at}/{path}")).await;
        assert!(r.is_err(), "{path}");
    }
    assert_eq!(stored().await.as_deref(), Some("9.2.0"));
    server_release::clear(&pool).await.expect("clear");
    assert_eq!(stored().await, None);
}
