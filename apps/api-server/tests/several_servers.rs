//! Several API servers on one database.

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::{Harness, agent_post, client, json_req, nonce};
use invoker_agent_protocol::{EnrollResponse, paths};
use invoker_api::AppState;
use invoker_api::bootstrap::{accept_new_key, load_agent_ca, load_secrets, rotate_secrets};
use invoker_api::state::AgentRuntime;
use invoker_config::SecretsConfig;
use invoker_database::repo::{login_attempts, server_keys};
use invoker_database::scope;
use serde_json::json;
use sqlx::PgPool;

/// A second server with the same settings and a copy of the keys.
fn second(h: &Harness, pool: &PgPool) -> Harness {
    let ca = invoker_pki::AgentCa::load_or_create(h._pki.path()).expect("ca");
    let state = AppState::new(scope::closed_copy(pool), (*h.state.cfg).clone(), None)
        .with_agents(AgentRuntime::new(ca));
    Harness {
        app: invoker_api::router(state.clone()),
        cookie: h.cookie.clone(),
        csrf: h.csrf.clone(),
        state,
        _pki: tempfile::tempdir().expect("tmp"),
    }
}

async fn try_login(app: &Router, password: &str) -> StatusCode {
    let body = json!({"username": "admin", "password": password});
    json_req(app, "POST", "/api/v1/auth/login", Some(body), None)
        .await
        .0
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn servers_share_the_limit_of_guesses(pool: PgPool) {
    let a = Harness::new_with(&pool, |c| c.auth.login_max_attempts = 3).await;
    let b = second(&a, &pool);
    let guesses = (0..12).map(|i| {
        let app = if i % 2 == 0 { &a.app } else { &b.app };
        try_login(app, "wrong-password-123")
    });
    let answers = futures_util::future::join_all(guesses).await;
    let wrong = answers.iter().filter(|s| **s == StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.count(), 3, "{answers:?}");
    for app in [&a.app, &b.app] {
        assert_eq!(
            try_login(app, common::ADMIN_PW).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    // Names that people typed are not in the table, and customers cannot read it.
    let mut conn = pool.acquire().await.expect("connection");
    sqlx::query("SET ROLE invoker_tenant")
        .execute(&mut *conn)
        .await
        .expect("role");
    for sql in ["SELECT FROM login_attempts", "SELECT FROM server_keys"] {
        assert!(sqlx::query(sql).execute(&mut *conn).await.is_err(), "{sql}");
    }
}

/// When a server stops in the middle, its guesses do not lock people out.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn unfinished_guesses_stop_counting(pool: PgPool) {
    let (key, window) = ([7; 32], time::Duration::minutes(15));
    let begin = async || {
        login_attempts::begin(&pool, &key, 2, window)
            .await
            .expect("query")
    };
    let first = begin().await.expect("free");
    let _lost = begin().await.expect("free");
    assert_eq!(begin().await, Err(time::Duration::SECOND));
    let later = "UPDATE login_attempts SET at = at - interval '61 seconds'";
    sqlx::query(later).execute(&pool).await.expect("later");
    let next = begin().await.expect("free again");
    // A wrong one counts for the whole window, also when it took long.
    login_attempts::wrong(&pool, first).await.expect("wrong");
    login_attempts::wrong(&pool, next).await.expect("wrong");
    let wait = begin().await.expect_err("blocked");
    assert!(wait > time::Duration::minutes(14), "{wait}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn sessions_and_hosts_work_on_every_server(pool: PgPool) {
    let a = Harness::new(&pool).await;
    let b = second(&a, &pool);
    let (s, _) = b.admin("GET", "/api/v1/auth/me", None).await;
    assert_eq!(s, StatusCode::OK);
    let token = b.new_token(1).await;
    let (s, v, key) = b.enroll(token["secret"].as_str().expect("secret")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let enrolled: EnrollResponse = serde_json::from_value(v).expect("enrolled");
    let http = client(&enrolled, &key);
    for h in [&a, &b] {
        let port = h.start_listener().await;
        let s = agent_post(
            &http,
            port,
            paths::HEARTBEAT,
            &common::heartbeat(),
            &nonce(),
        )
        .await
        .expect("answer")
        .status();
        assert!(s.is_success(), "{s}");
    }
    // Signing out on one server counts on the other.
    let (s, _) = a.admin("POST", "/api/v1/auth/logout", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = b.admin("GET", "/api/v1/auth/me", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// A second server without a copy of the keys, or one restored without them,
/// stops before it creates keys of its own.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_server_with_other_keys_does_not_start(pool: PgPool) {
    let (first, second) = (
        tempfile::tempdir().expect("tmp"),
        tempfile::tempdir().expect("tmp"),
    );
    let cfg = |dir: &tempfile::TempDir| SecretsConfig {
        key_file: dir.path().join("master.key"),
        ..SecretsConfig::default()
    };
    // The first start creates the keys, the next one finds them.
    for _ in 0..2 {
        load_agent_ca(&pool, first.path()).await.expect("first");
        load_secrets(&pool, &cfg(&first)).await.expect("first");
    }
    let e = load_agent_ca(&pool, second.path())
        .await
        .expect_err("no CA");
    assert!(e.to_string().contains("missing"), "{e}");
    let e = load_secrets(&pool, &cfg(&second))
        .await
        .expect_err("no key");
    assert!(e.to_string().contains("missing"), "{e}");
    assert_eq!(
        std::fs::read_dir(second.path()).expect("dir").count(),
        0,
        "nothing was created that a restore would find in its way"
    );

    // Keys of another installation.
    invoker_pki::AgentCa::load_or_create(second.path()).expect("other CA");
    let e = load_agent_ca(&pool, second.path())
        .await
        .expect_err("other CA");
    assert!(e.to_string().contains("not the one"), "{e}");

    // Another master key fits while the old one is still given.
    let old = std::fs::read_to_string(first.path().join("master.key")).expect("key");
    let mut rotated = SecretsConfig {
        master_key: Some(invoker_secrets::SecretBox::generate_key().expect("key")),
        ..SecretsConfig::default()
    };
    let e = load_secrets(&pool, &rotated).await.expect_err("other key");
    assert!(e.to_string().contains("not the one"), "{e}");
    rotated.previous_keys = vec![old];
    load_secrets(&pool, &rotated).await.expect("rotated");
    rotated.previous_keys.clear();
    load_secrets(&pool, &rotated).await.expect("recorded");

    // Without any key it does not start either.
    let off = SecretsConfig {
        key_file: Default::default(),
        ..SecretsConfig::default()
    };
    let e = load_secrets(&pool, &off).await.expect_err("no key at all");
    assert!(e.to_string().contains("no secrets master key"), "{e}");

    // Encrypting everything again is enough to change the key.
    let key = invoker_secrets::SecretBox::generate_key().expect("key");
    let next = SecretsConfig {
        master_key: Some(key),
        previous_keys: vec![rotated.master_key.clone().expect("key")],
        ..SecretsConfig::default()
    };
    let (both, _) = invoker_secrets::source::load(&next).await.expect("keys");
    let id = both.key_id().expect("id").to_owned();
    rotate_secrets(&pool, &both, &id).await.expect("rotate");
    let only = SecretsConfig {
        previous_keys: Vec::new(),
        ..next
    };
    load_secrets(&pool, &only).await.expect("the new key alone");

    // The CA was lost, and an administrator accepts that. The other key is
    // still checked, and the decision is on record.
    accept_new_key(&pool, server_keys::AGENT_CA)
        .await
        .expect("accept");
    load_agent_ca(&pool, second.path()).await.expect("accepted");
    load_secrets(&pool, &rotated)
        .await
        .expect_err("still another key");
    let logged: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'server.key_accepted'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(logged, 1);
}

/// The same at the upgrade from a version that did not record its keys.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn keys_from_before_the_record_are_missed_too(pool: PgPool) {
    sqlx::query(
        "INSERT INTO server_keys (kind, fingerprint) VALUES ('agent_ca', ''), ('secrets', '')",
    )
    .execute(&pool)
    .await
    .expect("used before");
    let dir = tempfile::tempdir().expect("tmp");
    let cfg = SecretsConfig {
        key_file: dir.path().join("master.key"),
        ..SecretsConfig::default()
    };
    let e = load_agent_ca(&pool, dir.path()).await.expect_err("no CA");
    assert!(e.to_string().contains("missing"), "{e}");
    let e = load_secrets(&pool, &cfg).await.expect_err("no key");
    assert!(e.to_string().contains("missing"), "{e}");

    // With its files the server starts, and from then on only with these.
    let ca = invoker_pki::AgentCa::load_or_create(dir.path()).expect("CA");
    load_agent_ca(&pool, dir.path()).await.expect("known now");
    let known = server_keys::recorded(&pool, server_keys::AGENT_CA).await;
    assert_eq!(known.expect("record"), Some(ca.identity().to_string()));
    let other = tempfile::tempdir().expect("tmp");
    invoker_pki::AgentCa::load_or_create(other.path()).expect("other CA");
    let e = load_agent_ca(&pool, other.path()).await.expect_err("other");
    assert!(e.to_string().contains("not the one"), "{e}");

    // Lost for good.
    accept_new_key(&pool, server_keys::SECRETS)
        .await
        .expect("accept");
    load_secrets(&pool, &cfg).await.expect("a new key");
}
