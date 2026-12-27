//! End-to-end API tests against a real PostgreSQL database.
//! `#[sqlx::test]` creates an isolated database per test (needs DATABASE_URL).

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use invoker_api::AppState;
use invoker_config::AppConfig;
use invoker_rbac::Permission;
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN_PW: &str = "Correct-Horse-Battery-42";

fn config() -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.database.url = "postgres://unused/test".into();
    cfg.auth.cookie_secure = false;
    cfg.auth.login_max_attempts = 3;
    cfg
}

struct Client {
    app: Router,
    cookie: Option<String>,
    csrf: Option<String>,
    bearer: Option<String>,
}

impl Client {
    async fn new(pool: &PgPool) -> Self {
        Self::with(pool, config(), SecretBox::disabled()).await
    }

    async fn with(pool: &PgPool, cfg: AppConfig, secrets: SecretBox) -> Self {
        invoker_api::bootstrap::create_admin(pool, &cfg, "admin", None, ADMIN_PW)
            .await
            .expect("bootstrap admin");
        Self {
            app: invoker_api::router(
                AppState::new(invoker_database::scope::closed_copy(pool), cfg, None)
                    .with_secrets(secrets),
            ),
            cookie: None,
            csrf: None,
            bearer: None,
        }
    }

    fn anon(&self) -> Self {
        Self {
            app: self.app.clone(),
            cookie: None,
            csrf: None,
            bearer: None,
        }
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        body: Option<Value>,
        with_csrf: bool,
    ) -> (StatusCode, Value, Option<String>) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(c) = &self.cookie {
            req = req.header(header::COOKIE, c);
        }
        if let Some(b) = &self.bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        if with_csrf && let Some(t) = &self.csrf {
            req = req.header("x-csrf-token", t);
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("response");
        let status = resp.status();
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or_default().to_owned());
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json, set_cookie)
    }

    /// GET returning the raw body and content type, for non-JSON responses.
    async fn get_text(&self, uri: &str) -> (StatusCode, String, String) {
        let mut req = Request::builder().method("GET").uri(uri);
        if let Some(c) = &self.cookie {
            req = req.header(header::COOKIE, c);
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let status = resp.status();
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, ctype, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let (s, v, _) = self.send("GET", uri, None, false).await;
        (s, v)
    }

    async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.send("POST", uri, Some(body), true).await;
        (s, v)
    }

    async fn put(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.send("PUT", uri, Some(body), true).await;
        (s, v)
    }

    async fn patch(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.send("PATCH", uri, Some(body), true).await;
        (s, v)
    }

    async fn login(&mut self, username: &str, password: &str) -> (StatusCode, Value) {
        let (s, v, cookie) = self
            .send(
                "POST",
                "/api/v1/auth/login",
                Some(json!({"username": username, "password": password})),
                false,
            )
            .await;
        if s == StatusCode::OK {
            self.cookie = cookie;
            self.csrf = v["csrf_token"].as_str().map(str::to_owned);
        }
        (s, v)
    }

    async fn role_id(&self, name: &str) -> String {
        let (_, roles) = self.get("/api/v1/roles").await;
        roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|r| r["name"] == name)
            .and_then(|r| r["id"].as_str())
            .expect("role")
            .to_owned()
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn seeded_permissions_match_rbac_enum(pool: PgPool) {
    let mut db = invoker_database::repo::roles::all_permission_codes(&pool)
        .await
        .expect("codes");
    let mut code: Vec<String> = Permission::ALL
        .iter()
        .map(|p| p.code().to_owned())
        .collect();
    db.sort();
    code.sort();
    assert_eq!(db, code);
    for role in invoker_rbac::BuiltinRole::ALL {
        let r = invoker_database::repo::roles::get_by_name(&pool, role.name())
            .await
            .expect("role");
        let mut expected: Vec<String> = role
            .permissions()
            .iter()
            .map(|p| p.code().to_owned())
            .collect();
        expected.sort();
        assert_eq!(r.permissions, expected, "role {}", role.name());
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn health_and_unauthenticated_access(pool: PgPool) {
    let c = Client::new(&pool).await;
    assert_eq!(c.get("/health/live").await.0, StatusCode::OK);
    assert_eq!(c.get("/health/ready").await.0, StatusCode::OK);
    let (s, body) = c.get("/api/v1/users").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthenticated");
    assert_eq!(c.get("/api/v1/openapi.json").await.0, StatusCode::OK);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn login_session_and_csrf(pool: PgPool) {
    let mut c = Client::new(&pool).await;
    let (s, me) = c.login("ADMIN", ADMIN_PW).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert!(
        c.cookie
            .as_deref()
            .is_some_and(|v| v.starts_with("invoker_session=ips_"))
    );
    assert_eq!(me["roles"], json!(["administrator"]));
    assert_eq!(
        me["permissions"].as_array().map(Vec::len),
        Some(Permission::ALL.len())
    );

    let (s, me2) = c.get("/api/v1/auth/me").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me2["csrf_token"], me["csrf_token"]);

    // State-changing request without CSRF header is rejected.
    let (s, body, _) = c.send("POST", "/api/v1/auth/logout", None, false).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "csrf_failed");

    let (s, _, _) = c.send("POST", "/api/v1/auth/logout", None, true).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(c.get("/api/v1/auth/me").await.0, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn failed_logins_are_rate_limited_and_audited(pool: PgPool) {
    let mut c = Client::new(&pool).await;
    for _ in 0..3 {
        assert_eq!(
            c.login("admin", "wrong-password-123").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    // Even the right password is refused while blocked.
    assert_eq!(
        c.login("admin", ADMIN_PW).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Unknown users give the same error as wrong passwords.
    let mut other = c.anon();
    let (s, body) = other.login("nobody", "whatever-password").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_credentials");

    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'auth.login' AND outcome = 'failure'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(failures, 4);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn user_lifecycle_with_forced_password_change(pool: PgPool) {
    let mut admin = Client::new(&pool).await;
    admin.login("admin", ADMIN_PW).await;
    let analyst_role = admin.role_id("security_analyst").await;

    let (s, created) = admin
        .post(
            "/api/v1/users",
            json!({"username": "alice", "email": "alice@example.com", "password": "Temporary-Pass-991", "role_ids": [analyst_role]}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert_eq!(created["must_change_password"], true);
    assert_eq!(created["roles"], json!(["security_analyst"]));
    assert!(created.get("password_hash").is_none());

    // Duplicate username (case-insensitive) conflicts.
    let (s, _) = admin
        .post(
            "/api/v1/users",
            json!({"username": "ALICE", "password": "Temporary-Pass-991"}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Weak password rejected.
    let (s, _) = admin
        .post(
            "/api/v1/users",
            json!({"username": "bob", "password": "short"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let mut alice = admin.anon();
    assert_eq!(
        alice.login("alice", "Temporary-Pass-991").await.0,
        StatusCode::OK
    );
    let (s, body) = alice.get("/api/v1/roles").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "password_change_required");

    let (s, body) = alice
        .post("/api/v1/auth/password", json!({"current_password": "Temporary-Pass-991", "new_password": "Brand-New-Secret-77"}))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");

    // Analyst lacks users.read.
    let (s, body) = alice.get("/api/v1/users").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["message"], "missing permission `users.read`");

    // Deactivation revokes sessions.
    let id = created["id"].as_str().expect("id");
    let (s, _) = admin
        .patch(&format!("/api/v1/users/{id}"), json!({"is_active": false}))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        alice.get("/api/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn sessions_can_be_seen_and_ended(pool: PgPool) {
    let mut admin = Client::new(&pool).await;
    admin.login("admin", ADMIN_PW).await;
    let me = admin.get("/api/v1/auth/me").await.1;
    let admin_id = me["user"]["id"].as_str().expect("id").to_owned();
    let (mut second, mut third) = (admin.anon(), admin.anon());
    second.login("admin", ADMIN_PW).await;
    third.login("admin", ADMIN_PW).await;

    let (s, list) = admin.get("/api/v1/auth/sessions").await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let list = list.as_array().expect("list").clone();
    assert_eq!(list.len(), 3);
    assert_eq!(list.iter().filter(|s| s["current"] == true).count(), 1);
    let text = Value::Array(list.clone()).to_string();
    assert!(!text.contains("token"), "{text}");

    // The current session ends by signing out; an unknown one is not found.
    let current = list.iter().find(|s| s["current"] == true).expect("current");
    let id = current["id"].as_str().expect("id");
    let end = async |id: &str| {
        admin
            .send("DELETE", &format!("/api/v1/auth/sessions/{id}"), None, true)
            .await
            .0
    };
    assert_eq!(end(id).await, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        end(&uuid::Uuid::new_v4().to_string()).await,
        StatusCode::NOT_FOUND
    );

    // Someone else's session is not found, and stays.
    let role = admin.role_id("auditor").await;
    let (_, user) = admin
        .post(
            "/api/v1/users",
            json!({"username": "carol", "password": "Temporary-Pass-991", "role_ids": [role]}),
        )
        .await;
    let carol_id = user["id"].as_str().expect("id").to_owned();
    let mut carol = admin.anon();
    carol.login("carol", "Temporary-Pass-991").await;
    let carols: uuid::Uuid = sqlx::query_scalar(
        "SELECT s.id FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = 'carol'",
    )
    .fetch_one(&pool)
    .await
    .expect("session");
    assert_eq!(end(&carols.to_string()).await, StatusCode::NOT_FOUND);
    assert_eq!(carol.get("/api/v1/auth/me").await.0, StatusCode::OK);

    let other = list.iter().find(|s| s["current"] == false).expect("other");
    assert_eq!(
        end(other["id"].as_str().expect("id")).await,
        StatusCode::NO_CONTENT
    );
    let (s, v) = admin
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!((s, &v["revoked"]), (StatusCode::OK, &json!(1)));
    for c in [&second, &third] {
        assert_eq!(c.get("/api/v1/auth/me").await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(admin.get("/api/v1/auth/me").await.0, StatusCode::OK);

    // An administrator signs a user out, and keeps their own session.
    for (id, revoked) in [(&carol_id, 1), (&admin_id, 0)] {
        let (s, v, _) = admin
            .send(
                "DELETE",
                &format!("/api/v1/users/{id}/sessions"),
                None,
                true,
            )
            .await;
        assert_eq!((s, &v["revoked"]), (StatusCode::OK, &json!(revoked)));
    }
    assert_eq!(
        carol.get("/api/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(admin.get("/api/v1/auth/me").await.0, StatusCode::OK);

    // An API token cannot see browser sessions.
    let (_, t) = admin
        .post(
            "/api/v1/auth/tokens",
            json!({"name": "ci", "permissions": ["hosts.read"], "expires_in_days": 1}),
        )
        .await;
    let mut bot = admin.anon();
    bot.bearer = t["secret"].as_str().map(str::to_owned);
    assert_eq!(
        bot.get("/api/v1/auth/sessions").await.0,
        StatusCode::FORBIDDEN
    );
    let (_, logs) = admin
        .get("/api/v1/audit-logs?action=auth.sessions_revoke")
        .await;
    assert_eq!(logs["total"], 3);
}

fn key() -> SecretBox {
    SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box")
}

/// The code the app shows `steps` time steps from now.
fn totp(secret: &str, steps: i64) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    invoker_auth::totp::code(secret, now + steps * 30).expect("code")
}

/// Set two-factor login up; returns the secret and the recovery codes.
async fn enable_two_factor(c: &Client, password: &str) -> (String, Vec<String>) {
    let (s, v) = c
        .post(
            "/api/v1/auth/two-factor/setup",
            json!({"password": password}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let secret = v["secret"].as_str().expect("secret").to_owned();
    assert!(v["uri"].as_str().expect("uri").contains(&secret));
    assert!(
        v["qr_path"]
            .as_str()
            .expect("qr")
            .starts_with("M0 0h1v1h-1z")
    );
    let (s, v) = c
        .post(
            "/api/v1/auth/two-factor/enable",
            json!({"code": totp(&secret, 0)}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let codes: Vec<String> =
        serde_json::from_value(v["recovery_codes"].clone()).expect("recovery codes");
    assert_eq!(codes.len(), 10);
    (secret, codes)
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn two_factor_login(pool: PgPool) {
    let mut admin = Client::with(&pool, config(), key()).await;
    admin.login("admin", ADMIN_PW).await;
    let mut other = admin.anon();
    other.login("admin", ADMIN_PW).await;
    let (_, v) = admin.get("/api/v1/auth/two-factor").await;
    assert_eq!(
        (&v["enabled"], &v["available"]),
        (&json!(false), &json!(true))
    );

    // Setup needs the password, and a wrong first code changes nothing.
    let (s, _) = admin
        .post("/api/v1/auth/two-factor/setup", json!({"password": "nope"}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let setup = json!({"password": ADMIN_PW});
    admin
        .post("/api/v1/auth/two-factor/setup", setup.clone())
        .await;
    let (s, v) = admin
        .post("/api/v1/auth/two-factor/enable", json!({"code": "abc"}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["code"], "two_factor_invalid");
    assert_eq!(other.login("admin", ADMIN_PW).await.0, StatusCode::OK);

    let (secret, codes) = enable_two_factor(&admin, ADMIN_PW).await;
    assert_eq!(
        other.get("/api/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED,
        "other sessions end"
    );
    let (s, _) = admin.post("/api/v1/auth/two-factor/setup", setup).await;
    assert_eq!(s, StatusCode::CONFLICT, "an active secret is not replaced");
    let stored: String = sqlx::query_scalar("SELECT secret FROM user_totp")
        .fetch_one(&pool)
        .await
        .expect("row");
    assert!(!stored.contains(&secret));

    // Not from the browser of `admin`, whose session a new login would end.
    let browser = admin.anon();
    let login = async |code: Option<&str>| {
        let (s, v, cookie) = browser
            .send(
                "POST",
                "/api/v1/auth/login",
                Some(json!({"username": "admin", "password": ADMIN_PW, "code": code})),
                false,
            )
            .await;
        let code = v["error"]["code"].as_str().unwrap_or_default().to_owned();
        assert_eq!(s == StatusCode::OK, cookie.is_some());
        (s, code)
    };
    assert_eq!(login(None).await.1, "two_factor_required");
    assert_eq!(login(Some("12345")).await.1, "two_factor_invalid");
    // Without the right password, nothing tells that a code is needed.
    let (_, v) = other.login("admin", "wrong-password").await;
    assert_eq!(v["error"]["code"], "invalid_credentials");

    // A code works once, also within its 30 seconds.
    let next = totp(&secret, 1);
    assert_eq!(login(Some(&next)).await.0, StatusCode::OK);
    assert_eq!(login(Some(&next)).await.1, "two_factor_invalid");
    // So does a recovery code, however it is typed.
    let typed = codes[0].to_lowercase().replace('-', " ");
    assert_eq!(login(Some(&typed)).await.0, StatusCode::OK);
    assert_eq!(login(Some(&codes[0])).await.1, "two_factor_invalid");
    let (_, v) = admin.get("/api/v1/auth/two-factor").await;
    assert_eq!(
        (&v["enabled"], &v["recovery_codes_left"]),
        (&json!(true), &json!(9))
    );

    // New recovery codes replace the old ones.
    let both = |code: &str| json!({"password": ADMIN_PW, "code": code});
    let (s, v) = admin
        .post("/api/v1/auth/two-factor/recovery-codes", both(&codes[1]))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let fresh = v["recovery_codes"][0].as_str().expect("code").to_owned();
    assert_eq!(login(Some(&codes[2])).await.1, "two_factor_invalid");

    // Turning it off needs both factors.
    let (s, _) = admin
        .post("/api/v1/auth/two-factor/disable", both("000"))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = admin
        .post("/api/v1/auth/two-factor/disable", both(&fresh))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(login(None).await.0, StatusCode::OK);

    let (_, logs) = admin.get("/api/v1/audit-logs?limit=100").await;
    let text = logs.to_string();
    for action in ["enable", "recovery_codes", "disable"] {
        assert!(text.contains(&format!("auth.two_factor_{action}")));
    }
    assert!(!text.contains(&secret) && !text.contains(&codes[0]) && !text.contains(&fresh));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn second_factor_guesses_are_limited_over_all_addresses(pool: PgPool) {
    let mut admin = Client::with(&pool, config(), key()).await;
    admin.login("admin", ADMIN_PW).await;
    let (secret, _) = enable_two_factor(&admin, ADMIN_PW).await;
    let body = |code: &str| Some(json!({"username": "admin", "password": ADMIN_PW, "code": code}));
    for _ in 0..3 {
        // The password alone is right, which must not reset the counter.
        admin
            .send("POST", "/api/v1/auth/login", body(""), false)
            .await;
        let (s, _, _) = admin
            .send("POST", "/api/v1/auth/login", body("1"), false)
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, _, _) = admin
        .send("POST", "/api/v1/auth/login", body(&totp(&secret, 1)), false)
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn two_factor_can_be_required_and_reset(pool: PgPool) {
    let mut cfg = config();
    cfg.auth.require_two_factor = true;
    let mut admin = Client::with(&pool, cfg, key()).await;
    let (s, me) = admin.login("admin", ADMIN_PW).await;
    assert_eq!(
        (s, &me["two_factor_setup_required"]),
        (StatusCode::OK, &json!(true))
    );
    let (s, v) = admin.get("/api/v1/users").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "two_factor_setup_required");
    let (_, codes) = enable_two_factor(&admin, ADMIN_PW).await;
    assert_eq!(
        admin.get("/api/v1/auth/me").await.1["two_factor_setup_required"],
        false
    );
    assert_eq!(admin.get("/api/v1/users").await.0, StatusCode::OK);
    let (s, _) = admin
        .post(
            "/api/v1/auth/two-factor/disable",
            json!({"password": ADMIN_PW, "code": codes[0]}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // API tokens belong to programs, which have no authenticator app.
    let role = admin.role_id("administrator").await;
    let (_, user) = admin
        .post(
            "/api/v1/users",
            json!({"username": "dave", "password": "Temporary-Pass-991", "role_ids": [role]}),
        )
        .await;
    let dave_id = user["id"].as_str().expect("id").to_owned();
    let mut dave = admin.anon();
    dave.login("dave", "Temporary-Pass-991").await;
    let (_, v) = dave.get("/api/v1/hosts").await;
    assert_eq!(v["error"]["code"], "password_change_required");
    let new = "Another-Good-Pass-77";
    let (s, _) = dave
        .post(
            "/api/v1/auth/password",
            json!({"current_password": "Temporary-Pass-991", "new_password": new}),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = dave.get("/api/v1/hosts").await;
    assert_eq!(v["error"]["code"], "two_factor_setup_required");
    enable_two_factor(&dave, new).await;
    let (_, t) = dave
        .post(
            "/api/v1/auth/tokens",
            json!({"name": "ci", "permissions": ["hosts.read"], "expires_in_days": 1}),
        )
        .await;

    // Another administrator resets a lost second factor.
    let uri = format!("/api/v1/users/{dave_id}/two-factor");
    let reset = async || admin.send("DELETE", &uri, None, true).await.0;
    assert_eq!(reset().await, StatusCode::NO_CONTENT);
    assert_eq!(reset().await, StatusCode::CONFLICT);
    assert_eq!(
        dave.get("/api/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, me) = dave.login("dave", new).await;
    assert_eq!(
        (s, &me["two_factor_setup_required"]),
        (StatusCode::OK, &json!(true))
    );
    let mut bot = admin.anon();
    bot.bearer = t["secret"].as_str().map(str::to_owned);
    assert_eq!(bot.get("/api/v1/hosts").await.0, StatusCode::OK);

    // Your own is not reset without a code; the command line can do it.
    let own = me_id(&admin).await;
    let (s, _, _) = admin
        .send(
            "DELETE",
            &format!("/api/v1/users/{own}/two-factor"),
            None,
            true,
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    invoker_api::bootstrap::reset_two_factor(&pool, "admin")
        .await
        .expect("reset");
    assert_eq!(
        admin.get("/api/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );
}

async fn me_id(c: &Client) -> String {
    let (_, me) = c.get("/api/v1/auth/me").await;
    me["user"]["id"].as_str().expect("id").to_owned()
}

/// Secrets of authenticator apps move to a new master key with the rest.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn two_factor_secrets_are_rotated(pool: PgPool) {
    let old = SecretBox::generate_key().expect("key");
    let new = SecretBox::generate_key().expect("key");
    let first = SecretBox::new(Some(&old), &[]).expect("box");
    let mut admin = Client::with(&pool, config(), first).await;
    admin.login("admin", ADMIN_PW).await;
    let (secret, _) = enable_two_factor(&admin, ADMIN_PW).await;
    let both = SecretBox::new(Some(&new), &[old]).expect("box");
    let id = both.key_id().expect("id").to_owned();
    let n = invoker_api::bootstrap::rotate_secrets(&pool, &both, &id)
        .await
        .expect("rotate");
    assert_eq!(n, 1);
    let only_new = SecretBox::new(Some(&new), &[]).expect("box");
    let app = invoker_api::router(
        AppState::new(invoker_database::scope::closed_copy(&pool), config(), None)
            .with_secrets(only_new),
    );
    let client = Client {
        app,
        ..admin.anon()
    };
    let (s, v, _) = client
        .send(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"username": "admin", "password": ADMIN_PW, "code": totp(&secret, 1)})),
            false,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn privilege_escalation_is_blocked(pool: PgPool) {
    let mut admin = Client::new(&pool).await;
    admin.login("admin", ADMIN_PW).await;
    let (s, role) = admin
        .post(
            "/api/v1/roles",
            json!({"name": "user_manager", "permissions": ["users.read", "users.write", "roles.read"]}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let role_id = role["id"].as_str().expect("id").to_owned();
    let admin_role = admin.role_id("administrator").await;

    let (s, _) = admin
        .post(
            "/api/v1/users",
            json!({"username": "manager", "password": "Initial-Pass-1234", "role_ids": [role_id]}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut mgr = admin.anon();
    assert_eq!(
        mgr.login("manager", "Initial-Pass-1234").await.0,
        StatusCode::OK
    );
    let (s, _) = mgr
        .post(
            "/api/v1/auth/password",
            json!({"current_password": "Initial-Pass-1234", "new_password": "Rotated-Pass-5678"}),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Manager may create plain users but not administrators.
    let (s, _) = mgr
        .post(
            "/api/v1/users",
            json!({"username": "eve", "password": "Kappa-Secret-0001", "role_ids": [admin_role]}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, eve) = mgr
        .post(
            "/api/v1/users",
            json!({"username": "eve", "password": "Kappa-Secret-0001"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let eve_id = eve["id"].as_str().expect("id");
    let (s, _) = mgr
        .put(
            &format!("/api/v1/users/{eve_id}/roles"),
            json!({"role_ids": [admin_role]}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Manager cannot reset the administrator's password.
    let (_, me) = admin.get("/api/v1/auth/me").await;
    let admin_id = me["user"]["id"].as_str().expect("id");
    let (s, _) = mgr
        .post(
            &format!("/api/v1/users/{admin_id}/reset-password"),
            json!({"new_password": "Hijacked-Pass-999"}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Built-in roles are immutable.
    let (s, _) = admin
        .patch(
            &format!("/api/v1/roles/{admin_role}"),
            json!({"permissions": ["users.read"]}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn last_administrator_is_protected(pool: PgPool) {
    let mut admin = Client::new(&pool).await;
    admin.login("admin", ADMIN_PW).await;
    let (_, me) = admin.get("/api/v1/auth/me").await;
    let id = me["user"]["id"].as_str().expect("id");
    let (s, _) = admin
        .put(
            &format!("/api/v1/users/{id}/roles"),
            json!({"role_ids": []}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = admin
        .patch(&format!("/api/v1/users/{id}"), json!({"is_active": false}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, me) = admin.get("/api/v1/auth/me").await;
    assert_eq!(me["roles"], json!(["administrator"]));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn api_tokens_are_scoped(pool: PgPool) {
    let mut admin = Client::new(&pool).await;
    admin.login("admin", ADMIN_PW).await;
    let (s, created) = admin
        .post(
            "/api/v1/auth/tokens",
            json!({"name": "ci", "permissions": ["users.read"], "expires_in_days": 7}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let secret = created["secret"].as_str().expect("secret").to_owned();
    assert!(secret.starts_with("ipt_"));

    let tok = Client {
        app: admin.app.clone(),
        cookie: None,
        csrf: None,
        bearer: Some(secret),
    };
    assert_eq!(tok.get("/api/v1/users").await.0, StatusCode::OK);
    assert_eq!(tok.get("/api/v1/audit-logs").await.0, StatusCode::FORBIDDEN);
    let (s, _) = tok
        .post(
            "/api/v1/auth/tokens",
            json!({"name": "x", "permissions": ["users.read"]}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (_, list) = admin.get("/api/v1/auth/tokens").await;
    assert_eq!(list.as_array().map(Vec::len), Some(1));
    assert!(list[0].get("token_hash").is_none());
    let tid = list[0]["id"].as_str().expect("id");
    let (s, _, _) = admin
        .send("DELETE", &format!("/api/v1/auth/tokens/{tid}"), None, true)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(tok.get("/api/v1/users").await.0, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn audit_log_records_actions(pool: PgPool) {
    let mut admin = Client::new(&pool).await;
    admin.login("admin", ADMIN_PW).await;
    admin
        .post(
            "/api/v1/roles",
            json!({"name": "viewer", "permissions": ["hosts.read"]}),
        )
        .await;
    let (s, page) = admin.get("/api/v1/audit-logs?action=roles.&limit=10").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["action"], "roles.create");
    assert_eq!(page["items"][0]["actor_name"], "admin");
    let (_, all) = admin.get("/api/v1/audit-logs").await;
    let actions: Vec<&str> = all["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|i| i["action"].as_str())
        .collect();
    assert!(actions.contains(&"auth.login"));
    assert!(actions.contains(&"users.bootstrap_admin"));

    // A failed login can carry any text; a spreadsheet must not run it.
    let other = admin.anon();
    other
        .post(
            "/api/v1/auth/login",
            json!({"username": "=1+1", "password": "x"}),
        )
        .await;
    let (s, _, csv) = admin.get_text("/api/v1/audit-logs/export").await;
    assert_eq!(s, StatusCode::OK);
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines[0].starts_with("id,occurred_at,actor_type"), "{csv}");
    assert!(csv.contains("roles.create"), "{csv}");
    assert!(!csv.contains(",=1+1"), "{csv}");
    let (_, _, csv) = admin
        .get_text("/api/v1/audit-logs/export?action=roles.")
        .await;
    assert_eq!(csv.lines().count(), 2, "{csv}");
    let (_, exports) = admin.get("/api/v1/audit-logs?action=audit.export").await;
    assert_eq!(exports["total"], 2);
    assert_eq!(
        exports["items"][0]["details"]["filters"]["action"],
        "roles."
    );
    assert_eq!(exports["items"][0]["details"]["rows"], 1);

    // Audit rows are immutable.
    let res = sqlx::query("UPDATE audit_logs SET outcome = 'failure'")
        .execute(&pool)
        .await;
    assert!(res.is_err());
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn cve_intelligence_endpoints(pool: PgPool) {
    use invoker_database::repo::cves;
    let mut c = Client::new(&pool).await;
    c.login("admin", ADMIN_PW).await;

    // Before any sync the intelligence must not be presented as current.
    let (s, body) = c.get("/api/v1/intel/sources").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["current"], false);

    cves::ensure_source(&pool, "cisa_kev", "CISA KEV", true, 3600)
        .await
        .expect("source");
    cves::ensure_source(&pool, "first_epss", "FIRST EPSS", true, 3600)
        .await
        .expect("source");
    let mut tx = pool.begin().await.expect("tx");
    let date = time::macros::date!(2026 - 12 - 01);
    cves::apply_kev(
        &mut tx,
        &[cves::KevRecord {
            cve_id: "CVE-2024-3094",
            vendor: Some("XZ"),
            product: Some("xz-utils"),
            name: Some("<script>alert(1)</script>"),
            date_added: date,
            description: Some("backdoor"),
            required_action: None,
            due_date: None,
            ransomware: Some(false),
        }],
    )
    .await
    .expect("kev");
    cves::apply_epss(
        &mut tx,
        date,
        &[
            cves::EpssRecord {
                cve_id: "CVE-2024-3094",
                epss: 0.84,
                percentile: 0.99,
            },
            cves::EpssRecord {
                cve_id: "CVE-2023-0001",
                epss: 0.01,
                percentile: 0.2,
            },
        ],
        0.1,
    )
    .await
    .expect("epss");
    tx.commit().await.expect("commit");
    for p in ["cisa_kev", "first_epss"] {
        cves::claim_due(&pool, p, 60).await.expect("claim");
        cves::finish_success(
            &pool,
            p,
            &cves::SyncSuccess {
                duration_ms: 5,
                records: Some(1),
                data_version: Some("v1"),
                cursor: &json!({}),
                next_run_in_secs: None,
            },
        )
        .await
        .expect("finish");
    }
    let (_, body) = c.get("/api/v1/intel/sources").await;
    assert_eq!(body["current"], true, "{body}");
    // With every source switched off nothing keeps the data current.
    sqlx::query("UPDATE cve_sources SET enabled = false")
        .execute(&pool)
        .await
        .expect("disable");
    let (_, off) = c.get("/api/v1/intel/sources").await;
    assert_eq!(off["current"], false, "{off}");
    sqlx::query("UPDATE cve_sources SET enabled = true")
        .execute(&pool)
        .await
        .expect("enable");
    assert!(body["sources"][0]["last_success_at"].is_string(), "{body}");
    assert!(body["sources"][0]["next_run_at"].is_string());
    assert_eq!(body["sources"].as_array().map(Vec::len), Some(2));

    let (s, page) = c.get("/api/v1/cves?kev=true").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["id"], "CVE-2024-3094");
    // Dates and timestamps are ISO strings, not serde tuples.
    assert_eq!(page["items"][0]["kev_date_added"], "2026-12-01");
    assert!(page["items"][0]["updated_at"].is_string());
    let (_, page) = c.get("/api/v1/cves?search=cve-2023").await;
    assert_eq!(page["total"], 1);
    let (_, page) = c.get("/api/v1/cves?search=%25").await;
    assert_eq!(page["total"], 0, "LIKE wildcards are escaped");
    assert_eq!(
        c.get("/api/v1/cves?sort=id;drop").await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        c.get("/api/v1/cves?min_epss=2").await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let (s, cve) = c.get("/api/v1/cves/cve-2024-3094").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(cve["kev"], true);
    assert_eq!(
        cve["kev_name"], "<script>alert(1)</script>",
        "stored as data"
    );
    assert_eq!(cve["history"][0]["field"], "kev");
    assert!(cve["history"][0]["changed_at"].is_string());
    assert_eq!(cve["epss_date"], "2026-12-01");
    assert_eq!(
        c.get("/api/v1/cves/not-a-cve").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.get("/api/v1/cves/CVE-2099-0001").await.0,
        StatusCode::NOT_FOUND
    );

    let (_, summary) = c.get("/api/v1/cves/summary").await;
    assert_eq!(
        (
            summary["total"].as_i64(),
            summary["kev"].as_i64(),
            summary["epss_high"].as_i64()
        ),
        (Some(2), Some(1), Some(1))
    );
    // Ids sort by year and sequence number, not as text.
    sqlx::query(
        "INSERT INTO cves (id) VALUES ('CVE-2026-9999'), ('CVE-2026-10000'), ('CVE-2025-99999')",
    )
    .execute(&pool)
    .await
    .expect("seed ids");
    let (_, page) = c.get("/api/v1/cves?sort=id&limit=3").await;
    let ids: Vec<&str> = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, ["CVE-2026-10000", "CVE-2026-9999", "CVE-2025-99999"]);

    assert_eq!(
        c.post("/api/v1/intel/sources/cisa_kev/sync", json!({}))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        c.post("/api/v1/intel/sources/bogus/sync", json!({}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (_, logs) = c.get("/api/v1/audit-logs?action=intel.sync_request").await;
    assert_eq!(logs["total"], 1, "{logs}");

    // A patch operator can read intelligence but cannot trigger syncs.
    let op = c.role_id("patch_operator").await;
    let (s, body) = c
        .post(
            "/api/v1/users",
            json!({"username": "operator", "password": "Patch-Window-Key-81", "role_ids": [op]}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let mut o = c.anon();
    o.login("operator", "Patch-Window-Key-81").await;
    let (s, _) = o.post("/api/v1/auth/password", json!({"current_password": "Patch-Window-Key-81", "new_password": "Patch-Window-Key-82"})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(o.get("/api/v1/cves").await.0, StatusCode::OK);
    assert_eq!(
        o.post("/api/v1/intel/sources/cisa_kev/sync", json!({}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn vulnerability_endpoints(pool: PgPool) {
    let mut c = Client::new(&pool).await;
    c.login("admin", ADMIN_PW).await;
    let agent: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('x'), 'web-01', '0.1.0') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("agent");
    sqlx::query("INSERT INTO cves (id, severity, cvss_score, kev) VALUES ('CVE-2024-0001', 'high', 7.5, true)")
        .execute(&pool)
        .await
        .expect("cve");
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, \
           fixed_version, fix_available, state, confidence, distro, distro_version) \
         VALUES ($1, 'CVE-2024-0001', 'openssl-libs', 'x86_64', '1:3.0.7-27.el9', '1:3.0.7-28.el9_4', true, \
           'vulnerable', 'high', 'rocky', '9') RETURNING id",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("finding");
    sqlx::query(
        "INSERT INTO vulnerability_evidence (assessment_id, advisory_id, source, advisory_package, fixed_version, verdict) \
         VALUES ($1, 'RLSA-2024:1', 'osv_rocky', 'openssl-libs', '1:3.0.7-28.el9_4', 'installed_older')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .expect("evidence");

    let (s, page) = c
        .get(&format!("/api/v1/hosts/{agent}/vulnerabilities"))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(page["total"], 1);
    let v = &page["items"][0];
    assert_eq!(v["cve_id"], "CVE-2024-0001");
    assert_eq!(v["kev"], true);
    assert_eq!(v["severity"], "high");
    assert!(v["first_detected_at"].is_string());
    assert_eq!(v["evidence"][0]["advisory_id"], "RLSA-2024:1");
    // The host has not reported its repositories: do not guess.
    assert!(v["fix_in_repositories"].is_null());
    assert!(v.get("offered_version").is_none());
    sqlx::query(
        "UPDATE agents SET updates_state = 'ok', updates_refreshed_at = now() WHERE id = $1",
    )
    .bind(agent)
    .execute(&pool)
    .await
    .expect("repositories read");
    // Nothing offered, an update older than the fix, and the fix itself.
    for (offered, expected) in [
        (None, false),
        (Some("1:3.0.7-28.el9"), false),
        (Some("1:3.0.7-28.el9_4"), true),
    ] {
        if let Some(version) = offered {
            sqlx::query(
                "INSERT INTO package_updates (agent_id, name, arch, version) VALUES ($1, 'openssl-libs', 'x86_64', $2) \
                 ON CONFLICT (agent_id, name, arch) DO UPDATE SET version = EXCLUDED.version",
            )
            .bind(agent)
            .bind(version)
            .execute(&pool)
            .await
            .expect("offered update");
        }
        let (_, page) = c
            .get(&format!("/api/v1/hosts/{agent}/vulnerabilities"))
            .await;
        let v = &page["items"][0];
        assert_eq!(v["fix_in_repositories"], expected, "{offered:?}");
        assert!(v["repositories_refreshed_at"].is_string());
    }
    let (_, page) = c
        .get(&format!(
            "/api/v1/hosts/{agent}/vulnerabilities?status=resolved"
        ))
        .await;
    assert_eq!(page["total"], 0);
    assert_eq!(
        c.get(&format!(
            "/api/v1/hosts/{agent}/vulnerabilities?sort=id;drop"
        ))
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // CSV export uses the list filters; external text is formula-guarded.
    let (s, ctype, csv) = c
        .get_text(&format!("/api/v1/hosts/{agent}/vulnerabilities/export"))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(ctype.starts_with("text/csv"), "{ctype}");
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2, "{csv}");
    assert!(lines[0].starts_with("host,cve,package,"));
    assert!(lines[1].starts_with("web-01,CVE-2024-0001,openssl-libs,x86_64,1:3.0.7-27.el9,"));
    assert!(lines[1].contains(",RLSA-2024:1,"));
    let (_, _, csv) = c
        .get_text(&format!(
            "/api/v1/hosts/{agent}/vulnerabilities/export?status=resolved"
        ))
        .await;
    assert_eq!(csv.lines().count(), 1);
    assert_eq!(
        c.get_text(&format!(
            "/api/v1/hosts/{}/vulnerabilities/export",
            uuid::Uuid::nil()
        ))
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    let (s, hosts) = c.get("/api/v1/cves/cve-2024-0001/hosts").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hosts["items"][0]["hostname"], "web-01");
    let (_, sum) = c.get("/api/v1/vulnerabilities/summary").await;
    assert_eq!(
        (
            sum["cves"].as_i64(),
            sum["kev"].as_i64(),
            sum["high"].as_i64()
        ),
        (Some(1), Some(1), Some(1))
    );

    sqlx::query("UPDATE agents SET assessment_requested_at = NULL")
        .execute(&pool)
        .await
        .expect("clear");
    assert_eq!(
        c.post(&format!("/api/v1/hosts/{agent}/assess"), json!({}))
            .await
            .0,
        StatusCode::ACCEPTED
    );
    let (due, audited): (bool, i64) = sqlx::query_as(
        "SELECT (SELECT assessment_requested_at IS NOT NULL FROM agents), \
           (SELECT count(*) FROM audit_logs WHERE action = 'host.assess_request')",
    )
    .fetch_one(&pool)
    .await
    .expect("state");
    assert_eq!((due, audited), (true, 1));
    assert_eq!(
        c.post(
            &format!("/api/v1/hosts/{}/assess", uuid::Uuid::nil()),
            json!({})
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // Host context feeds the risk score; changes are validated and audited.
    let ctx = format!("/api/v1/hosts/{agent}/context");
    assert_eq!(
        c.patch(&ctx, json!({"criticality": "extreme"})).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        c.patch(&ctx, json!({})).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        c.patch(
            &ctx,
            json!({"criticality": "critical", "internet_exposed": true})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (_, page) = c
        .get(&format!("/api/v1/hosts/{agent}/vulnerabilities"))
        .await;
    let v = &page["items"][0];
    // CVSS 7.5 (45) + KEV (25) + critical host (10) + internet-facing (10).
    assert_eq!(v["risk_score"], 90, "{}", v["risk_factors"]);
    assert_eq!(v["risk_level"], "critical");
    assert_eq!(v["risk_factors"].as_array().map(Vec::len), Some(4));
    assert!(v["sla_due_at"].is_string());
    // Explicit null resets exposure to unknown; omitted fields are kept.
    assert_eq!(
        c.patch(&ctx, json!({"internet_exposed": null})).await.0,
        StatusCode::NO_CONTENT
    );
    let (crit, exposed): (String, Option<bool>) =
        sqlx::query_as("SELECT criticality, internet_exposed FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("context");
    assert_eq!((crit.as_str(), exposed), ("critical", None));
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'host.context_update'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(audited, 2);
    let (_, hosts) = c.get("/api/v1/hosts?sort=risk").await;
    assert_eq!(
        hosts["items"][0]["max_risk_score"], 80,
        "rescored after exposure reset"
    );
    assert_eq!(
        c.get("/api/v1/hosts?sort=cpu").await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // A host that never checked in is listed as offline, not an error.
    // Its counts follow from the finding, also when nothing assessed it.
    let (_, none) = c.get("/api/v1/hosts?vulnerable=false").await;
    assert_eq!(none["total"], 0, "{none}");
    let (s, hosts) = c.get("/api/v1/hosts?vulnerable=true").await;
    assert_eq!(s, StatusCode::OK, "{hosts}");
    assert_eq!(hosts["total"], 1);
    assert_eq!(hosts["items"][0]["online"], false);
}
