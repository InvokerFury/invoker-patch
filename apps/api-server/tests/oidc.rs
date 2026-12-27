//! Single sign-on against a small identity provider on this machine.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use invoker_api::AppState;
use invoker_api::oidc::Provider;
use invoker_config::AppConfig;
use invoker_secrets::SecretBox;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN_PW: &str = "Correct-Horse-Battery-42";

/// What the provider answers at the token endpoint.
struct Idp {
    issuer: String,
    key: EcdsaKeyPair,
    /// Claims on top of the valid ones; `null` removes one.
    claims: Mutex<Value>,
    userinfo: Mutex<Value>,
    nonce: Mutex<String>,
    challenge: Mutex<String>,
    /// Sign with another key than the published one.
    forge: Mutex<bool>,
}

fn new_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("key");
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).expect("key")
}

async fn token(
    State(idp): State<Arc<Idp>>,
    headers: HeaderMap,
    body: String,
) -> (StatusCode, Json<Value>) {
    let expected = format!("Basic {}", STANDARD.encode("invoker:s%2Fcret"));
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    let verifier = body
        .split('&')
        .find_map(|p| p.strip_prefix("code_verifier="))
        .unwrap_or_default();
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    if auth != Some(&expected)
        || challenge != *idp.challenge.lock().expect("lock")
        || !body.contains("code=good")
        || !body
            .contains("redirect_uri=https%3A%2F%2Fpatch.test%2Fapi%2Fv1%2Fauth%2Foidc%2Fcallback")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = json!({"iss": idp.issuer, "aud": "invoker", "exp": now + 60, "iat": now,
        "nonce": *idp.nonce.lock().expect("lock"), "sub": "subject-1"});
    for (k, v) in idp
        .claims
        .lock()
        .expect("lock")
        .as_object()
        .expect("object")
    {
        claims[k] = v.clone();
    }
    let part = |v: Value| B64.encode(v.to_string());
    let signed = format!(
        "{}.{}",
        part(json!({"alg": "ES256", "kid": "k1"})),
        part(claims)
    );
    let other = new_key();
    let key = if *idp.forge.lock().expect("lock") {
        &other
    } else {
        &idp.key
    };
    let sig = key
        .sign(&SystemRandom::new(), signed.as_bytes())
        .expect("sign");
    let id_token = format!("{signed}.{}", B64.encode(sig));
    (
        StatusCode::OK,
        Json(json!({"id_token": id_token, "access_token": "at", "token_type": "Bearer"})),
    )
}

async fn start_idp() -> Arc<Idp> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let issuer = format!("http://{}/realm", listener.local_addr().expect("addr"));
    let idp = Arc::new(Idp {
        issuer: issuer.clone(),
        key: new_key(),
        claims: Mutex::new(json!({})),
        userinfo: Mutex::new(json!({"sub": "subject-1"})),
        nonce: Mutex::default(),
        challenge: Mutex::default(),
        forge: Mutex::default(),
    });
    let point = idp.key.public_key().as_ref().to_vec();
    let jwks = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
        "x": B64.encode(&point[1..33]), "y": B64.encode(&point[33..])}]});
    let meta = json!({"issuer": issuer, "authorization_endpoint": format!("{issuer}/auth?tenant=1"),
        "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/keys"),
        "userinfo_endpoint": format!("{issuer}/userinfo")});
    let app = Router::new()
        .route(
            "/realm/.well-known/openid-configuration",
            get(move || async move { Json(meta) }),
        )
        .route("/realm/keys", get(move || async move { Json(jwks) }))
        .route("/realm/token", post(token))
        .route(
            "/realm/userinfo",
            get(|State(i): State<Arc<Idp>>| async move {
                Json(i.userinfo.lock().expect("lock").clone())
            }),
        )
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    idp
}

/// A browser: keeps cookies and does not follow redirects.
#[derive(Clone)]
struct Browser {
    app: Router,
    cookies: Vec<(String, String)>,
    csrf: String,
}

struct Reply {
    status: StatusCode,
    location: String,
    body: Value,
}

impl Browser {
    async fn send(&mut self, method: &str, uri: &str, body: Option<Value>) -> Reply {
        let cookies: Vec<String> = self
            .cookies
            .iter()
            // The strict cookie is not sent when another site leads here.
            .filter(|(k, _)| k != "invoker_session" || !uri.contains("/oidc/callback"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, cookies.join("; "))
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
            .expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("response");
        for c in resp.headers().get_all(header::SET_COOKIE) {
            let c = c.to_str().expect("cookie");
            assert!(c.contains("HttpOnly") || c.contains("Max-Age=0"), "{c}");
            let (k, v) = c
                .split(';')
                .next()
                .and_then(|p| p.split_once('='))
                .expect("pair");
            self.cookies.retain(|(name, _)| name != k);
            if !v.is_empty() {
                self.cookies.push((k.into(), v.into()));
            }
        }
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        Reply {
            status,
            location,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    /// Take the provider's address apart, as the provider would.
    fn at_provider(idp: &Idp, url: &str) -> String {
        let url = reqwest::Url::parse(url).expect("url");
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["tenant"], "1");
        assert_eq!(q["scope"], "openid profile email");
        assert_eq!(q["code_challenge_method"], "S256");
        *idp.nonce.lock().expect("lock") = q["nonce"].clone();
        *idp.challenge.lock().expect("lock") = q["code_challenge"].clone();
        q["state"].clone()
    }

    async fn callback(&mut self, state: &str) -> String {
        let r = self
            .send(
                "GET",
                &format!("/api/v1/auth/oidc/callback?code=good&state={state}"),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        r.location
    }

    /// The whole way; returns the address the browser ends at.
    async fn sso(&mut self, idp: &Idp) -> String {
        let r = self.send("GET", "/api/v1/auth/oidc/login", None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        let state = Self::at_provider(idp, &r.location);
        self.callback(&state).await
    }

    async fn login(&mut self, user: &str, pw: &str) -> Reply {
        let r = self
            .send(
                "POST",
                "/api/v1/auth/login",
                Some(json!({"username": user, "password": pw})),
            )
            .await;
        if let Some(t) = r.body["csrf_token"].as_str() {
            self.csrf = t.to_owned();
        }
        r
    }

    async fn me(&mut self) -> Value {
        let r = self.send("GET", "/api/v1/auth/me", None).await;
        if let Some(t) = r.body["csrf_token"].as_str() {
            self.csrf = t.to_owned();
        }
        r.body
    }
}

async fn setup(pool: &PgPool, change: impl FnOnce(&mut AppConfig)) -> (Arc<Idp>, Browser) {
    let idp = start_idp().await;
    let mut cfg = AppConfig::default();
    cfg.database.url = "postgres://unused/test".into();
    cfg.auth.cookie_secure = false;
    cfg.notifications.public_url = "https://patch.test/".into();
    cfg.oidc.issuer = idp.issuer.clone();
    cfg.oidc.client_id = "invoker".into();
    cfg.oidc.client_secret = "s/cret".into();
    cfg.oidc.role_map = vec!["ops=administrator".into(), "audit=auditor".into()];
    change(&mut cfg);
    cfg.validate().expect("valid configuration");
    invoker_api::bootstrap::create_admin(pool, &cfg, "admin", None, ADMIN_PW)
        .await
        .expect("admin");
    let provider = Provider::new(&cfg.oidc, cfg.oidc_redirect_url()).expect("provider");
    let key = SecretBox::generate_key().expect("key");
    let state = AppState::new(invoker_database::scope::closed_copy(pool), cfg, None)
        .with_secrets(SecretBox::new(Some(&key), &[]).expect("box"))
        .with_oidc(provider);
    let browser = Browser {
        app: invoker_api::router(state),
        cookies: vec![],
        csrf: String::new(),
    };
    (idp, browser)
}

fn person(groups: &[&str]) -> Value {
    json!({"preferred_username": "Jane.Doe@example.com", "name": "Jane Doe",
           "email": "jane@example.com", "groups": groups})
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn accounts_are_created_and_roles_follow_the_groups(pool: PgPool) {
    let (idp, browser) = setup(&pool, |c| c.auth.require_two_factor = true).await;
    let set = |v: Value| *idp.claims.lock().expect("lock") = v;
    let mut jane = browser.clone();
    let r = jane.send("GET", "/api/v1/auth/methods", None).await;
    assert_eq!(r.body["sso_name"], "Single sign-on");

    // Nobody gets in without a matching group.
    set(person(&["staff"]));
    assert_eq!(jane.sso(&idp).await, "/?login_error=sso_no_access");
    assert_eq!(jane.me().await["error"]["code"], "unauthenticated");

    set(person(&["staff", "ops"]));
    assert_eq!(jane.sso(&idp).await, "/");
    let me = jane.me().await;
    assert_eq!(me["user"]["username"], "jane.doe");
    assert_eq!(me["user"]["display_name"], "Jane Doe");
    assert_eq!(me["user"]["email"], "jane@example.com");
    assert_eq!(me["user"]["has_password"], false);
    assert_eq!(me["roles"], json!(["administrator"]));
    // The provider is in charge of the second factor.
    assert_eq!(me["two_factor_setup_required"], false);
    assert_eq!(
        jane.send("GET", "/api/v1/users", None).await.status,
        StatusCode::OK
    );

    // The next login takes over changed groups, here from the userinfo.
    let mut c = person(&[]);
    c.as_object_mut().expect("object").remove("groups");
    set(c);
    *idp.userinfo.lock().expect("lock") = json!({"sub": "subject-1", "groups": ["audit"]});
    let mut again = browser.clone();
    assert_eq!(again.sso(&idp).await, "/");
    assert_eq!(again.me().await["roles"], json!(["auditor"]));
    assert_eq!(jane.me().await["roles"], json!(["auditor"]));
    *idp.userinfo.lock().expect("lock") = json!({"sub": "someone-else", "groups": ["ops"]});
    assert_eq!(again.sso(&idp).await, "/?login_error=sso_failed");

    // Leaving every group ends all sessions.
    set(person(&[]));
    assert_eq!(again.sso(&idp).await, "/?login_error=sso_no_access");
    assert_eq!(jane.me().await["error"]["code"], "unauthenticated");

    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 2);
    // A disabled account stays out.
    set(person(&["ops"]));
    sqlx::query("UPDATE users SET is_active = FALSE WHERE username = 'jane.doe'")
        .execute(&pool)
        .await
        .expect("disable");
    assert_eq!(jane.sso(&idp).await, "/?login_error=sso_disabled");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_new_single_sign_on_replaces_the_session(pool: PgPool) {
    let (idp, mut jane) = setup(&pool, |_| ()).await;
    *idp.claims.lock().expect("lock") = person(&["ops"]);
    assert_eq!(jane.sso(&idp).await, "/");
    let mut before = jane.clone();
    assert_eq!(before.me().await["user"]["username"], "jane.doe");
    assert_eq!(jane.sso(&idp).await, "/");
    assert_eq!(jane.me().await["user"]["username"], "jane.doe");
    assert_eq!(before.me().await["error"]["code"], "unauthenticated");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_forged_or_foreign_answer_is_refused(pool: PgPool) {
    let (idp, browser) = setup(&pool, |_| {}).await;
    let good = person(&["ops"]);
    for bad in [
        json!({"aud": "another-app"}),
        json!({"iss": "https://evil.example"}),
        json!({"nonce": "other"}),
        json!({"exp": 1}),
        json!({"sub": ""}),
    ] {
        let mut c = good.clone();
        for (k, v) in bad.as_object().expect("object") {
            c[k] = v.clone();
        }
        *idp.claims.lock().expect("lock") = c;
        let mut b = browser.clone();
        assert_eq!(b.sso(&idp).await, "/?login_error=sso_failed", "{bad}");
        assert_eq!(b.me().await["error"]["code"], "unauthenticated");
    }
    *idp.claims.lock().expect("lock") = good;
    *idp.forge.lock().expect("lock") = true;
    let mut b = browser.clone();
    assert_eq!(b.sso(&idp).await, "/?login_error=sso_failed");
    *idp.forge.lock().expect("lock") = false;

    // The answer counts only in the browser that asked, once, with its state.
    let r = b.send("GET", "/api/v1/auth/oidc/login", None).await;
    let state = Browser::at_provider(&idp, &r.location);
    let mut victim = browser.clone();
    assert_eq!(victim.callback(&state).await, "/?login_error=sso_expired");
    let mut wrong = b.clone();
    assert_eq!(wrong.callback("other").await, "/?login_error=sso_expired");
    assert_eq!(b.callback(&state).await, "/");
    assert_eq!(b.callback(&state).await, "/?login_error=sso_expired");

    // Cancelled at the provider.
    let r = victim.send("GET", "/api/v1/auth/oidc/login", None).await;
    let state = Browser::at_provider(&idp, &r.location);
    let uri = format!("/api/v1/auth/oidc/callback?error=access_denied&state={state}");
    let r = victim.send("GET", &uri, None).await;
    assert_eq!(r.location, "/?login_error=sso_denied");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_existing_account_is_only_connected_by_its_owner(pool: PgPool) {
    let (idp, browser) = setup(&pool, |_| {}).await;
    // The same name at the provider must not open the local account.
    let mut claims = person(&["audit"]);
    claims["preferred_username"] = json!("admin");
    *idp.claims.lock().expect("lock") = claims;
    let mut b = browser.clone();
    assert_eq!(b.sso(&idp).await, "/?login_error=sso_name_taken");

    assert_eq!(b.login("admin", ADMIN_PW).await.status, StatusCode::OK);
    let link = "/api/v1/auth/oidc/link";
    let r = b.send("POST", link, Some(json!({"password": "no"}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let pw = json!({"password": ADMIN_PW});
    let r = b.send("POST", link, Some(pw.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let state = Browser::at_provider(&idp, r.body["url"].as_str().expect("url"));
    assert_eq!(b.callback(&state).await, "/account?sso=linked");
    let r = b.send("GET", "/api/v1/auth/oidc", None).await;
    assert_eq!(r.body["linked"], true);

    // It signs in as the local account, whose roles stay as they are.
    let mut other = browser.clone();
    assert_eq!(other.sso(&idp).await, "/");
    let me = other.me().await;
    assert_eq!(me["user"]["username"], "admin");
    assert_eq!(me["roles"], json!(["administrator"]));

    let r = b
        .send("POST", "/api/v1/auth/oidc/unlink", Some(pw.clone()))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(other.sso(&idp).await, "/?login_error=sso_name_taken");

    // A link started in a session that has ended meanwhile does nothing.
    let r = b.send("POST", link, Some(pw)).await;
    let state = Browser::at_provider(&idp, r.body["url"].as_str().expect("url"));
    b.send("POST", "/api/v1/auth/logout", None).await;
    assert_eq!(b.callback(&state).await, "/account?login_error=sso_expired");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_password_from_an_administrator_works_next_to_single_sign_on(pool: PgPool) {
    let (idp, browser) = setup(&pool, |c| {
        c.oidc.role_map = vec![];
        c.oidc.default_role = "auditor".into();
    })
    .await;
    *idp.claims.lock().expect("lock") = person(&[]);
    let mut jane = browser.clone();
    assert_eq!(jane.sso(&idp).await, "/");
    let me = jane.me().await;
    assert_eq!(me["roles"], json!(["auditor"]));
    let id = me["user"]["id"].as_str().expect("id").to_owned();

    let mut admin = browser.clone();
    admin.login("admin", ADMIN_PW).await;
    let r = admin
        .send(
            "POST",
            &format!("/api/v1/users/{id}/reset-password"),
            Some(json!({"new_password": "Temporary-Pass-991"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    // The temporary password must be changed after a login with it only.
    let r = browser
        .clone()
        .login("jane.doe", "Temporary-Pass-991")
        .await;
    assert_eq!(r.body["user"]["must_change_password"], true);
    assert_eq!(jane.sso(&idp).await, "/");
    let me = jane.me().await;
    assert_eq!(me["user"]["must_change_password"], false);
    assert_eq!(me["user"]["has_password"], true);
    let r = jane.send("GET", "/api/v1/audit-logs", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.to_string().contains("\"method\":\"sso\""));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn nothing_is_offered_without_configuration(pool: PgPool) {
    let (_, mut b) = setup(&pool, |c| c.oidc = invoker_config::OidcConfig::default()).await;
    let r = b.send("GET", "/api/v1/auth/methods", None).await;
    assert_eq!(r.body["sso_name"], Value::Null);
    for path in ["login", "callback?code=x&state=y"] {
        let r = b
            .send("GET", &format!("/api/v1/auth/oidc/{path}"), None)
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
}
