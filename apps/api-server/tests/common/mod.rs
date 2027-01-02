//! Shared harness for API and agent-channel integration tests.
#![allow(dead_code)]

use std::sync::Once;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use invoker_agent_protocol::{
    AgentHealth, CpuInfo, EnrollRequest, EnrollResponse, Heartbeat, HostFacts, InventoryReport,
    OsInfo, PackageManager, Repository, headers,
};
use invoker_api::AppState;
use invoker_api::state::AgentRuntime;
use invoker_config::AppConfig;
use invoker_package_inventory::{Package, PackageFormat};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

pub const ADMIN_PW: &str = "Correct-Horse-Battery-42";
pub const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";

pub static PROVIDER: Once = Once::new();

pub fn install_provider() {
    PROVIDER.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub struct Harness {
    pub app: Router,
    pub cookie: String,
    pub csrf: String,
    pub state: AppState,
    pub _pki: tempfile::TempDir,
}

pub async fn json_req(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    auth: Option<(&str, &str)>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some((cookie, csrf)) = auth {
        req = req
            .header(header::COOKIE, cookie)
            .header("x-csrf-token", csrf);
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .expect("request");
    let resp = app.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Log in and return the session cookie and CSRF token.
pub async fn login(app: &Router, username: &str, password: &str) -> (String, String) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": username, "password": password}).to_string(),
        ))
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("login");
    assert_eq!(resp.status(), StatusCode::OK, "login {username}");
    let cookie = resp.headers()[header::SET_COOKIE]
        .to_str()
        .expect("cookie")
        .split(';')
        .next()
        .expect("c")
        .to_owned();
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.expect("b").to_bytes())
            .expect("json");
    (
        cookie,
        body["csrf_token"].as_str().expect("csrf").to_owned(),
    )
}

impl Harness {
    pub async fn new(pool: &PgPool) -> Self {
        Self::new_with(pool, |_| {}).await
    }

    /// Like [`Harness::new`], with a hook to adjust the configuration.
    pub async fn new_with(pool: &PgPool, adjust: impl FnOnce(&mut AppConfig)) -> Self {
        let pki = tempfile::tempdir().expect("tmp");
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://unused/test".into();
        cfg.auth.cookie_secure = false;
        cfg.agent.enabled = true;
        cfg.agent.public_endpoint = "https://localhost:8443".into();
        cfg.agent.server_names = vec!["localhost".into()];
        cfg.agent.pki_dir = pki.path().to_owned();
        adjust(&mut cfg);
        invoker_api::bootstrap::create_admin(pool, &cfg, "admin", None, ADMIN_PW)
            .await
            .expect("admin");
        let ca = invoker_pki::AgentCa::load_or_create(pki.path()).expect("ca");
        let state = AppState::new(invoker_database::scope::closed_copy(pool), cfg, None)
            .with_agents(AgentRuntime::new(ca));
        let app = invoker_api::router(state.clone());

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "admin", "password": ADMIN_PW}).to_string(),
            ))
            .expect("req");
        let resp = app.clone().oneshot(req).await.expect("login");
        let cookie = resp.headers()[header::SET_COOKIE]
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("c")
            .to_owned();
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.expect("b").to_bytes())
                .expect("json");
        let csrf = body["csrf_token"].as_str().expect("csrf").to_owned();
        Self {
            app,
            cookie,
            csrf,
            state,
            _pki: pki,
        }
    }

    pub async fn admin(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        json_req(
            &self.app,
            method,
            uri,
            body,
            Some((&self.cookie, &self.csrf)),
        )
        .await
    }

    pub async fn new_token(&self, max_uses: i32) -> Value {
        let (s, v) = self
            .admin(
                "POST",
                "/api/v1/enrollment-tokens",
                Some(json!({"name": "test", "max_uses": max_uses})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        v
    }

    pub async fn enroll(&self, token: &str) -> (StatusCode, Value, String) {
        let (key_pem, csr_pem) = invoker_pki::generate_agent_key_and_csr("web01").expect("csr");
        let req = EnrollRequest {
            protocol_version: 1,
            token: token.into(),
            csr_pem,
            hostname: "web01".into(),
            machine_id: MACHINE_ID.into(),
            agent_version: "0.1.0".into(),
            instance: None,
            previous: None,
        };
        let (s, v) = json_req(
            &self.app,
            "POST",
            "/api/v1/agents/enroll",
            Some(serde_json::to_value(req).expect("json")),
            None,
        )
        .await;
        (s, v, key_pem)
    }

    pub async fn start_listener(&self) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let state = self.state.clone();
        tokio::spawn(async move {
            let _keep = _tx;
            invoker_api::agent_channel::serve(listener, state, rx)
                .await
                .expect("serve");
        });
        port
    }
}

pub fn client(enrolled: &EnrollResponse, key_pem: &str) -> reqwest::Client {
    install_provider();
    let identity =
        reqwest::Identity::from_pem(format!("{}{}", enrolled.certificate_pem, key_pem).as_bytes())
            .expect("identity");
    let ca = reqwest::Certificate::from_pem(enrolled.ca_certificate_pem.as_bytes()).expect("ca");
    reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only([ca])
        .identity(identity)
        .build()
        .expect("client")
}

pub fn nonce() -> String {
    format!("{:032x}", uuid::Uuid::new_v4().as_u128())
}

pub async fn agent_post(
    c: &reqwest::Client,
    port: u16,
    path: &str,
    body: &impl serde::Serialize,
    nonce: &str,
) -> reqwest::Result<reqwest::Response> {
    c.post(format!("https://localhost:{port}{path}"))
        .header(headers::PROTOCOL, "1")
        .header(
            headers::TIMESTAMP,
            time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
        )
        .header(headers::NONCE, nonce)
        .json(body)
        .send()
        .await
}

pub fn heartbeat() -> Heartbeat {
    Heartbeat {
        agent_version: "0.1.0".into(),
        uptime_secs: 10,
        reboot_required: false,
        load_average: [0.1, 0.2, 0.3],
        health: AgentHealth::default(),
        running_job: None,
        checks: None,
    }
}

pub fn pkg(name: &str, v: &str, r: &str) -> Package {
    Package {
        name: name.into(),
        epoch: None,
        version: v.into(),
        release: r.into(),
        arch: "x86_64".into(),
        repository: Some("baseos".into()),
        installed_at: None,
        source_name: None,
        source_version: None,
        module: None,
    }
}

pub fn report(packages: Vec<Package>, hash: char) -> InventoryReport {
    InventoryReport {
        collected_at: 0,
        facts: HostFacts {
            hostname: "web01".into(),
            fqdn: None,
            machine_id: MACHINE_ID.into(),
            os: OsInfo {
                id: "rocky".into(),
                version_id: "9.4".into(),
                name: "Rocky Linux".into(),
                pretty_name: "Rocky Linux 9.4 (Blue Onyx)".into(),
                ..Default::default()
            },
            kernel_version: "5.14.0-427.13.1.el9_4.x86_64".into(),
            architecture: "x86_64".into(),
            cpu: CpuInfo {
                model: "test".into(),
                logical_cores: 2,
            },
            memory_total_bytes: 1 << 30,
            memory_available_bytes: 1 << 29,
            disks: vec![],
            ip_addresses: vec!["10.0.0.5".into()],
            package_manager: Some(PackageManager::Dnf),
            reboot_required: true,
            uptime_secs: 10,
            identity: None,
        },
        format: PackageFormat::Rpm,
        packages,
        repositories: vec![Repository {
            id: "baseos".into(),
            name: "BaseOS".into(),
            enabled: true,
            url: None,
        }],
        inventory_hash: hash.to_string().repeat(64),
        services: None,
        docker: None,
        scanner: None,
        restarts_services: false,
        checks_health: false,
        runs_steps: false,
        repairs_host: false,
        updates: vec![],
        update_status: None,
    }
}
