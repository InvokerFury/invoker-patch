//! End-to-end agent channel tests: enrollment over the API, then heartbeats
//! and inventory over the real mTLS listener.

use std::sync::Once;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use invoker_agent_protocol::{
    AdvisoryRef, AgentHealth, AvailableUpdate, CpuInfo, EnrollRequest, EnrollResponse, Heartbeat,
    HostFacts, InventoryReport, OsInfo, PackageManager, Repository, UpdateStatus, headers, paths,
};
use invoker_api::AppState;
use invoker_api::state::AgentRuntime;
use invoker_config::AppConfig;
use invoker_package_inventory::{Package, PackageFormat};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN_PW: &str = "Correct-Horse-Battery-42";
const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";

static PROVIDER: Once = Once::new();

fn install_provider() {
    PROVIDER.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

struct Harness {
    app: Router,
    cookie: String,
    csrf: String,
    state: AppState,
    _pki: tempfile::TempDir,
}

async fn json_req(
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

impl Harness {
    async fn new(pool: &PgPool) -> Self {
        let pki = tempfile::tempdir().expect("tmp");
        let mut cfg = AppConfig::default();
        cfg.database.url = "postgres://unused/test".into();
        cfg.auth.cookie_secure = false;
        cfg.agent.enabled = true;
        cfg.agent.public_endpoint = "https://localhost:8443".into();
        cfg.agent.server_names = vec!["localhost".into()];
        cfg.agent.pki_dir = pki.path().to_owned();
        invoker_api::bootstrap::create_admin(pool, &cfg, "admin", None, ADMIN_PW)
            .await
            .expect("admin");
        let ca = invoker_pki::AgentCa::load_or_create(pki.path()).expect("ca");
        let state = AppState::new(pool.clone(), cfg, None).with_agents(AgentRuntime::new(ca));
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

    async fn admin(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        json_req(
            &self.app,
            method,
            uri,
            body,
            Some((&self.cookie, &self.csrf)),
        )
        .await
    }

    async fn new_token(&self, max_uses: i32) -> Value {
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

    async fn enroll(&self, token: &str) -> (StatusCode, Value, String) {
        let (key_pem, csr_pem) = invoker_pki::generate_agent_key_and_csr("web01").expect("csr");
        let req = EnrollRequest {
            protocol_version: 1,
            token: token.into(),
            csr_pem,
            hostname: "web01".into(),
            machine_id: MACHINE_ID.into(),
            agent_version: "0.1.0".into(),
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

    async fn start_listener(&self) -> u16 {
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

fn client(enrolled: &EnrollResponse, key_pem: &str) -> reqwest::Client {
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

fn nonce() -> String {
    format!("{:032x}", uuid::Uuid::new_v4().as_u128())
}

async fn agent_post(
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

fn heartbeat() -> Heartbeat {
    Heartbeat {
        agent_version: "0.1.0".into(),
        uptime_secs: 10,
        reboot_required: false,
        load_average: [0.1, 0.2, 0.3],
        health: AgentHealth::default(),
        running_job: None,
    }
}

fn pkg(name: &str, v: &str, r: &str) -> Package {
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
    }
}

fn report(packages: Vec<Package>, hash: char) -> InventoryReport {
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
        updates: vec![],
        update_status: None,
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn enrollment_heartbeat_inventory_and_revocation(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let tok = h.new_token(1).await;
    let secret = tok["secret"].as_str().expect("secret");
    assert!(secret.starts_with("ipe_"));
    assert_eq!(tok["ca_fingerprint"].as_str().map(str::len), Some(64));

    let (s, enrolled, key_pem) = h.enroll(secret).await;
    assert_eq!(s, StatusCode::OK, "{enrolled}");
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll response");

    // One-use token cannot be reused.
    let (s, _, _) = h.enroll(secret).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let port = h.start_listener().await;
    let c = client(&enrolled, &key_pem);

    let n = nonce();
    let resp = agent_post(&c, port, paths::HEARTBEAT, &heartbeat(), &n)
        .await
        .expect("heartbeat");
    assert_eq!(resp.status(), 200);
    let hb: Value = resp.json().await.expect("json");
    assert_eq!(hb["inventory_requested"], true);
    assert!(hb["config"]["job_signing_key"].is_string());

    // Replayed nonce is rejected.
    let resp = agent_post(&c, port, paths::HEARTBEAT, &heartbeat(), &n)
        .await
        .expect("replay");
    assert_eq!(resp.status(), 403);

    // First inventory: baseline, no history.
    let r1 = report(
        vec![
            pkg("bash", "5.1.8", "9.el9"),
            pkg("openssl", "3.0.7", "24.el9"),
        ],
        'a',
    );
    let ack: Value = agent_post(&c, port, paths::INVENTORY, &r1, &nonce())
        .await
        .expect("inv")
        .json()
        .await
        .expect("json");
    assert_eq!(
        ack,
        json!({"unchanged": false, "changes": 0, "packages": 2})
    );

    // Same hash: unchanged.
    let ack: Value = agent_post(&c, port, paths::INVENTORY, &r1, &nonce())
        .await
        .expect("inv")
        .json()
        .await
        .expect("json");
    assert_eq!(ack["unchanged"], true);

    // Upgrade openssl.
    let r2 = report(
        vec![
            pkg("bash", "5.1.8", "9.el9"),
            pkg("openssl", "3.0.7", "27.el9"),
        ],
        'b',
    );
    let ack: Value = agent_post(&c, port, paths::INVENTORY, &r2, &nonce())
        .await
        .expect("inv")
        .json()
        .await
        .expect("json");
    assert_eq!(ack["changes"], 1);

    // Dashboard APIs see the host.
    let (_, hosts) = h.admin("GET", "/api/v1/hosts?state=online", None).await;
    assert_eq!(hosts["total"], 1, "{hosts}");
    let host = &hosts["items"][0];
    assert_eq!(host["os_distro"], "rocky");
    assert_eq!(host["reboot_required"], true);
    assert_eq!(host["package_count"], 2);
    let id = host["id"].as_str().expect("id");
    let (_, pkgs) = h
        .admin(
            "GET",
            &format!("/api/v1/hosts/{id}/packages?search=open"),
            None,
        )
        .await;
    assert_eq!(pkgs["items"][0]["release"], "27.el9");
    let (_, changes) = h
        .admin("GET", &format!("/api/v1/hosts/{id}/package-changes"), None)
        .await;
    assert_eq!(changes["items"][0]["change"], "upgraded");
    assert_eq!(changes["items"][0]["from_evr"], "3.0.7-24.el9");
    let (_, repos) = h
        .admin("GET", &format!("/api/v1/hosts/{id}/repositories"), None)
        .await;
    assert_eq!(repos[0]["repo_id"], "baseos");
    let (_, summary) = h.admin("GET", "/api/v1/hosts/summary", None).await;
    assert_eq!(summary["online"], 1);

    // Available updates: one security update with an advisory, one bugfix.
    let mut r3 = r2.clone();
    r3.inventory_hash = "c".repeat(64);
    r3.update_status = Some(UpdateStatus {
        state: "ok".into(),
        metadata_refreshed_at: Some(1_797_000_000),
        error: None,
    });
    r3.updates = vec![
        AvailableUpdate {
            name: "openssl".into(),
            arch: "x86_64".into(),
            version: "1:3.0.7-28.el9_4".into(),
            installed: Some("3.0.7-27.el9".into()),
            repository: Some("baseos".into()),
            security: true,
            advisories: vec![AdvisoryRef {
                id: "RLSA-2024:1234".into(),
                kind: "security".into(),
                severity: Some("important".into()),
            }],
        },
        AvailableUpdate {
            name: "bash".into(),
            arch: "x86_64".into(),
            version: "5.1.8-10.el9".into(),
            installed: Some("5.1.8-9.el9".into()),
            repository: Some("baseos".into()),
            security: false,
            advisories: vec![],
        },
    ];
    let ack: Value = agent_post(&c, port, paths::INVENTORY, &r3, &nonce())
        .await
        .expect("inv")
        .json()
        .await
        .expect("json");
    assert_eq!(ack["changes"], 0, "updates alone change no packages");
    let (_, ups) = h
        .admin("GET", &format!("/api/v1/hosts/{id}/updates"), None)
        .await;
    assert_eq!(ups["total"], 2, "{ups}");
    assert_eq!(ups["items"][0]["name"], "openssl", "security first");
    assert_eq!(ups["items"][0]["severity"], "important");
    assert_eq!(ups["items"][0]["advisory_ids"], json!(["RLSA-2024:1234"]));
    let (_, ups) = h
        .admin(
            "GET",
            &format!("/api/v1/hosts/{id}/updates?security=true"),
            None,
        )
        .await;
    assert_eq!(ups["total"], 1);
    let (_, summary) = h.admin("GET", "/api/v1/hosts/summary", None).await;
    assert_eq!(summary["with_security_updates"], 1);
    assert_eq!(summary["security_updates"], 1);
    assert_eq!(summary["stale_update_data"], 1, "metadata timestamp is old");
    let (_, hosts) = h
        .admin("GET", "/api/v1/hosts?security_updates=true", None)
        .await;
    assert_eq!(hosts["items"][0]["security_update_count"], 1);
    assert_eq!(hosts["items"][0]["update_count"], 2);
    assert_eq!(hosts["items"][0]["updates_state"], "ok");

    // The update is applied: it disappears from the list.
    let mut r4 = r3.clone();
    r4.inventory_hash = "d".repeat(64);
    r4.updates.retain(|u| u.name == "bash");
    agent_post(&c, port, paths::INVENTORY, &r4, &nonce())
        .await
        .expect("inv");
    let (_, ups) = h
        .admin("GET", &format!("/api/v1/hosts/{id}/updates"), None)
        .await;
    assert_eq!(ups["total"], 1);
    let (_, hosts) = h
        .admin("GET", "/api/v1/hosts?security_updates=true", None)
        .await;
    assert_eq!(hosts["total"], 0);

    // Certificate renewal returns a new certificate.
    let csr = invoker_pki::csr_for_key(&key_pem, "web01").expect("csr");
    let resp = agent_post(&c, port, paths::RENEW, &json!({"csr_pem": csr}), &nonce())
        .await
        .expect("renew");
    assert_eq!(resp.status(), 200);
    let renewed: Value = resp.json().await.expect("json");
    assert!(
        renewed["certificate_pem"]
            .as_str()
            .expect("pem")
            .contains("BEGIN CERTIFICATE")
    );

    // The old certificate keeps working until the renewed one is used; the
    // first heartbeat with the new certificate revokes the old one.
    let mut renewed_enrollment = enrolled.clone();
    renewed_enrollment.certificate_pem =
        renewed["certificate_pem"].as_str().expect("pem").to_owned();
    let c_new = client(&renewed_enrollment, &key_pem);
    let resp = agent_post(&c, port, paths::HEARTBEAT, &heartbeat(), &nonce())
        .await
        .expect("old cert before switch");
    assert_eq!(resp.status(), 200);
    let resp = agent_post(&c_new, port, paths::HEARTBEAT, &heartbeat(), &nonce())
        .await
        .expect("new cert");
    assert_eq!(resp.status(), 200);
    let resp = agent_post(&c, port, paths::HEARTBEAT, &heartbeat(), &nonce())
        .await
        .expect("old cert after switch");
    assert_eq!(resp.status(), 401);
    let c = c_new;

    // Revocation cuts the agent off immediately.
    let (s, _) = h
        .admin("POST", &format!("/api/v1/hosts/{id}/revoke"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let resp = agent_post(&c, port, paths::HEARTBEAT, &heartbeat(), &nonce())
        .await
        .expect("after revoke");
    assert_eq!(resp.status(), 401);

    let audit: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_logs ORDER BY id")
        .fetch_all(&pool)
        .await
        .expect("audit");
    for a in [
        "agents.enrollment_token_create",
        "agents.enroll",
        "inventory.changed",
        "agents.certificate_renew",
        "agents.revoke",
    ] {
        assert!(audit.iter().any(|x| x == a), "missing audit {a}: {audit:?}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn listener_requires_client_certificate(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let tok = h.new_token(1).await;
    let (_, enrolled, _) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    let port = h.start_listener().await;
    install_provider();
    let ca = reqwest::Certificate::from_pem(enrolled.ca_certificate_pem.as_bytes()).expect("ca");
    let anon = reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only([ca])
        .build()
        .expect("client");
    let res = agent_post(&anon, port, paths::HEARTBEAT, &heartbeat(), &nonce()).await;
    assert!(res.is_err(), "handshake without client cert must fail");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn enrollment_rejects_bad_input(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (s, _, _) = h
        .enroll("ipe_not-a-real-token-but-right-length-xxxxxxxxxx")
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let tok = h.new_token(2).await;
    let req = json!({"protocol_version": 1, "token": tok["secret"], "csr_pem": "garbage", "hostname": "x",
                     "machine_id": MACHINE_ID, "agent_version": "0.1.0"});
    let (s, _) = json_req(&h.app, "POST", "/api/v1/agents/enroll", Some(req), None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // Token creation needs agents.enroll and the CA fingerprint is stable.
    let (_, list) = h.admin("GET", "/api/v1/enrollment-tokens", None).await;
    assert_eq!(list.as_array().map(Vec::len), Some(1));
}
