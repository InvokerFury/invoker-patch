//! End-to-end agent channel tests: enrollment over the API, then heartbeats
//! and inventory over the real mTLS listener.

mod common;

use axum::http::StatusCode;
use common::*;
use invoker_agent_protocol::docker::{
    Container, ContainerHealth, ContainerImage, ContainerState, DockerReport,
};
use invoker_agent_protocol::{
    AdvisoryRef, AvailableUpdate, EnrollResponse, Service, ServiceState, UpdateStatus, paths,
};
use serde_json::{Value, json};
use sqlx::PgPool;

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

    // Services are stored although the inventory hash stays the same.
    let uri = format!("/api/v1/hosts/{id}/services");
    let (_, s) = h.admin("GET", &uri, None).await;
    assert_eq!(
        s,
        json!({"reported_at": null, "can_restart": false, "services": []})
    );
    let service = |name: &str, state| Service {
        name: name.into(),
        description: format!("{name} daemon"),
        state,
        outdated_files: None,
    };
    let mut with_services = r2.clone();
    let mut shown = Vec::new();
    for services in [
        vec![
            service("httpd", ServiceState::Running),
            service("sshd", ServiceState::Running),
        ],
        vec![
            service("httpd", ServiceState::Failed),
            service("sshd", ServiceState::Running),
        ],
        vec![service("sshd", ServiceState::Running)],
    ] {
        with_services.services = Some(services);
        let ack: Value = agent_post(&c, port, paths::INVENTORY, &with_services, &nonce())
            .await
            .expect("inv")
            .json()
            .await
            .expect("json");
        assert_eq!(ack["unchanged"], true);
        shown.push(h.admin("GET", &uri, None).await.1);
    }
    let list = |i: usize| -> Vec<(String, String)> {
        shown[i]["services"]
            .as_array()
            .expect("services")
            .iter()
            .map(|s| {
                let text = |k: &str| s[k].as_str().unwrap_or_default().to_owned();
                (text("name"), text("state"))
            })
            .collect()
    };
    let pair = |n: &str, s: &str| (n.to_owned(), s.to_owned());
    assert_eq!(list(0), [pair("httpd", "running"), pair("sshd", "running")]);
    assert_eq!(list(1), [pair("httpd", "failed"), pair("sshd", "running")]);
    assert_eq!(list(2), [pair("sshd", "running")]);
    assert!(shown[2]["reported_at"].is_string());
    // `since` moves only when the state changes.
    assert_eq!(
        shown[0]["services"][1]["since"],
        shown[1]["services"][1]["since"]
    );
    assert_ne!(
        shown[0]["services"][0]["since"],
        shown[1]["services"][0]["since"]
    );

    // Services that still use replaced files; null means nobody checked.
    let host_uri = format!("/api/v1/hosts/{id}");
    assert!(h.admin("GET", &host_uri, None).await.1["services_to_restart"].is_null());
    let ssl = vec![
        "/usr/lib64/libssl.so.3".to_owned(),
        "/usr/sbin/sshd".to_owned(),
    ];
    for (files, count) in [(ssl, 1), (Vec::new(), 0)] {
        let mut old = service("sshd", ServiceState::Running);
        old.outdated_files = Some(files.clone());
        with_services.services = Some(vec![service("httpd", ServiceState::Failed), old]);
        agent_post(&c, port, paths::INVENTORY, &with_services, &nonce())
            .await
            .expect("inv")
            .error_for_status()
            .expect("accepted");
        let (_, s) = h.admin("GET", &uri, None).await;
        assert!(s["services"][0]["outdated_files"].is_null());
        assert_eq!(s["services"][1]["outdated_files"], json!(files));
        let (_, host) = h.admin("GET", &host_uri, None).await;
        assert_eq!(host["services_to_restart"], count);
    }

    // Docker, stored next to the services.
    let uri = format!("/api/v1/hosts/{id}/docker");
    let send = async |d: Option<DockerReport>| -> Value {
        let mut r = r2.clone();
        r.docker = d;
        agent_post(&c, port, paths::INVENTORY, &r, &nonce())
            .await
            .expect("inv")
            .error_for_status()
            .expect("accepted");
        h.admin("GET", &uri, None).await.1
    };
    assert!(send(None).await["reported_at"].is_null());
    let container = |name: &str, state, health| Container {
        id: name.repeat(8),
        name: name.into(),
        image: "shop:1".into(),
        image_id: "sha256:01".into(),
        state,
        health,
        project: None,
        ports: vec!["0.0.0.0:80->80/tcp".into(), "[::]:80->80/tcp".into()],
        created_at: 1_766_600_000,
    };
    let mut d = DockerReport {
        version: "29.1.3".into(),
        error: None,
        containers: vec![
            container("api", ContainerState::Running, None),
            container(
                "web",
                ContainerState::Running,
                Some(ContainerHealth::Healthy),
            ),
        ],
        images: vec![ContainerImage {
            id: "sha256:01".into(),
            tags: vec!["shop:1".into(), "shop:latest".into()],
            size_bytes: 5_000_000_000,
            created_at: -62_135_596_800,
        }],
    };
    let first = send(Some(d.clone())).await;
    assert_eq!(first["images"][0]["containers"], 2);
    assert_eq!(first["images"][0]["tags"], json!(["shop:1", "shop:latest"]));
    assert!(first["images"][0]["created_at"].is_null(), "year 1");
    assert_eq!(
        first["containers"][0]["ports"].as_array().map(Vec::len),
        Some(2)
    );
    d.containers[1].health = Some(ContainerHealth::Unhealthy);
    let second = send(Some(d.clone())).await;
    assert_eq!(second["containers"][0]["name"], "web", "problems first");
    assert_eq!(second["containers"][0]["problem"], true);
    assert_ne!(
        second["containers"][0]["since"],
        first["containers"][1]["since"]
    );
    assert_eq!(
        second["containers"][1]["since"],
        first["containers"][0]["since"]
    );
    for (query, total) in [
        ("", 2),
        ("?status=problem", 1),
        ("?status=stopped", 0),
        ("?search=SHOP&status=running", 2),
        ("?search=nothing", 0),
    ] {
        let (_, l) = h
            .admin("GET", &format!("/api/v1/containers{query}"), None)
            .await;
        assert_eq!(l["total"], total, "{query}");
    }
    let (s, _) = h.admin("GET", "/api/v1/containers?status=x", None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // Docker that does not answer says nothing about its containers.
    let failed = send(Some(DockerReport {
        error: Some("no answer".into()),
        ..DockerReport::default()
    }))
    .await;
    assert_eq!(failed["error"], "no answer");
    assert_eq!(failed["containers"], second["containers"]);
    // Docker was removed.
    let gone = send(None).await;
    assert_eq!(
        gone,
        json!({"reported_at": null, "version": null, "error": null, "containers": [], "images": []})
    );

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

/// A server that runs for months must not serve a certificate that ran out.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_listener_replaces_its_certificate_while_it_runs(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (_stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(invoker_api::agent_channel::serve_renewing(
        listener,
        h.state.clone(),
        rx,
        std::time::Duration::from_millis(50),
    ));
    let tok = h.new_token(1).await;
    let (_, enrolled, key) = h.enroll(tok["secret"].as_str().expect("secret")).await;
    let enrolled: EnrollResponse = serde_json::from_value(enrolled).expect("enroll");
    install_provider();
    let served = async || {
        let identity =
            reqwest::Identity::from_pem(format!("{}{key}", enrolled.certificate_pem).as_bytes())
                .expect("identity");
        let ca =
            reqwest::Certificate::from_pem(enrolled.ca_certificate_pem.as_bytes()).expect("ca");
        let r = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only([ca])
            .identity(identity)
            .tls_info(true)
            .build()
            .expect("client")
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .expect("trusted by the agent");
        let info = r.extensions().get::<reqwest::tls::TlsInfo>().expect("tls");
        info.peer_certificate().expect("certificate").to_vec()
    };
    let first = served().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_ne!(first, served().await);
}
