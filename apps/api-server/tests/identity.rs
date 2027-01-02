//! Hosts that share a machine-id, a host name or a copied agent state must
//! stay separate, and one machine must stay one host.

mod common;

use axum::http::StatusCode;
use common::*;
use invoker_agent_protocol::identity::proof_binding;
use invoker_agent_protocol::{
    EnrollRequest, EnrollResponse, HostIdentity, Instance, PreviousIdentity, RenewRequest,
    RenewResponse, headers, paths,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// A (virtual) machine with the agent on it.
#[derive(Clone)]
struct Vm {
    instance: Instance,
    enrolled: Option<(EnrollResponse, String)>,
}

impl Vm {
    fn new(name: &str) -> Self {
        Self {
            instance: Instance {
                boot_id: Uuid::new_v4(),
                machine_id: MACHINE_ID.into(),
                vm_uuid: Some(Uuid::new_v4()),
                hostname: Some(name.into()),
            },
            enrolled: None,
        }
    }

    /// What a hypervisor does: same disk, new UUID, its own boot.
    fn clone_as(&self, name: &str) -> Self {
        let mut vm = self.clone();
        vm.instance.vm_uuid = vm.instance.vm_uuid.map(|_| Uuid::new_v4());
        vm.instance.hostname = Some(name.into());
        vm.reboot();
        vm
    }

    fn reboot(&mut self) {
        self.instance.boot_id = Uuid::new_v4();
    }

    fn id(&self) -> Uuid {
        self.enrolled.as_ref().expect("enrolled").0.agent_id
    }

    fn name(&self) -> String {
        self.instance.hostname.clone().expect("name")
    }

    /// Like `invoker-agent enroll --force`, and with the files it has.
    async fn enroll(&mut self, h: &Harness, token: &str) -> (StatusCode, Option<bool>) {
        let (key, csr_pem) = invoker_pki::generate_agent_key_and_csr("x").expect("csr");
        let previous = self.enrolled.as_ref().map(|(e, key)| PreviousIdentity {
            agent_id: e.agent_id,
            certificate_pem: e.certificate_pem.clone(),
            proof_pem: invoker_pki::prove_key(key, &proof_binding(token, &csr_pem)).expect("proof"),
        });
        let req = EnrollRequest {
            protocol_version: 1,
            token: token.into(),
            csr_pem,
            hostname: self.name(),
            machine_id: self.instance.machine_id.clone(),
            agent_version: "0.11.0".into(),
            instance: Some(self.instance.clone()),
            previous,
        };
        let (s, v) = json_req(
            &h.app,
            "POST",
            paths::ENROLL,
            Some(serde_json::to_value(req).expect("json")),
            None,
        )
        .await;
        let e: Option<EnrollResponse> = serde_json::from_value(v).ok();
        let continued = e.as_ref().and_then(|e| e.continued);
        if let Some(e) = e {
            self.enrolled = Some((e, key));
        }
        (s, continued)
    }

    async fn post(&self, port: u16, path: &str, body: &impl serde::Serialize) -> reqwest::Response {
        let (e, key) = self.enrolled.as_ref().expect("enrolled");
        client(e, key)
            .post(format!("https://localhost:{port}{path}"))
            .header(headers::PROTOCOL, "1")
            .header(
                headers::TIMESTAMP,
                time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
            )
            .header(headers::NONCE, nonce())
            .header(headers::INSTANCE, self.instance.to_header())
            .json(body)
            .send()
            .await
            .expect("sent")
    }

    async fn beat(&self, port: u16) -> u16 {
        let r = self.post(port, paths::HEARTBEAT, &heartbeat()).await;
        r.status().as_u16()
    }

    async fn inventory(&self, port: u16, packages: &[&str]) -> u16 {
        let hash = char::from_digit(packages.len() as u32, 16).expect("digit");
        let mut r = report(packages.iter().map(|p| pkg(p, "1", "1")).collect(), hash);
        r.facts.hostname = self.name();
        r.facts.machine_id = self.instance.machine_id.clone();
        r.facts.identity = Some(HostIdentity {
            boot_id: Some(self.instance.boot_id),
            vm_uuid: self.instance.vm_uuid,
            hypervisor: Some("kvm".into()),
            static_hostname: Some(self.name()),
            mac_addresses: vec!["bc:24:11:00:00:01".into()],
        });
        let r = self.post(port, paths::INVENTORY, &r).await;
        r.status().as_u16()
    }
}

struct World {
    h: Harness,
    pool: PgPool,
    token: String,
    port: u16,
}

impl World {
    async fn new(pool: &PgPool) -> Self {
        Self::with(Harness::new(pool).await, pool).await
    }

    async fn with(h: Harness, pool: &PgPool) -> Self {
        let token = h.new_token(50).await["secret"]
            .as_str()
            .expect("secret")
            .to_owned();
        let port = h.start_listener().await;
        Self {
            h,
            pool: pool.clone(),
            token,
            port,
        }
    }

    async fn enrolled(&self, name: &str) -> Vm {
        let mut vm = Vm::new(name);
        assert_eq!(
            vm.enroll(&self.h, &self.token).await,
            (StatusCode::OK, Some(false))
        );
        assert_eq!(vm.beat(self.port).await, 200);
        vm
    }

    async fn hosts(&self) -> Value {
        self.h.admin("GET", "/api/v1/hosts", None).await.1
    }

    async fn identity(&self, id: Uuid) -> Value {
        let (s, v) = self
            .h
            .admin("GET", &format!("/api/v1/hosts/{id}/identity"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    /// As if nothing had been heard of the host for so long.
    async fn silent(&self, id: Uuid, secs: i32) {
        sqlx::query(
            "UPDATE agents SET last_seen_at = now() - make_interval(secs => $2), \
               enrolled_at = now() - make_interval(secs => $2 + 1) WHERE id = $1",
        )
        .bind(id)
        .bind(f64::from(secs))
        .execute(&self.pool)
        .await
        .expect("silent");
    }
}

/// Scenarios 1, 2, 4 and 5: clones of a template without an agent.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn clones_with_one_machine_id_are_two_hosts(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("web-1").await;
    let b = w.enrolled("web-2").await;
    assert_ne!(a.id(), b.id());
    // Both keep working: enrolling the second did not cut off the first.
    assert_eq!(a.inventory(w.port, &["bash"]).await, 200);
    assert_eq!(b.inventory(w.port, &["bash", "nginx"]).await, 200);
    assert_eq!((a.beat(w.port).await, b.beat(w.port).await), (200, 200));
    let hosts = w.hosts().await;
    assert_eq!(hosts["total"], 2);
    for (i, (vm, packages)) in [(&a, 1), (&b, 2)].into_iter().enumerate() {
        let host = &hosts["items"][i];
        assert_eq!(host["id"], json!(vm.id()));
        assert_eq!(host["hostname"], json!(vm.name()));
        assert_eq!(host["package_count"], packages);
        assert_eq!(host["identity_health"], "warning");
    }
    // Said, not merged.
    let i = w.identity(a.id()).await;
    assert_eq!(i["shared"].as_array().map(Vec::len), Some(1), "{i}");
    assert_eq!(i["shared"][0]["kind"], "machine_id");
    assert_eq!(i["shared"][0]["hosts"][0]["hostname"], "web-2");
    assert_ne!(
        i["certificate"]["fingerprint_sha256"],
        w.identity(b.id()).await["certificate"]["fingerprint_sha256"]
    );
    let (_, p) =
        w.h.admin("GET", "/api/v1/hosts?identity_problem=true", None)
            .await;
    assert_eq!(p["total"], 2);

    // Accepted on both, and a third one is shown again.
    let uri = format!("/api/v1/hosts/{}/identity/review", a.id());
    let (s, _) =
        w.h.admin("POST", &uri, Some(json!({"note": "template"})))
            .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    for vm in [&a, &b] {
        assert_eq!(w.identity(vm.id()).await["health"], "ok");
    }
    let c = w.enrolled("web-3").await;
    c.inventory(w.port, &["bash"]).await;
    assert_eq!(w.identity(c.id()).await["health"], "warning");
    assert_eq!(w.identity(a.id()).await["health"], "ok");
}

/// Scenario 3, and a shared VM UUID.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_same_name_or_uuid_does_not_merge_hosts(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("web").await;
    let mut b = a.clone_as("WEB");
    b.enrolled = None;
    b.instance.machine_id = "f".repeat(32);
    b.instance.vm_uuid = a.instance.vm_uuid;
    b.enroll(&w.h, &w.token).await;
    assert_ne!(a.id(), b.id());
    assert_eq!((a.beat(w.port).await, b.beat(w.port).await), (200, 200));
    let i = w.identity(a.id()).await;
    let kinds: Vec<&str> = i["shared"]
        .as_array()
        .expect("shared")
        .iter()
        .filter_map(|s| s["kind"].as_str())
        .collect();
    assert_eq!(kinds, ["vm_uuid", "hostname"]);
}

/// Scenario 12: the template was enrolled, so every clone has its certificate.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_copied_certificate_is_refused_and_shown(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("original").await;
    assert_eq!(a.inventory(w.port, &["bash"]).await, 200);
    let mut b = a.clone_as("clone");
    // Nothing of it reaches the original, by any request.
    let r = b.post(w.port, paths::HEARTBEAT, &heartbeat()).await;
    assert_eq!(r.status(), 409);
    let v: Value = r.json().await.expect("json");
    assert_eq!(v["error"]["code"], "identity_in_use");
    assert_eq!(b.inventory(w.port, &["bash", "evil"]).await, 409);
    for path in [paths::JOBS_NEXT, paths::RENEW, paths::METRICS] {
        assert_eq!(b.post(w.port, path, &json!({})).await.status(), 409);
    }
    assert_eq!(a.beat(w.port).await, 200);
    let hosts = w.hosts().await;
    assert_eq!(hosts["total"], 1);
    assert_eq!(hosts["items"][0]["hostname"], "original");
    assert_eq!(hosts["items"][0]["package_count"], 1);
    assert_eq!(hosts["items"][0]["identity_health"], "conflict");
    let i = w.identity(a.id()).await;
    assert_eq!(i["copies"][0]["hostname"], "clone");
    assert_eq!(i["copies"][0]["open"], true);
    let logged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'agents.identity_conflict'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(logged, 1, "once, however often it tries");

    // The original is switched off: the clone still does not take its place.
    w.silent(a.id(), 3600).await;
    sqlx::query("UPDATE agent_instances SET refused_at = now() - interval '2 hours' WHERE state = 'refused'")
        .execute(&pool)
        .await
        .expect("time");
    assert_eq!(b.beat(w.port).await, 409);
    b.reboot();
    assert_eq!(b.beat(w.port).await, 409);

    // Enrolled again with its copied files, it becomes its own host.
    a.beat(w.port).await;
    assert_eq!(
        b.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_ne!(a.id(), b.id());
    assert_eq!((a.beat(w.port).await, b.beat(w.port).await), (200, 200));
    assert_eq!(w.hosts().await["total"], 2);
    let i = w.identity(a.id()).await;
    assert_eq!(i["copies"][0]["state"], "separated", "{i}");
}

/// An agent that reports every ten minutes is not gone after four.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_copy_cannot_step_in_between_two_slow_heartbeats(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.agent.heartbeat_interval_secs = 600).await;
    let w = World::with(h, &pool).await;
    let a = w.enrolled("original").await;
    let mut b = a.clone_as("clone");
    w.silent(a.id(), 240).await;
    assert_eq!(b.beat(w.port).await, 409);
    w.silent(a.id(), 240).await;
    assert_eq!(
        b.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_ne!(a.id(), b.id());
    assert_eq!(a.beat(w.port).await, 200);
}

/// Nothing tells these apart before the original reports again.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_copy_without_uuid_is_found_when_the_original_returns(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut a = Vm::new("web");
    a.instance.vm_uuid = None;
    a.enroll(&w.h, &w.token).await;
    a.beat(w.port).await;
    let b = a.clone_as("web");
    assert_eq!(b.beat(w.port).await, 200, "like a reboot");
    assert_eq!(a.beat(w.port).await, 200);
    for _ in 0..2 {
        assert_eq!(b.beat(w.port).await, 409);
        assert_eq!(a.beat(w.port).await, 200);
    }
    assert_eq!(w.identity(a.id()).await["health"], "conflict");
    // Containers: even the boot is the same, only the name differs.
    let c = {
        let mut c = a.clone();
        c.instance.hostname = Some("db".into());
        c
    };
    assert_eq!(c.beat(w.port).await, 409);
}

/// Scenarios 6, 7, 9, 10 and 11, and a new name.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn one_machine_stays_one_host(pool: PgPool) {
    let w = World::new(&pool).await;
    // An agent of 0.10 enrolled and was upgraded: nothing was sent before.
    let (_, e, key) = w.h.enroll(&w.token).await;
    let e: EnrollResponse = serde_json::from_value(e).expect("enrolled");
    let old = client(&e, &key);
    let r = agent_post(&old, w.port, paths::HEARTBEAT, &heartbeat(), &nonce()).await;
    assert_eq!(r.expect("sent").status(), 200);
    let id = e.agent_id;
    assert_eq!(w.identity(id).await["health"], "unknown");
    let mut vm = Vm::new("web01");
    vm.enrolled = Some((e, key));
    assert_eq!(vm.inventory(w.port, &["bash"]).await, 200);
    assert_eq!(w.identity(id).await["health"], "ok");
    // The agent restarts, the machine reboots, twice.
    for _ in 0..2 {
        assert_eq!(vm.beat(w.port).await, 200);
        vm.reboot();
        assert_eq!(vm.beat(w.port).await, 200);
    }
    // A new name while it runs, and one with a reboot.
    vm.instance.hostname = Some("db01".into());
    assert_eq!(vm.inventory(w.port, &["bash"]).await, 200);
    assert_eq!(w.hosts().await["items"][0]["hostname"], "db01");
    vm.instance.hostname = Some("db02".into());
    vm.reboot();
    assert_eq!(vm.inventory(w.port, &["bash"]).await, 200);
    // A new machine-id.
    vm.instance.machine_id = "a".repeat(32);
    assert_eq!(vm.inventory(w.port, &["bash"]).await, 200);
    let hosts = w.hosts().await;
    assert_eq!(hosts["total"], 1);
    assert_eq!(hosts["items"][0]["id"], json!(id));
    assert_eq!(hosts["items"][0]["hostname"], "db02");
    let i = w.identity(id).await;
    assert_eq!(i["machine_id"], "a".repeat(32));
    assert_eq!((&i["health"], &i["copies"]), (&json!("ok"), &json!([])));
    let history: Vec<(&str, &str)> = i["history"]
        .as_array()
        .expect("history")
        .iter()
        .filter_map(|c| Some((c["field"].as_str()?, c["new_value"].as_str()?)))
        .filter(|(f, _)| *f != "certificate")
        .collect();
    assert_eq!(
        history,
        [
            ("machine_id", &*"a".repeat(32)),
            ("hostname", "db02"),
            ("hostname", "db01")
        ]
    );
    // Without a UUID in the firmware, as on some physical machines.
    let mut bare = Vm::new("metal");
    bare.instance.vm_uuid = None;
    bare.instance.machine_id = "b".repeat(32);
    bare.enroll(&w.h, &w.token).await;
    assert_eq!(bare.inventory(w.port, &["bash"]).await, 200);
    bare.reboot();
    assert_eq!(bare.beat(w.port).await, 200);
    // Renamed while it runs: the agent goes on sending the name it started with
    // next to the boot id, and the new one in the inventory.
    let started_as = bare.clone();
    bare.instance.hostname = Some("metal-2".into());
    let mut r = report(vec![pkg("bash", "1", "1")], '1');
    r.facts.hostname = bare.name();
    r.facts.machine_id = bare.instance.machine_id.clone();
    r.facts.identity = Some(HostIdentity::default());
    let sent = started_as.post(w.port, paths::INVENTORY, &r).await;
    assert_eq!(sent.status(), 200);
    bare.reboot();
    assert_eq!(bare.beat(w.port).await, 200);
    let i = w.identity(bare.id()).await;
    assert_eq!((&i["vm_uuid"], &i["health"]), (&Value::Null, &json!("ok")));
}

/// Scenario 8.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn enrolling_again_keeps_the_host(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut vm = w.enrolled("web").await;
    let first = vm.clone();
    assert_eq!(
        vm.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(true))
    );
    assert_eq!(vm.id(), first.id());
    assert_eq!(
        (first.beat(w.port).await, vm.beat(w.port).await),
        (401, 200)
    );
    assert_eq!(w.identity(vm.id()).await["health"], "unknown");
    // After it was revoked.
    let (s, _) =
        w.h.admin("POST", &format!("/api/v1/hosts/{}/revoke", vm.id()), None)
            .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(vm.beat(w.port).await, 401);
    assert_eq!(
        vm.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(true))
    );
    assert_eq!((vm.id(), vm.beat(w.port).await), (first.id(), 200));
    assert_eq!(w.hosts().await["total"], 1);

    // The certificate alone is not enough: it is no secret.
    let (other, _) = invoker_pki::generate_agent_key_and_csr("x").expect("key");
    let mut thief = vm.clone_as("thief");
    thief.enrolled.as_mut().expect("files").1 = other;
    w.silent(vm.id(), 3600).await;
    assert_eq!(
        thief.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    // Nor is an old certificate with its key, from a backup.
    let mut backup = first.clone();
    assert_eq!(
        backup.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_ne!(backup.id(), vm.id());
}

/// The disk is gone, and a token for that host brings it back.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_administrator_can_recover_a_host(pool: PgPool) {
    let w = World::new(&pool).await;
    let lost = w.enrolled("web").await;
    let uri = format!("/api/v1/hosts/{}/recovery-token", lost.id());
    let (s, t) = w.h.admin("POST", &uri, None).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert_eq!(t["token"]["max_uses"], 1);
    let secret = t["secret"].as_str().expect("secret");
    let mut new = Vm::new("web");
    new.instance.machine_id = "c".repeat(32);
    assert_eq!(new.enroll(&w.h, secret).await, (StatusCode::OK, Some(true)));
    assert_eq!((new.id(), new.beat(w.port).await), (lost.id(), 200));
    assert_eq!(
        Vm::new("web").enroll(&w.h, secret).await.0,
        StatusCode::UNAUTHORIZED,
        "once"
    );
    // The old machine is started again after all: cut off, and not silently.
    assert_eq!(lost.beat(w.port).await, 401);
    assert_eq!(w.identity(new.id()).await["health"], "conflict");
    let (s, _) =
        w.h.admin(
            "POST",
            "/api/v1/hosts/00000000-0000-0000-0000-000000000009/recovery-token",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A server that was moved, and the wrong one of two that got the identity.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_moved_server_goes_on_and_a_person_can_swap(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("web").await;
    let b = a.clone_as("web");
    assert_eq!(b.beat(w.port).await, 409, "the old one was just there");
    w.silent(a.id(), 301).await;
    assert_eq!(b.beat(w.port).await, 200, "and is gone");
    assert_eq!(w.identity(b.id()).await["copies"], json!([]));
    // It was not gone: the first one is the host again.
    assert_eq!(a.beat(w.port).await, 200);
    assert_eq!(b.beat(w.port).await, 409);
    let i = w.identity(a.id()).await;
    let copy = i["copies"][0]["id"].as_str().expect("copy").to_owned();
    let uri = format!("/api/v1/hosts/{}/identity/copies/{copy}/adopt", a.id());
    assert_eq!(
        w.h.admin("POST", &uri, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!((b.beat(w.port).await, a.beat(w.port).await), (200, 409));
    assert_eq!(
        w.h.admin("POST", &uri, None).await.0,
        StatusCode::NOT_FOUND,
        "it is no copy any more"
    );
    // Looked at: quiet until the copy tries again.
    let uri = format!("/api/v1/hosts/{}/identity/review", a.id());
    w.h.admin("POST", &uri, Some(json!({}))).await;
    assert_eq!(w.identity(a.id()).await["copies"][0]["open"], false);
    a.beat(w.port).await;
    assert_eq!(w.identity(a.id()).await["copies"][0]["open"], true);
}

/// The original renews while the clone is off: its certificate is outdated.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_clone_with_a_replaced_certificate_is_shown(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut a = w.enrolled("web").await;
    let b = a.clone_as("clone");
    let before = a.clone();
    let (key, csr_pem) = invoker_pki::generate_agent_key_and_csr("x").expect("csr");
    let r = a
        .post(w.port, paths::RENEW, &RenewRequest { csr_pem })
        .await;
    let new: RenewResponse = r.json().await.expect("renewed");
    let e = a.enrolled.as_mut().expect("files");
    e.0.certificate_pem = new.certificate_pem;
    e.1 = key;
    assert_eq!(a.beat(w.port).await, 200);
    // The machine itself with its old certificate is no conflict.
    assert_eq!(before.beat(w.port).await, 401);
    assert_eq!(w.identity(a.id()).await["copies"], json!([]));
    assert_eq!(b.beat(w.port).await, 401);
    assert_eq!(w.identity(a.id()).await["health"], "conflict");
}

/// Two enrollments and two systems at the same moment.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn enrolling_at_the_same_time_makes_separate_hosts(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut vms: Vec<Vm> = (0..6).map(|i| Vm::new(&format!("web-{i}"))).collect();
    let (h, token) = (&w.h, w.token.as_str());
    let done = futures_util::future::join_all(vms.iter_mut().map(|v| v.enroll(h, token))).await;
    assert!(done.iter().all(|d| *d == (StatusCode::OK, Some(false))));
    let mut ids: Vec<Uuid> = vms.iter().map(Vm::id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 6);
    // Clones of one of them start together while it is off.
    let original = &vms[0];
    original.beat(w.port).await;
    w.silent(original.id(), 3600).await;
    let clones: Vec<Vm> = (0..4)
        .map(|i| original.clone_as(&format!("c{i}")))
        .collect();
    let mut codes = futures_util::future::join_all(clones.iter().map(|c| c.beat(w.port))).await;
    codes.sort_unstable();
    let current: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_instances WHERE agent_id = $1 AND state = 'current'",
    )
    .bind(original.id())
    .fetch_one(&pool)
    .await
    .expect("current");
    assert_eq!(current, 1);
    assert!(codes.iter().all(|c| [200, 409].contains(c)), "{codes:?}");
}

/// Who may see and change it, and that nobody is merged or deleted.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_bad_header_and_a_viewer_are_refused(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("web").await;
    let (e, key) = a.enrolled.as_ref().expect("files");
    let r = client(e, key)
        .post(format!("https://localhost:{}{}", w.port, paths::HEARTBEAT))
        .header(headers::PROTOCOL, "1")
        .header(
            headers::TIMESTAMP,
            time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
        )
        .header(headers::NONCE, nonce())
        .header(headers::INSTANCE, "boot=1;machine=2")
        .json(&heartbeat())
        .send()
        .await
        .expect("sent");
    assert_eq!(r.status(), 422);

    let role: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'security_analyst'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let user = json!({"username": "viewer", "password": ADMIN_PW, "role_ids": [role]});
    let (s, v) = w.h.admin("POST", "/api/v1/users", Some(user)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'viewer'")
        .execute(&pool)
        .await
        .expect("password");
    let (c, t) = login(&w.h.app, "viewer", ADMIN_PW).await;
    let id = a.id();
    for (method, uri, body, want) in [
        ("GET", format!("/api/v1/hosts/{id}/identity"), None, 200),
        (
            "POST",
            format!("/api/v1/hosts/{id}/identity/review"),
            Some(json!({})),
            403,
        ),
        (
            "POST",
            format!("/api/v1/hosts/{id}/identity/copies/{id}/adopt"),
            None,
            403,
        ),
        (
            "POST",
            format!("/api/v1/hosts/{id}/recovery-token"),
            None,
            403,
        ),
    ] {
        let (s, v) = json_req(&w.h.app, method, &uri, body, Some((&c, &t))).await;
        assert_eq!(s.as_u16(), want, "{method} {uri}: {v}");
    }
}

/// Send an inventory like an agent of 0.10 that has the files of `vm`.
async fn old_agent_inventory(w: &World, vm: &Vm, name: &str) -> u16 {
    let (e, key) = vm.enrolled.as_ref().expect("enrolled");
    let mut r = report(vec![pkg("bash", "1", "1")], '1');
    r.facts.hostname = name.into();
    let sent = agent_post(&client(e, key), w.port, paths::INVENTORY, &r, &nonce()).await;
    sent.expect("sent").status().as_u16()
}

/// The clone was faster: it has the only certificate that works.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_machine_without_a_certificate_cannot_be_made_the_host(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("web").await;
    let mut b = a.clone_as("clone");
    w.silent(a.id(), 301).await;
    assert_eq!(b.beat(w.port).await, 200);
    let (key, csr_pem) = invoker_pki::generate_agent_key_and_csr("x").expect("csr");
    let r = b
        .post(w.port, paths::RENEW, &RenewRequest { csr_pem })
        .await;
    let new: RenewResponse = r.json().await.expect("renewed");
    let e = b.enrolled.as_mut().expect("files");
    e.0.certificate_pem = new.certificate_pem;
    e.1 = key;
    assert_eq!((b.beat(w.port).await, a.beat(w.port).await), (200, 401));
    let i = w.identity(a.id()).await;
    assert_eq!(i["copies"][0]["hostname"], "web");
    assert_eq!(i["copies"][0]["adoptable"], false);
    let copy = i["copies"][0]["id"].as_str().expect("copy");
    let uri = format!("/api/v1/hosts/{}/identity/copies/{copy}/adopt", a.id());
    assert_eq!(w.h.admin("POST", &uri, None).await.0, StatusCode::CONFLICT);
    assert_eq!(b.beat(w.port).await, 200, "nobody lost the host");
}

/// Original and clone still run 0.10 and have one name.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_clone_cannot_take_an_old_host_by_enrolling(pool: PgPool) {
    let w = World::new(&pool).await;
    let (_, e, key) = w.h.enroll(&w.token).await;
    let mut vm = Vm::new("web01");
    vm.enrolled = Some((serde_json::from_value(e).expect("enrolled"), key));
    assert_eq!(old_agent_inventory(&w, &vm, "web01").await, 200);
    let mut clone = vm.clone_as("web01");
    assert_eq!(
        clone.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_eq!(
        (vm.beat(w.port).await, clone.beat(w.port).await),
        (200, 200)
    );
    assert_ne!(vm.id(), clone.id());
}

/// The original is upgraded, its clone is not yet.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_old_clone_does_not_rename_the_original(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut a = Vm::new("web");
    a.instance.vm_uuid = None;
    a.enroll(&w.h, &w.token).await;
    assert_eq!(a.beat(w.port).await, 200);
    assert_eq!(old_agent_inventory(&w, &a, "db").await, 200);
    a.reboot();
    assert_eq!(a.beat(w.port).await, 200);
}

/// Who was first is known however often the copy was started.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn many_starts_of_a_copy_do_not_hide_the_original(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut a = Vm::new("web");
    a.instance.vm_uuid = None;
    a.enroll(&w.h, &w.token).await;
    assert_eq!(a.beat(w.port).await, 200);
    let mut b = a.clone_as("web");
    for _ in 0..23 {
        b.reboot();
        assert_eq!(b.beat(w.port).await, 200, "like a reboot");
        assert_eq!((a.beat(w.port).await, b.beat(w.port).await), (200, 409));
    }
    let (rows, audited): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM agent_instances WHERE state = 'refused'), \
           (SELECT count(*) FROM audit_logs WHERE action = 'agents.identity_conflict')",
    )
    .fetch_one(&w.pool)
    .await
    .expect("counts");
    assert!(rows <= 20 && audited <= 5, "{rows} rows, {audited} records");
}

/// Its key leaked, so it was revoked, and another machine is the host now.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_revoked_key_does_not_bring_the_host_back(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut old = w.enrolled("web").await;
    let id = old.id();
    w.h.admin("POST", &format!("/api/v1/hosts/{id}/revoke"), None)
        .await;
    let uri = format!("/api/v1/hosts/{id}/recovery-token");
    let (_, t) = w.h.admin("POST", &uri, None).await;
    let mut new = Vm::new("web");
    let secret = t["secret"].as_str().expect("secret");
    assert_eq!(new.enroll(&w.h, secret).await, (StatusCode::OK, Some(true)));
    // Not before the new machine reported, and not when it is off.
    let mut early = old.clone();
    assert_eq!(
        early.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_eq!(new.beat(w.port).await, 200);
    sqlx::query(
        "UPDATE agents SET last_seen_at = now() + interval '1 second' - interval '1 hour', \
         enrolled_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(id)
    .execute(&w.pool)
    .await
    .expect("off");
    sqlx::query("UPDATE agent_certificates SET revoked_at = revoked_at - interval '2 hours' WHERE agent_id = $1")
        .bind(id)
        .execute(&w.pool)
        .await
        .expect("off");
    assert_eq!(
        old.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_ne!(old.id(), id);
}

/// The answer to an enrollment got lost, so it is done again.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_lost_answer_does_not_cost_the_host(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut vm = w.enrolled("web").await;
    let mut lost = vm.clone();
    assert_eq!(
        lost.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(true))
    );
    assert_eq!(
        vm.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(true))
    );
    assert_eq!((vm.id(), vm.beat(w.port).await), (lost.id(), 200));
}

/// The copy was started again before somebody enrolled it.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_conflict_ends_when_the_copy_is_enrolled(pool: PgPool) {
    let w = World::new(&pool).await;
    let a = w.enrolled("web").await;
    let mut b = a.clone_as("clone");
    for _ in 0..3 {
        assert_eq!(b.beat(w.port).await, 409);
        b.reboot();
    }
    assert_eq!(w.identity(a.id()).await["health"], "conflict");
    assert_eq!(
        b.enroll(&w.h, &w.token).await,
        (StatusCode::OK, Some(false))
    );
    assert_ne!(w.identity(a.id()).await["health"], "conflict");
}

/// A certificate that gives no access must not fill the audit log.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_replaced_certificate_cannot_flood_the_audit_log(pool: PgPool) {
    let w = World::new(&pool).await;
    let mut a = w.enrolled("web").await;
    let mut b = a.clone_as("clone");
    a.enroll(&w.h, &w.token).await;
    assert_eq!(a.beat(w.port).await, 200);
    for _ in 0..12 {
        b.reboot();
        assert_eq!(b.beat(w.port).await, 401);
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'agents.identity_conflict'",
    )
    .fetch_one(&w.pool)
    .await
    .expect("count");
    assert_eq!(n, 5);
    assert_eq!(
        w.identity(a.id()).await["copies"]
            .as_array()
            .map(|c| c.len()),
        Some(5)
    );
}
