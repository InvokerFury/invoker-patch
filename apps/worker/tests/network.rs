//! Network devices: from a device that answers over SNMP to the alert,
//! against a real database.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use async_snmp::agent::{Agent, RunningAgent};
use async_snmp::handler::{
    BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext,
};
use async_snmp::{
    AuthProtocol, AuthoritativeEngine, ListenerSource, Oid, PrivProtocol, SecurityLevel,
    SecurityModel, UsmConfig, UsmUserEntry, Value, VarBind,
};
use invoker_database::repo::network_devices::{self as repo, DeviceInput, NetworkPort};
use invoker_secrets::SecretBox;
use invoker_snmp::{MAX_PORTS, secret_context};
use invoker_worker::alerting::ScanStats;
use invoker_worker::network::{one, scan};
use serde_json::{Value as Json, json};
use sqlx::PgPool;
use uuid::Uuid;

/// What the stand-in device answers.
#[derive(Default)]
struct Mib(RwLock<BTreeMap<Vec<u32>, Value>>);

impl Mib {
    fn set(&self, oid: &str, v: Value) {
        let arcs = format!("1.3.6.1.2.1.{oid}");
        let arcs = arcs.split('.').map(|a| a.parse().expect("arc")).collect();
        self.0.write().expect("mib").insert(arcs, v);
    }
    fn text(&self, oid: &str, v: &str) {
        self.set(oid, Value::OctetString(v.to_owned().into_bytes().into()));
    }
    /// A port that is turned on, with a gigabit.
    fn port(&self, index: u32, name: &str) {
        self.text(&format!("31.1.1.1.1.{index}"), name);
        self.set(&format!("31.1.1.1.15.{index}"), Value::Gauge32(1000));
        self.set(&format!("2.2.1.7.{index}"), Value::Integer(1));
        self.state(index, 1);
        self.count(index, 0, 0, 0);
    }
    fn state(&self, index: u32, state: i32) {
        self.set(&format!("2.2.1.8.{index}"), Value::Integer(state));
    }
    fn count(&self, index: u32, bytes: u64, packets: u64, errors: u32) {
        self.set(&format!("31.1.1.1.6.{index}"), Value::Counter64(bytes));
        self.set(&format!("31.1.1.1.10.{index}"), Value::Counter64(2 * bytes));
        self.set(&format!("31.1.1.1.7.{index}"), Value::Counter64(packets));
        self.set(&format!("31.1.1.1.11.{index}"), Value::Counter64(0));
        self.set(&format!("2.2.1.14.{index}"), Value::Counter32(errors));
    }
    fn uptime(&self, secs: u32) {
        self.set("1.3.0", Value::TimeTicks(secs * 100));
    }
    fn remove_port(&self, index: u32) {
        self.0
            .write()
            .expect("mib")
            .retain(|oid, _| oid.last() != Some(&index));
    }
}

impl MibHandler for Mib {
    fn get<'a>(
        &'a self,
        _: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        let v = self.0.read().expect("mib").get(oid.arcs()).cloned();
        Box::pin(async move { Ok(v.map_or(GetResult::NoSuchObject, GetResult::Value)) })
    }
    fn get_next<'a>(
        &'a self,
        _: &'a RequestContext,
        prefix: &'a Oid,
        after: &'a Oid,
        before: Option<&'a Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        let next = self
            .0
            .read()
            .expect("mib")
            .iter()
            .map(|(oid, v)| (Oid::from(oid.as_slice()), v))
            .find(|(oid, _)| oid > after)
            .filter(|(oid, _)| oid.starts_with(prefix) && before.is_none_or(|b| oid < b))
            .map(|(oid, v)| VarBind::new(oid, v.clone()));
        Box::pin(async move { Ok(next.map_or(GetNextResult::EndOfMibView, GetNextResult::Value)) })
    }
}

/// A switch with two ports. It answers the community `public` and the user
/// `monitor`, and gives nobody the right to write.
async fn switch() -> (Arc<Mib>, RunningAgent, SocketAddr) {
    let mib = Arc::new(Mib::default());
    mib.text("1.1.0", "Example\r\nSwitch OS 1.0");
    mib.text("1.5.0", "core-1");
    mib.text("1.6.0", "Rack 4");
    mib.uptime(10_000);
    mib.port(1, "ge1");
    mib.port(2, "ge2");
    mib.text("31.1.1.1.18.1", "Uplink");
    let engine = AuthoritativeEngine::install(b"example-switch".to_vec(), |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("engine");
    let keys = UsmConfig::new("monitor")
        .auth_priv(
            AuthProtocol::Sha256,
            "auth-password",
            PrivProtocol::Aes128,
            "cipher-password",
        )
        .expect("user")
        .provision_localized_keys(engine.engine_id().to_vec())
        .expect("keys");
    let agent = Agent::builder()
        .authoritative_engine(engine)
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .usm_user(UsmUserEntry::localized("monitor", keys))
        .read_handler(Oid::from([1, 3, 6, 1, 2, 1].as_slice()), mib.clone())
        .vacm(|v| {
            v.group("public", SecurityModel::V2c, "readers")
                .group("monitor", SecurityModel::Usm, "readers")
                .access(
                    "readers",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |a| a.read_view("all"),
                )
                .access(
                    "readers",
                    SecurityModel::Usm,
                    SecurityLevel::AuthPriv,
                    |a| a.read_view("all"),
                )
                .view("all", |v| v.include(Oid::from([1, 3, 6, 1].as_slice())))
        })
        .spawn()
        .await
        .expect("agent");
    let at = agent.bound_addresses()[0].local_addr;
    (mib, agent, at)
}

fn secrets() -> SecretBox {
    SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box")
}

fn access(at: SocketAddr, login: Json) -> Json {
    json!({"host": at.ip().to_string(), "port": at.port(), "login": login})
}

async fn add(pool: &PgPool, secrets: &SecretBox, access: Json, secret: Json) -> Uuid {
    let id = Uuid::new_v4();
    let sealed = secrets
        .seal(&secret_context(id), &secret.to_string())
        .expect("seal");
    let input = DeviceInput {
        name: "Core switch",
        access,
        secret: Some(sealed),
        severity: "high",
        interval_secs: 300,
        enabled: true,
    };
    let mut c = pool.acquire().await.expect("connection");
    repo::insert(&mut c, id, &input, "admin")
        .await
        .expect("add");
    id
}

async fn add_v2c(pool: &PgPool, secrets: &SecretBox, at: SocketAddr) -> Uuid {
    let a = access(at, json!({"version": "v2c"}));
    add(pool, secrets, a, json!({"community": "public"})).await
}

/// Read what is due, `secs` after the last time.
async fn after(pool: &PgPool, secrets: &SecretBox, secs: i32) -> usize {
    sqlx::query(
        "UPDATE snmp_devices SET next_run_at = now(), answered_at = now() - make_interval(secs => $1)",
    )
    .bind(f64::from(secs))
    .execute(pool)
    .await
    .expect("due");
    let due = repo::claim_due(pool, 10).await.expect("claim");
    for d in &due {
        one(pool, secrets, false, d).await;
    }
    due.len()
}

async fn device(pool: &PgPool) -> repo::NetworkDevice {
    repo::list(pool).await.expect("list").remove(0)
}

async fn port(pool: &PgPool, device: Uuid, name: &str) -> Option<NetworkPort> {
    let all = repo::ports(pool, device).await.expect("ports");
    all.into_iter().find(|p| p.name == name)
}

async fn watch(pool: &PgPool, device: Uuid, name: &str) {
    let id = port(pool, device, name).await.expect("port").id;
    let mut c = pool.acquire().await.expect("connection");
    let changed = repo::watch(&mut c, device, &[id], true).await;
    assert_eq!(changed.expect("watch"), [name]);
}

/// Raised and ended.
async fn alerts(pool: &PgPool) -> (usize, usize) {
    let mut s = ScanStats::default();
    scan(pool, &mut s).await.expect("scan");
    (s.raised, s.resolved)
}

async fn open(pool: &PgPool) -> Vec<(String, String)> {
    sqlx::query_as("SELECT kind, title FROM alert_events WHERE state <> 'resolved' AND recovery_of IS NULL ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("alerts")
}

async fn wait_secs(pool: &PgPool) -> i32 {
    sqlx::query_scalar(
        "SELECT round(extract(epoch FROM next_run_at - now()))::int FROM snmp_devices",
    )
    .fetch_one(pool)
    .await
    .expect("wait")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn ports_and_their_traffic_are_read(pool: PgPool) {
    let (mib, _agent, at) = switch().await;
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    assert_eq!(after(&pool, &s, 0).await, 1);
    let d = device(&pool).await;
    assert_eq!(d.state.as_deref(), Some("ok"), "{:?}", d.detail);
    assert_eq!(d.sys_name.as_deref(), Some("core-1"));
    assert_eq!(d.description.as_deref(), Some("Example  Switch OS 1.0"));
    assert_eq!((d.ports, d.ports_up, d.uptime_secs), (2, 2, Some(10_000)));
    let p = port(&pool, id, "ge1").await.expect("port");
    assert_eq!(p.alias.as_deref(), Some("Uplink"));
    assert_eq!(p.in_bps, None, "one reading is no rate");

    // 300 seconds by the clock of the device, whatever ours says.
    mib.uptime(10_300);
    mib.count(1, 30_000_000, 30_000, 0);
    after(&pool, &s, 310).await;
    let p = port(&pool, id, "ge1").await.expect("port");
    assert_eq!((p.in_bps, p.out_bps), (Some(800_000), Some(1_600_000)));
    assert_eq!(p.error_percent, Some(0.0));
    for (days, minutes, step) in [(1, 10, 10), (7, 60, 60), (30, 60, 360)] {
        let t = repo::traffic(&pool, id, p.id, days, minutes, step)
            .await
            .expect("traffic");
        assert_eq!(t.len(), 1);
        assert!((t[0].in_bps - 800_000.0).abs() < 1.0, "{t:?}");
        assert_eq!(t[0].out_max_bps, 1_600_000);
    }

    // It started again: smaller counters are no traffic.
    mib.uptime(20);
    mib.count(1, 1_000, 10, 0);
    after(&pool, &s, 300).await;
    assert_eq!(port(&pool, id, "ge1").await.expect("port").in_bps, None);
    // After a long gap a mean would say little.
    mib.uptime(100_020);
    mib.count(1, 2_000_000, 2_000, 0);
    after(&pool, &s, 100_000).await;
    assert_eq!(port(&pool, id, "ge1").await.expect("port").in_bps, None);
    let rows: i64 = sqlx::query_scalar(
        "SELECT sum(secs)::bigint FROM snmp_traffic WHERE minutes = 10 AND port_id = $1",
    )
    .bind(p.id)
    .fetch_one(&pool)
    .await
    .expect("rows");
    assert_eq!(rows, 300);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_version_3_login_is_encrypted_and_must_be_right(pool: PgPool) {
    let (_mib, _agent, at) = switch().await;
    let s = secrets();
    let login = json!({"version": "v3", "user": "monitor", "digest": "sha256", "cipher": "aes128"});
    let secret = json!({"password": "auth-password", "cipher_password": "cipher-password"});
    let id = add(&pool, &s, access(at, login), secret).await;
    after(&pool, &s, 0).await;
    let d = device(&pool).await;
    assert_eq!(d.state.as_deref(), Some("ok"), "{:?}", d.detail);
    assert_eq!(d.ports, 2);

    let wrong = json!({"password": "auth-passwort", "cipher_password": "cipher-password"});
    let sealed = s
        .seal(&secret_context(id), &wrong.to_string())
        .expect("seal");
    sqlx::query("UPDATE snmp_devices SET secret = $1")
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("secret");
    after(&pool, &s, 300).await;
    let d = device(&pool).await;
    assert_eq!(d.state.as_deref(), Some("failing"));
    assert!(!format!("{d:?}").contains("passwort"), "{d:?}");

    // Another master key: that is no fault of the device.
    after(&pool, &secrets(), 300).await;
    assert_eq!(device(&pool).await.state.as_deref(), Some("unknown"));
    assert_eq!(alerts(&pool).await, (0, 0));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn only_watched_ports_raise_an_alert(pool: PgPool) {
    let (mib, _agent, at) = switch().await;
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    after(&pool, &s, 0).await;
    mib.state(1, 2);
    mib.state(2, 2);
    for _ in 0..2 {
        after(&pool, &s, 300).await;
    }
    assert_eq!(alerts(&pool).await, (0, 0), "nobody asked");
    assert!(wait_secs(&pool).await > 250);
    mib.state(1, 1);
    after(&pool, &s, 300).await;

    watch(&pool, id, "ge1").await;
    mib.state(1, 7);
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 0), "one reading can be chance");
    assert!(
        (55..=60).contains(&wait_secs(&pool).await),
        "read again soon"
    );
    after(&pool, &s, 60).await;
    assert_eq!(alerts(&pool).await, (1, 0));
    assert_eq!(alerts(&pool).await, (0, 0), "only one");
    assert_eq!(
        open(&pool).await,
        [(
            "network.port_down".to_owned(),
            "Core switch, port ge1: down".to_owned()
        )]
    );
    // Another login says nothing about the port.
    let sealed = s.seal(&secret_context(id), r#"{"community":"public"}"#);
    let input = DeviceInput {
        name: "Core switch",
        access: access(at, json!({"version": "v2c"})),
        secret: Some(sealed.expect("seal")),
        severity: "high",
        interval_secs: 300,
        enabled: true,
    };
    let mut c = pool.acquire().await.expect("connection");
    repo::update(&mut c, id, &input, "admin")
        .await
        .expect("update");
    assert_eq!(alerts(&pool).await, (0, 0));
    for _ in 0..2 {
        after(&pool, &s, 300).await;
        assert_eq!(alerts(&pool).await, (0, 0));
    }
    // Turned off by its administrator, that is how it should be.
    mib.set("2.2.1.7.1", Value::Integer(2));
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 1));

    // Pulled out: the device no longer lists it.
    mib.port(1, "ge1");
    after(&pool, &s, 300).await;
    mib.remove_port(1);
    mib.remove_port(2);
    mib.port(3, "ge3");
    for _ in 0..2 {
        after(&pool, &s, 300).await;
    }
    assert_eq!(port(&pool, id, "ge1").await.expect("port").state, "absent");
    assert_eq!(alerts(&pool).await, (1, 0));
    // Forgotten after a week, but not while somebody watches it.
    sqlx::query("UPDATE snmp_ports SET seen_at = now() - interval '8 days'")
        .execute(&pool)
        .await
        .expect("old");
    after(&pool, &s, 300).await;
    assert!(port(&pool, id, "ge1").await.is_some());
    assert!(port(&pool, id, "ge2").await.is_none());
    // Back with another number, as after a restart.
    mib.port(9, "ge1");
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 1));
    let p = port(&pool, id, "ge1").await.expect("port");
    assert!(p.watched && p.if_index == 9, "{p:?}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn errors_on_a_port_raise_an_alert(pool: PgPool) {
    let (mib, _agent, at) = switch().await;
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    after(&pool, &s, 0).await;
    watch(&pool, id, "ge2").await;
    for n in 1..=2 {
        assert_eq!(alerts(&pool).await, (0, 0));
        mib.uptime(10_000 + n * 300);
        mib.count(2, u64::from(n) * 1_000_000, u64::from(n) * 9_800, n * 200);
        after(&pool, &s, 300).await;
    }
    assert_eq!(alerts(&pool).await, (1, 0));
    assert_eq!(open(&pool).await[0].0, "network.port_errors");
    let p = port(&pool, id, "ge2").await.expect("port");
    assert_eq!(p.error_percent, Some(2.0));
    assert_eq!(p.problem.as_deref(), Some("errors"));
    // Down is not better: the alert goes on, and a second one comes.
    mib.uptime(10_900);
    mib.state(2, 2);
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 0));
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (1, 0));
    mib.state(2, 1);
    mib.uptime(11_500);
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 2), "up, without new errors");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_silent_device_raises_one_alert_and_keeps_those_of_its_ports(pool: PgPool) {
    let (mib, _agent, at) = switch().await;
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    after(&pool, &s, 0).await;
    watch(&pool, id, "ge1").await;
    mib.state(1, 2);
    for _ in 0..2 {
        after(&pool, &s, 300).await;
    }
    assert_eq!(alerts(&pool).await, (1, 0));

    let host = |h: &'static str| {
        sqlx::query("UPDATE snmp_devices SET access = jsonb_set(access, '{host}', to_jsonb($1))")
            .bind(h)
            .execute(&pool)
    };
    host("switch.invalid").await.expect("host");
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 0), "one failure can be chance");
    assert!((55..=60).contains(&wait_secs(&pool).await));
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (1, 0));
    assert_eq!(open(&pool).await.len(), 2, "the port is still down");
    host("127.0.0.1").await.expect("host");
    after(&pool, &s, 300).await;
    assert_eq!(alerts(&pool).await, (0, 1));

    // Deleted, all of it ends.
    let mut c = pool.acquire().await.expect("connection");
    repo::delete(&mut c, id).await.expect("delete");
    assert_eq!(alerts(&pool).await, (0, 1));
    assert!(open(&pool).await.is_empty());
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_device_cannot_fill_the_database(pool: PgPool) {
    let (mib, _agent, at) = switch().await;
    let n = u32::try_from(MAX_PORTS).expect("ports");
    for i in 1..=n + 5 {
        // The same name for all, as long as SNMP allows.
        mib.port(i, &"xy\u{202e}".repeat(50));
    }
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    after(&pool, &s, 0).await;
    let d = device(&pool).await;
    assert_eq!(d.state.as_deref(), Some("ok"), "{:?}", d.detail);
    assert!(d.more_ports);
    let ports = repo::ports(&pool, id).await.expect("ports");
    assert_eq!(ports.len(), MAX_PORTS);
    assert!(ports.iter().all(|p| p.name.chars().count() <= 110));
    assert!(ports.iter().all(|p| !p.name.contains('\u{202e}')));
    // One of those that are read goes missing, although others are out of sight.
    mib.remove_port(7);
    after(&pool, &s, 300).await;
    let ports = repo::ports(&pool, id).await.expect("ports");
    let gone: Vec<i64> = ports
        .iter()
        .filter(|p| p.state == "absent")
        .map(|p| p.if_index)
        .collect();
    assert_eq!(gone, [7]);
}

/// Names that collide, 64 bit counters only for some ports, and a table that
/// is still empty after a restart.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn odd_devices_are_read_as_well(pool: PgPool) {
    let (mib, _agent, at) = switch().await;
    mib.port(1, "x (3)");
    mib.port(2, "x");
    mib.port(3, "x");
    let slow = |bytes: u32| {
        mib.text("2.2.1.2.4", "old");
        mib.set("2.2.1.5.4", Value::Gauge32(10_000_000));
        mib.set("2.2.1.7.4", Value::Integer(1));
        mib.state(4, 1);
        for column in [10, 16, 11, 17] {
            mib.set(&format!("2.2.1.{column}.4"), Value::Counter32(bytes));
        }
    };
    slow(u32::MAX - 999);
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    after(&pool, &s, 0).await;
    for name in ["x (3)", "x", "x (3) (3)", "old"] {
        assert!(port(&pool, id, name).await.is_some(), "{name}");
    }
    slow(149_000);
    mib.uptime(10_300);
    after(&pool, &s, 300).await;
    let p = port(&pool, id, "old").await.expect("port");
    assert_eq!((p.speed_mbps, p.in_bps), (Some(10), Some(4_000)));

    watch(&pool, id, "x").await;
    for i in 1..=4 {
        mib.remove_port(i);
    }
    for _ in 0..2 {
        after(&pool, &s, 300).await;
    }
    assert_eq!(port(&pool, id, "x").await.expect("port").state, "up");
    assert_eq!(alerts(&pool).await, (0, 0));
}

/// Another customer cannot look into the network of the server, and a
/// reading that was overtaken by a change is dropped.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn customers_and_changes_are_kept_apart(pool: PgPool) {
    let (_mib, _agent, at) = switch().await;
    let s = secrets();
    let id = add_v2c(&pool, &s, at).await;
    let old = repo::claim_due(&pool, 10).await.expect("claim").remove(0);
    assert!(repo::claim_due(&pool, 10).await.expect("claim").is_empty());
    let input = DeviceInput {
        name: "Renamed",
        access: old.access.0.clone(),
        secret: None,
        severity: "low",
        interval_secs: 60,
        enabled: true,
    };
    let mut c = pool.acquire().await.expect("connection");
    repo::update(&mut c, id, &input, "admin")
        .await
        .expect("update");
    one(&pool, &s, false, &old).await;
    let d = device(&pool).await;
    assert_eq!((d.state, d.ports), (None, 0));

    let tenant: Uuid =
        sqlx::query_scalar("INSERT INTO tenants (name) VALUES ('Other') RETURNING id")
            .fetch_one(&pool)
            .await
            .expect("tenant");
    sqlx::query("UPDATE snmp_devices SET tenant_id = $1")
        .bind(tenant)
        .execute(&pool)
        .await
        .expect("move");
    for _ in 0..2 {
        assert_eq!(after(&pool, &s, 300).await, 1);
    }
    let d = device(&pool).await;
    assert!(
        d.detail
            .as_deref()
            .is_some_and(|d| d.contains("private network")),
        "{d:?}"
    );
    assert_eq!(alerts(&pool).await, (1, 0));
    let of: Uuid = sqlx::query_scalar("SELECT tenant_id FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("alert");
    assert_eq!(of, tenant);
}
