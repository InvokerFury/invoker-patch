//! Resource metrics: from the agent channel to the dashboard API.

mod common;

use axum::http::StatusCode;
use common::{Harness, agent_post, client, nonce};
use invoker_agent_protocol::telemetry::{
    ContainerUse, CpuUsage, DiskRate, FilesystemUsage, InterfaceRate, MemoryUsage, MetricSample,
    MetricsAck, MetricsReport, SystemUsage,
};
use invoker_agent_protocol::{EnrollResponse, paths};
use invoker_database::repo::{container_metrics, device_metrics, metrics};
use serde_json::{Value, json};
use sqlx::PgPool;

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// `cpu` percent used, half of the memory and a filesystem at `disk` percent.
fn sample(at: i64, cpu: f32, disk: u64) -> MetricSample {
    MetricSample {
        at,
        period_secs: 60,
        cpu: CpuUsage {
            used: cpu,
            cores: vec![cpu, cpu],
            ..Default::default()
        },
        load_average: [1.5, 1.0, 0.5],
        memory: MemoryUsage {
            total_bytes: 1000,
            available_bytes: 500,
            ..Default::default()
        },
        disks: vec![DiskRate {
            name: "sda".into(),
            read_bytes: 100,
            written_bytes: 200,
            busy: 5.0,
            ..Default::default()
        }],
        filesystems: vec![FilesystemUsage {
            mount_point: "/var".into(),
            filesystem: "xfs".into(),
            total_bytes: 100,
            used_bytes: disk,
            available_bytes: 100 - disk,
            ..Default::default()
        }],
        interfaces: vec![InterfaceRate {
            name: "eth0".into(),
            up: true,
            physical: true,
            rx_bytes: 10,
            tx_bytes: 20,
            ..Default::default()
        }],
        system: Some(SystemUsage {
            tasks: 300,
            tasks_max: 1000,
            open_files: 2000,
            open_files_max: u64::MAX,
            context_switches: 500.0,
            boot_id: "aa".into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn host(pool: &PgPool, name: &str) -> uuid::Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5($1), $1, '0.1.0') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("host")
}

async fn enrolled(h: &Harness) -> (EnrollResponse, reqwest::Client, u16) {
    let t = h.new_token(1).await;
    let (s, v, key) = h.enroll(t["secret"].as_str().expect("token")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let e: EnrollResponse = serde_json::from_value(v).expect("enrolled");
    let c = client(&e, &key);
    (e, c, h.start_listener().await)
}

async fn ok(h: &Harness, uri: &str) -> Value {
    let (s, v) = h.admin("GET", uri, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn samples_of_an_agent_reach_the_dashboard(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (e, c, port) = enrolled(&h).await;
    assert_eq!(e.config.metrics_interval_secs, 60, "on by default");
    let host = format!("/api/v1/hosts/{}/metrics", e.agent_id);
    let empty = ok(&h, &host).await;
    assert_eq!(empty["level"], "none");
    assert_eq!(empty["sample"], Value::Null);
    assert_eq!(empty["points"], json!([]));
    assert_eq!(ok(&h, "/api/v1/aiops/overview").await["none"], 1);
    let row = &ok(&h, "/api/v1/aiops/hosts").await["items"][0];
    for field in [
        "cpu",
        "load1",
        "load5",
        "cores",
        "memory",
        "memory_total_bytes",
        "disk",
        "booted_at",
    ] {
        assert_eq!(row[field], Value::Null, "{field} is unknown, not a number");
    }

    let t = now();
    let send = async |samples: Vec<MetricSample>| {
        agent_post(
            &c,
            port,
            paths::METRICS,
            &MetricsReport { samples },
            &nonce(),
        )
        .await
        .expect("send")
    };
    let report = vec![
        sample(t - 120, 20.0, 50),
        sample(t - 60, 40.0, 50),
        sample(t, 60.0, 95),
        // Too old, and too far in the future.
        sample(t - 2 * 86_400, 1.0, 1),
        sample(t + 3600, 1.0, 1),
        sample(i64::MIN, 1.0, 1),
    ];
    let ack: MetricsAck = send(report.clone()).await.json().await.expect("ack");
    assert_eq!((ack.stored, ack.skipped), (3, 3));
    // The answer was lost and the agent sends the report again.
    let ack: MetricsAck = send(report).await.json().await.expect("ack");
    assert_eq!((ack.stored, ack.skipped), (0, 6));

    let m = ok(&h, &format!("{host}?range=1h")).await;
    assert_eq!(m["level"], "critical", "a full filesystem");
    assert_eq!(m["sample"]["filesystems"][0]["mount_point"], "/var");
    let points = m["points"].as_array().expect("points");
    let total: f64 = points.iter().map(|p| p["cpu"].as_f64().expect("cpu")).sum();
    assert_eq!((points.len(), total), (3, 120.0));
    assert_eq!(points[0]["memory"], 50.0);
    assert_eq!(points[0]["swap"], Value::Null, "no swap is not 0 %");
    assert_eq!(points[0]["disk_write"], 200.0);
    assert_eq!(points[0]["tasks"], 300.0);
    assert_eq!(points[0]["open_files"], 2000.0);
    let clock = m["clock_offset"].as_i64().expect("clock");
    assert!(clock.abs() <= 2, "{clock}");

    // Beyond a day the hourly figures answer; sent twice, counted once.
    let samples: i64 = sqlx::query_scalar("SELECT sum(samples) FROM host_metrics_hourly")
        .fetch_one(&pool)
        .await
        .expect("samples");
    assert_eq!(samples, 3);
    let week = ok(&h, &format!("{host}?range=7d")).await;
    let peak = week["points"]
        .as_array()
        .expect("points")
        .iter()
        .filter_map(|p| p["cpu_max"].as_f64())
        .fold(0.0, f64::max);
    assert_eq!(peak, 60.0);
    let last = week["points"].as_array().and_then(|p| p.last());
    assert_eq!(last.expect("point")["context_switches"], 500.0);

    let o = ok(&h, "/api/v1/aiops/overview").await;
    assert_eq!(
        (&o["critical"], &o["critical_disk"], &o["critical_cpu"]),
        (&json!(1), &json!(1), &json!(0))
    );
    assert_eq!(o["cpu"], 40.0, "mean of 15 minutes, not the last peak");
    let list = ok(&h, "/api/v1/aiops/hosts?level=critical&sort=cpu").await;
    assert_eq!(list["total"], 1);
    let row = &list["items"][0];
    assert_eq!((&row["disk"], &row["cores"]), (&json!(95.0), &json!(2)));
    assert!(row["booted_at"].is_i64() && row["load5"].is_f64(), "{row}");
    assert_eq!(ok(&h, "/api/v1/aiops/hosts?level=ok").await["total"], 0);
    let trend = ok(&h, "/api/v1/aiops/metrics?range=24h").await;
    assert_eq!(trend[0]["hosts"], 1);
    for (field, value) in [
        ("load1", &points[0]["load1"]),
        ("disk_write", &json!(200.0)),
        ("net_rx", &points[0]["net_rx"]),
    ] {
        assert_eq!(&trend[0][field], value, "{field}");
    }

    // An older sample arriving late does not become the newest one. It is of
    // an agent that knows less, which is no zero.
    send(vec![MetricSample {
        system: None,
        ..sample(t - 1800, 99.0, 10)
    }])
    .await;
    let m = ok(&h, &format!("{host}?range=1h")).await;
    assert_eq!(m["points"][0]["tasks"], Value::Null);
    assert_eq!(ok(&h, &host).await["sample"]["cpu"]["used"], 60.0);

    // Nothing says "ok" once the host is silent.
    sqlx::query("UPDATE host_metrics_latest SET sampled_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .expect("age");
    assert_eq!(ok(&h, &host).await["level"], "stale");
    let o = ok(&h, "/api/v1/aiops/overview").await;
    assert_eq!((&o["stale"], &o["cpu"]), (&json!(1), &Value::Null));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn bad_reports_and_questions_are_refused(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (e, c, port) = enrolled(&h).await;
    let mut bad = sample(now(), 50.0, 50);
    bad.cpu.used = 250.0;
    let many = vec![sample(now(), 1.0, 1); 121];
    for samples in [vec![bad], many] {
        let r = agent_post(
            &c,
            port,
            paths::METRICS,
            &MetricsReport { samples },
            &nonce(),
        )
        .await
        .expect("send");
        assert_eq!(r.status().as_u16(), 422);
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM host_metrics")
        .fetch_one(&pool)
        .await
        .expect("rows");
    assert_eq!(rows, 0);

    let host = format!("/api/v1/hosts/{}/metrics", e.agent_id);
    for uri in [
        format!("{host}?range=2h"),
        format!("/api/v1/hosts/{}/filesystems/history?days=0", e.agent_id),
        "/api/v1/alerts/history?days=91".into(),
        "/api/v1/aiops/metrics?range=x".into(),
        "/api/v1/aiops/hosts?level=bad".into(),
        "/api/v1/aiops/hosts?sort=hostname;drop".into(),
    ] {
        let (s, v) = h.admin("GET", &uri, None).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{uri}: {v}");
    }
    let unknown = format!("/api/v1/hosts/{}/metrics", uuid::Uuid::new_v4());
    assert_eq!(
        h.admin("GET", &unknown, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn metrics_can_be_turned_off(pool: PgPool) {
    let h = Harness::new_with(&pool, |c| c.agent.metrics_interval_secs = 0).await;
    let (e, c, port) = enrolled(&h).await;
    assert_eq!(e.config.metrics_interval_secs, 0);
    let samples = vec![sample(now(), 50.0, 50)];
    let ack: MetricsAck = agent_post(
        &c,
        port,
        paths::METRICS,
        &MetricsReport { samples },
        &nonce(),
    )
    .await
    .expect("send")
    .json()
    .await
    .expect("ack");
    assert_eq!((ack.stored, ack.skipped), (0, 1));
}

/// Old days go as whole tables, and there is always room for tomorrow.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn partitions_come_and_go(pool: PgPool) {
    let days = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_inherits WHERE inhparent = 'host_metrics'::regclass",
        )
        .fetch_one(&pool)
        .await
        .expect("partitions")
    };
    assert_eq!(days().await, 5, "yesterday until three days ahead");
    metrics::create_partitions(&pool).await.expect("again");
    assert_eq!(days().await, 5);
    sqlx::query(
        "CREATE TABLE host_metrics_20200101 PARTITION OF host_metrics \
         FOR VALUES FROM ('2020-01-01 00:00:00+00') TO ('2020-01-02 00:00:00+00')",
    )
    .execute(&pool)
    .await
    .expect("old day");
    assert_eq!(metrics::drop_older_than(&pool, 14).await.expect("drop"), 1);
    assert_eq!(metrics::drop_older_than(&pool, 14).await.expect("drop"), 0);
    assert_eq!(days().await, 5);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn disks_and_problems_have_a_history(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let id = host(&pool, "db-01").await;
    let other = host(&pool, "web-01").await;
    // Five filesystems; one of them is no longer mounted.
    sqlx::query(
        "INSERT INTO host_filesystem_daily (agent_id, mount_point, day, sampled_at, used_bytes, available_bytes) \
         SELECT $1, m.mount, (now() AT TIME ZONE 'UTC')::date - d, now(), m.used - d, 100 - m.used + d \
         FROM (VALUES ('/', 50), ('/a', 90), ('/b', 70), ('/c', 10), ('/gone', 99)) m(mount, used), \
           generate_series(0, 40) d WHERE m.mount <> '/gone' OR d > 5",
    )
    .bind(id)
    .execute(&pool)
    .await
    .expect("days");
    let days = ok(&h, &format!("/api/v1/hosts/{id}/filesystems/history")).await;
    let rows = days.as_array().expect("rows");
    let mut mounts: Vec<_> = rows.iter().map(|r| r["mount_point"].as_str()).collect();
    mounts.dedup();
    assert_eq!(mounts, [Some("/a"), Some("/b"), Some("/")]);
    assert_eq!(rows.len(), 90, "30 days of three filesystems");
    assert_eq!(rows[29]["used_bytes"], 90, "the last day comes last");

    sqlx::query(
        "INSERT INTO alert_events (kind, severity, dedup_key, title, summary, agent_id, state, created_at, resolved_at) \
         VALUES ('host.offline', 'high', 'a', 'over', '', $1, 'resolved', now() - interval '3 days', now() - interval '2 days'), \
           ('host.cpu_high', 'medium', 'b', 'lasts', '', $2, 'open', now(), NULL), \
           ('host.cpu_high', 'medium', 'c', 'too old', '', $1, 'resolved', now() - interval '31 days', now()), \
           ('vulnerability.kev', 'critical', 'd', 'no monitoring', '', $1, 'open', now(), NULL)",
    )
    .bind(id)
    .bind(other)
    .execute(&pool)
    .await
    .expect("alerts");
    // The news that a problem is over is no problem itself.
    sqlx::query(
        "INSERT INTO alert_events (kind, severity, dedup_key, title, summary, state, recovery_of) \
         SELECT kind, 'info', 'a', 'recovered', '', 'resolved', id FROM alert_events WHERE title = 'over'",
    )
    .execute(&pool)
    .await
    .expect("recovery");
    let all = ok(&h, "/api/v1/alerts/history").await;
    let d = all["days"].as_array().expect("days");
    assert_eq!((d.len(), &all["total"]), (30, &json!(2)));
    assert_eq!((&d[29]["severe"], &d[29]["other"]), (&json!(0), &json!(1)));
    assert_eq!((&d[26]["severe"], &d[26]["other"]), (&json!(1), &json!(0)));
    assert_eq!(all["problems"][0]["title"], "lasts");
    assert_eq!(all["problems"][0]["resolved_at"], Value::Null);
    assert!(all["problems"][0]["details"].is_object());
    let one = ok(&h, &format!("/api/v1/alerts/history?agent_id={id}")).await;
    assert_eq!(one["total"], 1);
    assert_eq!(one["problems"][0]["title"], "over");

    // The list behind the dashboard.
    let list = ok(
        &h,
        "/api/v1/alerts?state=unresolved&category=monitoring&worst_first=true",
    )
    .await;
    assert_eq!(
        (&list["total"], &list["items"][0]["title"]),
        (&json!(1), &json!("lasts"))
    );
    let list = ok(&h, "/api/v1/alerts?state=unresolved&worst_first=true").await;
    assert_eq!(list["items"][0]["title"], "no monitoring");
}

/// A container is followed by name, each sample counts once, and the newest
/// figures stand next to the container.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn containers_have_figures_and_a_history(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let id = host(&pool, "app-01").await;
    sqlx::query(
        "INSERT INTO host_containers (agent_id, container_id, name, image, image_id, state) VALUES \
         ($1, 'new', 'web', 'web:2', 'i', 'running'), ($1, 'db', 'db', 'db:1', 'i', 'running'), \
         ($1, 'off', 'off', 'off:1', 'i', 'exited')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .expect("containers");
    let at = now();
    let with = |ago: i64, web: &str, cpu: f32, memory_bytes: u64| {
        let mut s = sample(at - ago, 10.0, 50);
        let limit = (web == "new").then_some(1000);
        s.containers = [
            (web, "web", cpu, memory_bytes, limit),
            ("db", "db", 1.0, 900, None),
        ]
        .map(
            |(id, name, cpu, memory_bytes, memory_limit_bytes)| ContainerUse {
                id: id.into(),
                name: name.into(),
                cpu,
                memory_bytes,
                memory_limit_bytes,
            },
        )
        .into();
        s
    };
    let samples = [
        with(120, "old", 10.0, 100),
        with(60, "new", 20.0, 200),
        with(0, "new", 60.0, 600),
    ];
    let mut c = pool.acquire().await.expect("connection");
    metrics::store(&mut c, id, &samples[..2])
        .await
        .expect("store");
    // The answer got lost, and the agent sends them again with a new one.
    let ack = metrics::store(&mut c, id, &samples).await.expect("store");
    assert_eq!((ack.stored, ack.skipped), (1, 2));

    for range in ["1h", "7d"] {
        let url = format!("/api/v1/hosts/{id}/containers/history?name=web&range={range}");
        let web = ok(&h, &url).await;
        let points = web["points"].as_array().expect("points");
        let max = |k: &str| {
            points
                .iter()
                .filter_map(|p| p[k].as_f64())
                .fold(0.0, f64::max)
        };
        assert_eq!(
            (max("cpu_max"), max("memory_max")),
            (60.0, 600.0),
            "{range}"
        );
        let total: (i64, f64) = sqlx::query_as(if range == "1h" {
            "SELECT sum(samples), sum(cpu_sum) FROM container_metrics WHERE name = 'web'"
        } else {
            "SELECT sum(samples), sum(cpu_sum) FROM container_metrics_hourly WHERE name = 'web'"
        })
        .fetch_one(&pool)
        .await
        .expect("total");
        assert_eq!(total, (3, 90.0), "{range}: each sample once");
    }
    let none = ok(
        &h,
        &format!("/api/v1/hosts/{id}/containers/history?name=nobody"),
    )
    .await;
    assert_eq!(none["points"], json!([]));

    let order = async |sort: &str| -> Vec<String> {
        let page = ok(&h, &format!("/api/v1/containers?sort={sort}")).await;
        assert_eq!(page["total"], 3);
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|c| c["name"].as_str().expect("name").to_owned())
            .collect()
    };
    assert_eq!(order("cpu").await, ["web", "db", "off"]);
    assert_eq!(order("memory").await, ["db", "web", "off"]);
    let docker = ok(&h, &format!("/api/v1/hosts/{id}/docker")).await;
    let web = |d: &Value| {
        let list = d["containers"].as_array().expect("containers").clone();
        list.into_iter().find(|c| c["name"] == "web").expect("web")
    };
    assert_eq!(web(&docker)["cpu"], 60.0);
    assert_eq!(web(&docker)["memory_bytes"], 600);
    assert_eq!(web(&docker)["memory_limit_bytes"], 1000);
    // Their names belong to the inventory, not to the metrics of the host.
    let host = ok(&h, &format!("/api/v1/hosts/{id}/metrics")).await;
    assert_eq!(host["sample"].get("containers"), None);
    // A host that stopped reporting has no figures of now.
    sqlx::query("UPDATE host_metrics_latest SET sampled_at = now() - interval '1 day'")
        .execute(&pool)
        .await
        .expect("old");
    let docker = ok(&h, &format!("/api/v1/hosts/{id}/docker")).await;
    assert_eq!(web(&docker)["cpu"], Value::Null);

    container_metrics::create_partitions(&pool)
        .await
        .expect("again");
    assert_eq!(
        container_metrics::drop_older_than(&pool, 14)
            .await
            .expect("drop"),
        0
    );
    sqlx::query("UPDATE container_metrics_hourly SET at = at - interval '400 days'")
        .execute(&pool)
        .await
        .expect("age");
    let purged = container_metrics::purge_hourly_older_than(&pool, 365).await;
    assert!(purged.expect("purge") > 0);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn each_device_has_a_history(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let id = host(&pool, "db-01").await;
    let at = now();
    let with = |ago: i64, disk: u64, busy: f32, latency: Option<f32>| {
        let mut s = sample(at - ago, 10.0, disk);
        (s.disks[0].busy, s.disks[0].latency_ms) = (busy, latency);
        s.interfaces[0].errors = 1.5;
        s.interfaces.push(InterfaceRate {
            name: "eth1".into(),
            rx_bytes: u64::MAX,
            speed_mbps: Some(10),
            ..Default::default()
        });
        // The database cannot index such a name. The rest still counts.
        s.filesystems.push(FilesystemUsage {
            mount_point: format!("/{}", "x".repeat(4000)),
            ..s.filesystems[0].clone()
        });
        s
    };
    let samples = [
        with(120, 50, 10.0, None),
        with(60, 60, 20.0, Some(4.0)),
        with(0, 70, 60.0, None),
    ];
    let mut c = pool.acquire().await.expect("connection");
    metrics::store(&mut c, id, &samples[..2])
        .await
        .expect("store");
    let ack = metrics::store(&mut c, id, &samples).await.expect("store");
    assert_eq!((ack.stored, ack.skipped), (1, 2));

    let get = async |kind: &str, name: &str, range: &str| -> Vec<Value> {
        let url =
            format!("/api/v1/hosts/{id}/devices/history?kind={kind}&name={name}&range={range}");
        ok(&h, &url).await["points"]
            .as_array()
            .expect("points")
            .clone()
    };
    let max = |points: &[Value], k: &str| {
        let values: Vec<f64> = points.iter().filter_map(|p| p[k].as_f64()).collect();
        values.into_iter().reduce(f64::max)
    };
    for range in ["1h", "7d"] {
        let var = get("filesystem", "%2Fvar", range).await;
        assert_eq!(max(&var, "used_max"), Some(70.0), "{range}");
        assert_eq!(max(&var, "detail"), None, "no fixed number of inodes");
        let sda = get("disk", "sda", range).await;
        assert_eq!(max(&sda, "used_max"), Some(60.0));
        assert_eq!(max(&sda, "inbound"), Some(100.0));
        assert_eq!(max(&sda, "outbound"), Some(200.0));
        // Only the samples with a request count.
        assert_eq!(max(&sda, "detail"), Some(4.0));
        let eth0 = get("interface", "eth0", range).await;
        assert_eq!(max(&eth0, "inbound"), Some(10.0));
        assert_eq!(max(&eth0, "used"), None, "speed not known");
        assert_eq!(max(&eth0, "detail"), Some(1.5));
        let eth1 = get("interface", "eth1", range).await;
        assert_eq!(max(&eth1, "used"), Some(100.0), "never more than all");
        assert!(get("disk", "eth0", range).await.is_empty());
    }
    for table in ["device_metrics", "device_metrics_hourly"] {
        let total: (i64, f64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT sum(samples), sum(use_sum), (SELECT count(DISTINCT name) FROM {table}) \
             FROM {table} WHERE kind = 'disk'"
        )))
        .fetch_one(&pool)
        .await
        .expect("total");
        assert_eq!(total, (3, 90.0, 4), "{table}: each sample once");
    }

    for bad in [
        "kind=disk".to_owned(),
        "kind=disk&name=".into(),
        "kind=disk&name=a%00".into(),
        "kind=disk&name=sda&range=2y".into(),
        "kind=cpu&name=sda".into(),
        "name=sda".into(),
        format!("kind=disk&name={}", "x".repeat(1025)),
    ] {
        let url = format!("/api/v1/hosts/{id}/devices/history?{bad}");
        let (s, v) = h.admin("GET", &url, None).await;
        assert!(s.is_client_error(), "{bad}: {s} {v}");
    }

    device_metrics::create_partitions(&pool)
        .await
        .expect("again");
    let dropped = device_metrics::drop_older_than(&pool, 14).await;
    assert_eq!(dropped.expect("drop"), 0);
    sqlx::query("UPDATE device_metrics_hourly SET at = at - interval '400 days'")
        .execute(&pool)
        .await
        .expect("age");
    let purged = device_metrics::purge_hourly_older_than(&pool, 365).await;
    assert!(purged.expect("purge") > 0);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_host_cannot_fill_the_database_with_names(pool: PgPool) {
    let id = host(&pool, "bad-01").await;
    let at = now();
    let mut c = pool.acquire().await.expect("connection");
    for n in 0..10 {
        let mut s = sample(at - n * 10, 10.0, 50);
        for i in 0..200 {
            s.containers.push(ContainerUse {
                id: format!("{n}-{i}"),
                name: format!("c{n}-{i}"),
                ..Default::default()
            });
        }
        for i in 0..60 {
            s.disks.push(DiskRate {
                name: format!("d{n}-{i}"),
                ..Default::default()
            });
        }
        let ack = metrics::store(&mut c, id, &[s]).await.expect("store");
        assert_eq!(ack.stored, 1, "the host's own figures still count");
    }
    for (table, limit) in [
        ("container_metrics_hourly", 400),
        ("device_metrics_hourly", 256),
    ] {
        let most: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT max(n) FROM (SELECT count(*) AS n FROM {table} GROUP BY at) t"
        )))
        .fetch_one(&pool)
        .await
        .expect("count");
        assert!((limit / 2..=limit).contains(&most), "{table}: {most}");
    }
    // Known names go on when the hour is full.
    let known: i64 = sqlx::query_scalar(
        "SELECT sum(samples) FROM device_metrics_hourly WHERE kind = 'disk' AND name = 'sda'",
    )
    .fetch_one(&pool)
    .await
    .expect("known");
    assert_eq!(known, 10);
}
