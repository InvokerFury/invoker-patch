//! Alerts from the newest sample of a host, against a real database.

use invoker_agent_protocol::telemetry::{
    DiskRate, FilesystemUsage, InterfaceRate, MemoryUsage, MetricSample, SystemUsage,
};
use invoker_config::AppConfig;
use invoker_database::repo::metrics;
use invoker_worker::alerting::ScanStats;
use invoker_worker::hostwatch::WatchLimits;
use invoker_worker::resources::{Book, Limits, scan, scan_with};
use sqlx::PgPool;
use uuid::Uuid;

struct Bench {
    pool: PgPool,
    host: Uuid,
    limits: Limits,
    signs: WatchLimits,
    /// Time of the next sample.
    at: i64,
}

fn nic(name: &str) -> InterfaceRate {
    InterfaceRate {
        name: name.into(),
        up: true,
        physical: true,
        speed_mbps: Some(1000),
        ..Default::default()
    }
}

/// A host on which all is well.
fn well() -> MetricSample {
    MetricSample {
        period_secs: 60,
        memory: MemoryUsage {
            total_bytes: 100,
            available_bytes: 60,
            swap_total_bytes: 100,
            swap_used_bytes: 5,
            ..Default::default()
        },
        disks: vec![DiskRate {
            name: "sda".into(),
            latency_ms: Some(2.0),
            ..Default::default()
        }],
        filesystems: vec![FilesystemUsage {
            mount_point: "/srv".into(),
            filesystem: "xfs".into(),
            total_bytes: 100,
            used_bytes: 20,
            available_bytes: 80,
            inodes_total: 1000,
            inodes_used: 10,
        }],
        interfaces: vec![nic("eth0"), nic("eth1")],
        system: Some(SystemUsage {
            tasks: 200,
            tasks_max: 1000,
            open_files: 10,
            open_files_max: 1000,
            boot_id: "aa".into(),
            booted_at: 1_700_000_000,
            accounts_sha256: Some("0".repeat(64)),
            ..Default::default()
        }),
        ..Default::default()
    }
}

impl Bench {
    async fn new(pool: PgPool) -> Self {
        let host = sqlx::query_scalar(
            "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('w'), 'web01', '0.8.0') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .expect("agent");
        let cfg = AppConfig::default();
        Self {
            pool,
            host,
            // The samples are from the last hours.
            limits: Limits {
                stale_secs: 86_400,
                ..Limits::new(&cfg)
            },
            signs: WatchLimits::new(&cfg),
            at: time::OffsetDateTime::now_utc().unix_timestamp() - 6 * 3600,
        }
    }

    /// Send the sample `minutes` times, a minute apart, with a scan each.
    async fn send(&mut self, minutes: u32, s: &MetricSample) -> ScanStats {
        let mut sum = ScanStats::default();
        for _ in 0..minutes {
            self.at += 60;
            let mut c = self.pool.acquire().await.expect("connection");
            let s = MetricSample {
                at: self.at,
                ..s.clone()
            };
            metrics::store(&mut c, self.host, &[s])
                .await
                .expect("store");
            drop(c);
            let x = self.scan().await;
            sum.raised += x.raised;
            sum.resolved += x.resolved;
        }
        sum
    }

    async fn scan(&self) -> ScanStats {
        scan(&self.pool, &self.limits, &self.signs)
            .await
            .expect("scan")
    }

    /// Titles by kind; `open` or `resolved`.
    async fn titles(&self, state: &str) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT kind, title FROM alert_events WHERE state = $1 AND recovery_of IS NULL ORDER BY kind, title",
        )
        .bind(state)
        .fetch_all(&self.pool)
        .await
        .expect("titles")
    }

    async fn open(&self) -> Vec<String> {
        self.titles("open").await.into_iter().map(|t| t.1).collect()
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_healthy_host_raises_nothing(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    let mut s = well();
    // A card that was never used, and one of a container.
    s.interfaces.push(InterfaceRate {
        up: false,
        ..nic("eth9")
    });
    s.interfaces.push(InterfaceRate {
        physical: false,
        up: false,
        ..nic("docker0")
    });
    assert_eq!(b.send(20, &s).await, ScanStats::default());
    // Nor does an agent that does not know the new figures.
    s.system = None;
    assert_eq!(b.send(2, &s).await, ScanStats::default());
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_filesystem_without_inodes_or_read_only_alerts_at_once(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    b.send(1, &well()).await;
    let mut s = well();
    s.filesystems[0].inodes_used = 970;
    assert_eq!(b.send(1, &s).await.raised, 1);
    assert_eq!(b.open().await, ["web01: /srv has used 97% of its inodes"]);
    assert_eq!(b.send(1, &well()).await.resolved, 1);

    // A second one of the same disk is never in the list of filesystems.
    let mut s = well();
    s.filesystems.clear();
    s.system.as_mut().expect("system").read_only = vec!["/home".into(), "/srv".into()];
    assert_eq!(b.send(3, &s).await.raised, 2);
    assert_eq!(
        b.open().await,
        ["web01: /home is read-only", "web01: /srv is read-only"]
    );
    assert_eq!(b.send(1, &well()).await.resolved, 2);
    // Both end in the same scan, in any order.
    let recoveries: Vec<String> = sqlx::query_scalar(
        "SELECT title FROM alert_events WHERE recovery_of IS NOT NULL AND kind = 'host.disk_read_only' ORDER BY title",
    )
    .fetch_all(&b.pool)
    .await
    .expect("recoveries");
    assert_eq!(
        recoveries,
        [
            "web01: /home is no longer read-only",
            "web01: /srv is no longer read-only"
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn slow_disks_and_bad_links_must_last_for_15_minutes(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    let mut s = well();
    s.disks[0].latency_ms = Some(120.0);
    s.interfaces[0].errors = 5.0;
    s.interfaces[1].tx_bytes = 120_000_000;
    assert_eq!(b.send(15, &s).await.raised, 0);
    assert_eq!(b.send(1, &s).await.raised, 3);
    assert_eq!(
        b.open().await,
        [
            "web01: requests to sda take 120 ms",
            "web01: eth1 uses 96% of its speed",
            "web01: 5.0 network errors a second on eth0",
        ]
    );
    // One good minute does not end them, several do.
    assert_eq!(b.send(1, &well()).await.resolved, 0);
    assert_eq!(b.send(1, &s).await, ScanStats::default());
    assert_eq!(b.send(6, &well()).await.resolved, 3);

    // A disk that hangs does not count as a quick one.
    let mut s = well();
    s.disks[0].latency_ms = Some(120.0);
    b.send(16, &s).await;
    s.disks[0].latency_ms = None;
    s.disks[0].busy = 100.0;
    assert_eq!(b.send(10, &s).await.resolved, 0);
    assert_eq!(b.open().await, ["web01: sda does not answer"]);
    assert_eq!(b.send(6, &well()).await.resolved, 1);

    // The worker or the host was away: the time starts again.
    b.send(10, &s).await;
    b.at += 3600;
    assert_eq!(b.send(10, &s).await.raised, 0);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_card_that_was_in_use_alerts_when_its_link_is_lost(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    b.send(2, &well()).await;
    let mut s = well();
    s.interfaces[1].up = false;
    assert_eq!(b.send(1, &s).await.raised, 0, "a restart of the network");
    assert_eq!(b.send(1, &s).await.raised, 1);
    assert_eq!(b.open().await, ["web01: eth1 lost its link"]);
    // Still so after a new start of the host.
    s.system.as_mut().expect("system").boot_id = "bb".into();
    b.send(1, &s).await;
    assert_eq!(b.open().await.len(), 1);
    // Gone altogether.
    s.interfaces.pop();
    b.send(2, &s).await;
    assert_eq!(b.open().await, ["web01: the network card eth1 is gone"]);
    // Told to ignore it.
    b.signs.ignored_interfaces = vec!["eth1*".into()];
    assert_eq!(b.send(1, &s).await.resolved, 0);
    // Half an hour later.
    sqlx::query("UPDATE alert_events SET details = jsonb_set(details, '{missing_since}', '0')")
        .execute(&b.pool)
        .await
        .expect("wait");
    assert_eq!(b.send(1, &s).await.resolved, 1);
}

/// Samples then arrive with the heartbeats only.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn rare_heartbeats_do_not_hide_a_problem(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    let mut cfg = AppConfig::default();
    cfg.agent.heartbeat_interval_secs = 900;
    b.signs = WatchLimits::new(&cfg);
    let mut s = well();
    b.send(1, &s).await;
    s.interfaces[1].up = false;
    for _ in 0..2 {
        b.at += 840;
        b.send(1, &s).await;
    }
    assert_eq!(b.open().await, ["web01: eth1 lost its link"]);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn kernel_limits_swap_and_the_clock_are_watched(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    let mut s = well();
    let y = s.system.as_mut().expect("system");
    (y.tasks, y.open_files) = (900, 850);
    s.memory.swap_used_bytes = 95;
    b.send(15, &s).await;
    assert_eq!(
        b.open().await,
        [
            "web01: 85% of the open files that the kernel allows",
            "web01: 90% of the processes and threads that the kernel allows",
            "web01: 95% of the swap space in use",
        ]
    );
    b.send(20, &well()).await;
    assert_eq!(b.open().await, Vec::<String>::new());

    let mut c = b.pool.acquire().await.expect("connection");
    metrics::note_clock(&mut c, b.host, -45)
        .await
        .expect("clock");
    drop(c);
    assert_eq!(b.send(6, &well()).await.raised, 1);
    assert_eq!(b.open().await, ["web01: the clock is 45 seconds behind"]);
    // Turned off: it ends.
    b.signs.clock_secs = None;
    assert_eq!(b.scan().await.resolved, 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn changes_are_told_once(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    b.send(2, &well()).await;
    let mut s = well();
    let y = s.system.as_mut().expect("system");
    y.boot_id = "bb".into();
    y.accounts_sha256 = Some("1".repeat(64));
    sqlx::query("UPDATE agents SET hostname = 'web02'")
        .execute(&b.pool)
        .await
        .expect("rename");
    assert_eq!(b.send(3, &s).await.raised, 3);
    assert_eq!(
        b.titles("resolved")
            .await
            .into_iter()
            .map(|t| t.1)
            .collect::<Vec<_>>(),
        [
            "web02: the list of accounts changed",
            "web02 was rebooted",
            "web02: the name changed",
        ]
    );
    // An older agent in between forgets nothing.
    b.send(
        1,
        &MetricSample {
            system: None,
            ..well()
        },
    )
    .await;
    assert_eq!(b.send(1, &s).await, ScanStats::default());

    for (name, raised) in [("Rocky Linux 9.4", 0), ("Rocky Linux 9.5", 1)] {
        sqlx::query("UPDATE agents SET facts = jsonb_build_object('os', jsonb_build_object('pretty_name', $1::text))")
            .bind(name)
            .execute(&b.pool)
            .await
            .expect("facts");
        assert_eq!(b.send(1, &s).await.raised, raised, "{name}");
    }

    // During patching it is no surprise.
    sqlx::query(
"WITH u AS (INSERT INTO users (username, password_hash) VALUES ('alice', 'x') RETURNING id), \
           j AS (INSERT INTO patch_jobs (name, selection, status, created_by) \
             SELECT 'p', '{\"kind\":\"all\"}', 'running', id FROM u RETURNING id) \
         INSERT INTO patch_job_targets (job_id, agent_id, status) SELECT id, $1, 'verifying' FROM j",
    )
    .bind(b.host)
    .execute(&b.pool)
    .await
    .expect("job");
    // A second start within ten minutes is told when they are over.
    s.system.as_mut().expect("system").boot_id = "cc".into();
    assert_eq!(b.send(1, &s).await.raised, 0);
    b.at += 600;
    assert_eq!(b.send(1, &s).await.raised, 1);
    let (severity, title): (String, String) =
        sqlx::query_as("SELECT severity, title FROM alert_events ORDER BY id DESC LIMIT 1")
            .fetch_one(&b.pool)
            .await
            .expect("event");
    assert_eq!(
        (severity.as_str(), title.as_str()),
        ("info", "web02 was rebooted during patching")
    );
}

/// Limits from the dashboard: for all hosts, and for a group.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn limits_of_the_dashboard_apply_at_the_next_scan(pool: PgPool) {
    let mut b = Bench::new(pool).await;
    b.at = time::OffsetDateTime::now_utc().unix_timestamp() - 16 * 60;
    let mut s = well();
    s.system.as_mut().expect("system").tasks = 900;
    s.memory.swap_used_bytes = 95;
    b.send(15, &s).await;
    let tasks = "web01: 90% of the processes and threads that the kernel allows";
    let swap = "web01: 95% of the swap space in use";
    assert_eq!(b.open().await, [tasks, swap]);

    let cfg = AppConfig::default();
    let run = async |sql: &'static str| {
        sqlx::raw_sql(sql).execute(&b.pool).await.expect(sql);
        let book = Book::load(&b.pool, &cfg).await.expect("limits");
        scan_with(&b.pool, &book).await.expect("scan");
    };
    // Off for all hosts, but on for its group.
    run("WITH g AS (INSERT INTO host_groups (name) VALUES ('db') RETURNING id), \
           m AS (INSERT INTO host_group_members (group_id, agent_id) SELECT g.id, a.id FROM g, agents a) \
         INSERT INTO alert_limits (group_id, limits, updater_name) \
           SELECT id, '{\"kernel_limit_alert_percent\": 85}'::jsonb, 'x' FROM g \
           UNION ALL SELECT NULL, '{\"kernel_limit_alert_percent\": 0, \"swap_alert_percent\": 80}', 'x'")
    .await;
    assert_eq!(b.open().await, [tasks, swap]);
    // Without its own limit, the one for all hosts applies.
    run("UPDATE alert_limits SET limits = '{\"swap_alert_percent\": 100}' WHERE group_id IS NOT NULL").await;
    // 95 is not clearly below 100, so what is open stays open.
    assert_eq!(b.open().await, [swap]);
    run("UPDATE host_metrics SET swap = 90").await;
    assert_eq!(b.open().await, Vec::<String>::new());
    // Another customer's limits are not for this host.
    run("DELETE FROM alert_limits; INSERT INTO tenants (id, name) VALUES (gen_random_uuid(), 'other'); \
         INSERT INTO alert_limits (tenant_id, limits, updater_name) \
           SELECT id, '{\"swap_alert_percent\": 0}', 'x' FROM tenants WHERE name = 'other'")
    .await;
    // The processes must be over their limit for five minutes again.
    assert_eq!(b.open().await, ["web01: 90% of the swap space in use"]);
}
