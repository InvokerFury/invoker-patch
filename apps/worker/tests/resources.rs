//! Alerts on resources and the forecast of full filesystems, against a real
//! database.

use invoker_agent_protocol::telemetry::{CpuUsage, FilesystemUsage, MemoryUsage, MetricSample};
use invoker_config::AppConfig;
use invoker_database::repo::{alerts, compliance::Scope, forecast as repo, metrics};
use invoker_worker::alerting::ScanStats;
use invoker_worker::forecast;
use invoker_worker::hostwatch::WatchLimits;
use invoker_worker::resources::{Book, Limits, scan, scan_with};
use sqlx::PgPool;
use uuid::Uuid;

const GB: u64 = 1_000_000_000;

async fn host(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5($1), $1, '0.7.0') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("agent")
}

fn fs(mount: &str, used_gb: u64) -> FilesystemUsage {
    FilesystemUsage {
        mount_point: mount.into(),
        filesystem: "xfs".into(),
        total_bytes: 100 * GB,
        used_bytes: used_gb * GB,
        available_bytes: (100 - used_gb) * GB,
        ..Default::default()
    }
}

/// `minutes` of samples until now, one a minute, all alike. Earlier samples
/// of the host are removed.
async fn report(
    pool: &PgPool,
    id: Uuid,
    minutes: i64,
    use_of: (f32, u64),
    disks: &[FilesystemUsage],
) {
    for table in ["host_metrics", "host_metrics_latest"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE agent_id = $1"
        )))
        .bind(id)
        .execute(pool)
        .await
        .expect("clear");
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let samples: Vec<MetricSample> = (0..minutes)
        .map(|m| MetricSample {
            at: now - m * 60,
            period_secs: 60,
            cpu: CpuUsage {
                used: use_of.0,
                ..Default::default()
            },
            memory: MemoryUsage {
                total_bytes: 100,
                available_bytes: 100 - use_of.1,
                ..Default::default()
            },
            filesystems: disks.to_vec(),
            ..Default::default()
        })
        .collect();
    let mut c = pool.acquire().await.expect("connection");
    metrics::store(&mut c, id, &samples).await.expect("store");
}

async fn open(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT title FROM alert_events WHERE state = 'open' AND recovery_of IS NULL ORDER BY title",
    )
    .fetch_all(pool)
    .await
    .expect("open")
}

async fn silence(pool: &PgPool) {
    sqlx::query("UPDATE host_metrics_latest SET sampled_at = now() - interval '1 hour'")
        .execute(pool)
        .await
        .expect("silence");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_host_over_its_limit_alerts_once_and_recovers(pool: PgPool) {
    let limits = Limits::new(&AppConfig::default());
    let web = host(&pool, "web01").await;
    let long = format!("/{}", "x".repeat(900));
    let full = [fs("/", 50), fs("/var", 96), fs(&long, 97)];

    // A load of a few minutes is no news; a full disk is.
    report(&pool, web, 5, (99.0, 99), &full).await;
    let s = scan(&pool, &limits, &WatchLimits::default())
        .await
        .expect("scan");
    assert_eq!((s.raised, s.resolved), (2, 0));
    assert!(
        open(&pool)
            .await
            .contains(&"web01: /var is 96% full".to_owned())
    );

    report(&pool, web, 15, (99.0, 95), &full).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        2
    );
    let titles = open(&pool).await;
    assert_eq!(titles.len(), 4);
    assert!(titles.contains(&"web01: 99% of the processor time in use".to_owned()));
    assert!(titles.contains(&"web01: 95% of the memory in use".to_owned()));
    // Unchanged: nothing new, also for the mount point longer than a key.
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );

    // A little below the limit: still open, with the new figures. The same
    // after a new start, and while the host is silent.
    let near = [fs("/var", 87), fs(&long, 87)];
    report(&pool, web, 15, (87.0, 87), &near).await;
    let s = scan(&pool, &limits, &WatchLimits::default())
        .await
        .expect("scan");
    assert_eq!((s.raised, s.updated, s.resolved), (0, 4, 0));
    assert!(
        open(&pool)
            .await
            .contains(&"web01: /var is 87% full".to_owned())
    );
    report(&pool, web, 2, (1.0, 1), &near).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );
    report(&pool, web, 15, (1.0, 1), &[]).await;
    silence(&pool).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );

    // Clearly below, and one filesystem is no longer mounted.
    report(&pool, web, 15, (20.0, 40), &[fs("/var", 50)]).await;
    let s = scan(&pool, &limits, &WatchLimits::default())
        .await
        .expect("scan");
    assert_eq!(
        (s.raised, s.resolved),
        (0, 3),
        "a missing filesystem is not a free one"
    );
    sqlx::query(
        "UPDATE alert_events SET details = details || jsonb_build_object('missing_since', \
           (details->>'missing_since')::bigint - 1800) WHERE state = 'open'",
    )
    .execute(&pool)
    .await
    .expect("half an hour");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        1
    );
    assert!(open(&pool).await.is_empty());
    let last: String =
        sqlx::query_scalar("SELECT title FROM alert_events ORDER BY id DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .expect("last");
    assert!(last.contains("is no longer reported"), "{last}");

    // Between the two limits nothing starts.
    report(&pool, web, 15, (87.0, 87), &near).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );
}

/// A host that is not heard of, but only while it could have reported.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_silent_host_alerts_but_not_after_the_server_was_away(pool: PgPool) {
    let limits = Limits::new(&AppConfig::default());
    let (web, db) = (host(&pool, "web01").await, host(&pool, "db01").await);
    let seen = async |id: Uuid, minutes: i32| {
        sqlx::query(
            "UPDATE agents SET last_seen_at = now() - make_interval(mins => $2) WHERE id = $1",
        )
        .bind(id)
        .bind(minutes)
        .execute(&pool)
        .await
        .expect("seen");
    };
    let shift = async |name: &str, minutes: i32| {
        sqlx::query("UPDATE alert_scan_state SET scanned_until = now() - make_interval(mins => $2) WHERE name = $1")
            .bind(name)
            .bind(minutes)
            .execute(&pool)
            .await
            .expect("shift");
    };
    seen(web, 60).await;
    seen(db, 0).await;
    let quiet = ScanStats::default();
    // No server was ever reachable, and then one has just started.
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        quiet
    );
    alerts::note_reachable(&pool).await.expect("note");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        quiet
    );

    shift("agents.reachable_since", 10).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        1
    );
    assert_eq!(open(&pool).await, ["web01 is offline"]);
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        quiet
    );

    // The server is away for a while: nothing begins, and nothing ends.
    seen(db, 30).await;
    shift("agents.reachable_until", 30).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        quiet
    );
    alerts::note_reachable(&pool).await.expect("note");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        quiet
    );
    assert_eq!(open(&pool).await, ["web01 is offline"]);

    seen(web, 0).await;
    seen(db, 0).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        1
    );
    assert!(open(&pool).await.is_empty());

    // Off: open problems end.
    seen(web, 60).await;
    shift("agents.reachable_since", 90).await;
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        1
    );
    let off = Limits {
        offline_secs: None,
        ..limits
    };
    assert_eq!(
        scan(&pool, &off, &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        1
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn load_counts_for_each_core(pool: PgPool) {
    let limits = Limits::new(&AppConfig::default());
    let web = host(&pool, "web01").await;
    let load = async |load: f32| {
        report(&pool, web, 15, (10.0, 10), &[]).await;
        sqlx::query("UPDATE host_metrics SET load1 = $1")
            .bind(load)
            .execute(&pool)
            .await
            .expect("load");
        sqlx::query(
            "UPDATE host_metrics_latest SET sample = jsonb_set(sample, '{cpu,cores}', '[1, 1, 1, 1]')",
        )
        .execute(&pool)
        .await
        .expect("cores");
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
    };
    // Six tasks are much for one core, not for four.
    assert_eq!(load(6.0).await, ScanStats::default());
    assert_eq!(load(9.0).await.raised, 1);
    assert_eq!(
        open(&pool).await,
        ["web01: load of 2.2 for each processor core"]
    );
    assert_eq!(load(7.6).await.resolved, 0);
    assert_eq!(load(4.0).await.resolved, 1);
}

/// The agent chooses the names of its filesystems.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn one_host_cannot_flood_the_channels(pool: PgPool) {
    let limits = Limits::new(&AppConfig::default());
    let bad = host(&pool, "bad").await;
    for round in 0..3 {
        let names: Vec<FilesystemUsage> =
            (0..100).map(|i| fs(&format!("/{round}-{i}"), 99)).collect();
        report(&pool, bad, 1, (1.0, 1), &names).await;
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan");
    }
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("events");
    assert_eq!(events, 10);
}

/// With an hour between samples, one reading of the memory is no mean.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn rare_samples_do_not_alert_on_a_moment(pool: PgPool) {
    let limits = Limits {
        stale_secs: 3 * 3600,
        ..Limits::new(&AppConfig::default())
    };
    let web = host(&pool, "web01").await;
    report(&pool, web, 1, (10.0, 99), &[]).await;
    sqlx::query("UPDATE host_metrics_latest SET sample = sample || '{\"period_secs\": 3600}'")
        .execute(&pool)
        .await
        .expect("period");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        0
    );
    sqlx::query(
        "INSERT INTO host_metrics (agent_id, sampled_at, cpu, iowait, steal, load1, memory, disk_read, disk_write, \
           net_rx, net_tx, net_problems) \
         SELECT agent_id, sampled_at - interval '1 hour', cpu, iowait, steal, load1, memory, disk_read, disk_write, \
           net_rx, net_tx, net_problems FROM host_metrics",
    )
    .execute(&pool)
    .await
    .expect("an hour before");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        1
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn alerts_end_when_turned_off_or_the_host_is_revoked(pool: PgPool) {
    let mut cfg = AppConfig::default();
    let (a, b) = (host(&pool, "a").await, host(&pool, "b").await);
    for id in [a, b] {
        report(&pool, id, 15, (99.0, 1), &[fs("/", 99)]).await;
    }
    assert_eq!(
        scan(&pool, &Limits::new(&cfg), &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        4
    );
    sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .expect("revoke");
    assert_eq!(
        scan(&pool, &Limits::new(&cfg), &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        2
    );
    cfg.notifications.cpu_alert_percent = 0;
    assert_eq!(
        scan(&pool, &Limits::new(&cfg), &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        1
    );
    // Without metrics there is nothing to say at all.
    cfg.agent.metrics_interval_secs = 0;
    assert_eq!(
        scan(&pool, &Limits::new(&cfg), &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        1
    );
}

/// `used_gb` at the end of each day until yesterday.
async fn history(pool: &PgPool, id: Uuid, mount: &str, used_gb: &[u64]) {
    for (i, gb) in used_gb.iter().rev().enumerate() {
        sqlx::query(
            "INSERT INTO host_filesystem_daily (agent_id, mount_point, day, sampled_at, used_bytes, available_bytes) \
             SELECT $1, $2, d::date, d + interval '23 hours 30 minutes', $4, 0 \
             FROM (SELECT date_trunc('day', now(), 'UTC') - make_interval(days => $3) AS d) x",
        )
        .bind(id)
        .bind(mount)
        .bind(i as i32 + 1)
        .bind((gb * GB) as i64)
        .execute(pool)
        .await
        .expect("day");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_filling_filesystem_is_foreseen(pool: PgPool) {
    let limits = Limits::new(&AppConfig::default());
    let stale = limits.stale_secs;
    let db = host(&pool, "db01").await;
    let grown: Vec<u64> = (0..12).map(|d| 54 + 2 * d + d % 2).collect();
    history(&pool, db, "/data", &grown).await;
    history(&pool, db, "/new", &[1, 2, 3]).await;
    history(&pool, db, "/", &[30; 12]).await;
    let mut twice = fs("/data", 1);
    twice.available_bytes = u64::MAX;
    // An agent naming a mount point twice, or with an absurd size, must not
    // stop the others.
    let odd = host(&pool, "odd").await;
    report(&pool, odd, 1, (1.0, 1), &[fs("/", 1), fs("/", 2), twice]).await;
    report(
        &pool,
        db,
        1,
        (1.0, 1),
        &[fs("/", 30), fs("/data", 80), fs("/new", 4)],
    )
    .await;

    assert_eq!(forecast::run_once(&pool, stale).await.expect("run"), 4);
    let of = repo::of_host(&pool, db).await.expect("forecasts");
    let status: Vec<(&str, &str)> = of
        .iter()
        .map(|f| (f.mount_point.as_str(), f.status.as_str()))
        .collect();
    assert_eq!(
        status,
        [
            ("/", "not_soon"),
            ("/data", "filling"),
            ("/new", "short_history")
        ]
    );
    let data = &of[1];
    let days = |t: Option<time::OffsetDateTime>| {
        (t.expect("a date") - time::OffsetDateTime::now_utc()).as_seconds_f64() / 86_400.0
    };
    // 20 GB left, 23 GB in 11 days.
    assert!((days(data.full_at) - 9.57).abs() < 0.1, "{data:?}");
    assert!(days(data.full_earliest) < 9.5 && days(data.full_latest) > 9.7);
    assert_eq!(
        repo::of_host(&pool, odd).await.expect("odd")[0].status,
        "short_history"
    );
    let today: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM host_filesystem_daily WHERE day = (now() AT TIME ZONE 'UTC')::date",
    )
    .fetch_one(&pool)
    .await
    .expect("today");
    assert_eq!(today, 4, "today's use is noted");

    // More than a week away: shown, no alert.
    let scope = Scope::default();
    let list = repo::filling(&pool, &scope, Default::default(), stale)
        .await
        .expect("list");
    assert_eq!((list.total, list.items[0].hostname.as_str()), (1, "db01"));
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        0
    );

    // 12 GB left: about six days.
    report(&pool, db, 1, (1.0, 1), &[fs("/data", 88)]).await;
    forecast::run_once(&pool, stale).await.expect("run");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .raised,
        1
    );
    assert_eq!(
        open(&pool).await,
        ["db01: /data will be full in about 6 days"]
    );
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );

    // Silent: the forecast stays, but is not listed as current.
    silence(&pool).await;
    forecast::run_once(&pool, stale).await.expect("run");
    assert_eq!(repo::of_host(&pool, db).await.expect("kept").len(), 1);
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );
    let list = repo::filling(&pool, &scope, Default::default(), stale)
        .await
        .expect("list");
    assert_eq!(list.total, 0);

    // Back after days: the old forecast counted down meanwhile, and says
    // nothing until it is calculated again.
    report(&pool, db, 1, (1.0, 1), &[fs("/data", 88)]).await;
    sqlx::query(
        "UPDATE host_filesystem_forecast SET computed_at = now() - interval '5 days', full_at = now() WHERE agent_id = $1",
    )
    .bind(db)
    .execute(&pool)
    .await
    .expect("old");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );

    // The date became uncertain: that is no recovery.
    sqlx::query(
        "UPDATE host_filesystem_forecast SET computed_at = now(), status = 'unclear', \
           full_earliest = NULL, full_at = NULL, full_latest = NULL WHERE agent_id = $1",
    )
    .bind(db)
    .execute(&pool)
    .await
    .expect("unclear");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan"),
        ScanStats::default()
    );

    // Cleaned up.
    report(&pool, db, 1, (1.0, 1), &[fs("/data", 40)]).await;
    forecast::run_once(&pool, stale).await.expect("run");
    assert_eq!(
        scan(&pool, &limits, &WatchLimits::default())
            .await
            .expect("scan")
            .resolved,
        1
    );
    assert!(open(&pool).await.is_empty());
}

#[test]
fn rare_heartbeats_do_not_look_like_silence() {
    let mut cfg = AppConfig::default();
    assert_eq!(Limits::new(&cfg).offline_secs, Some(180.0));
    cfg.agent.heartbeat_interval_secs = 600;
    let l = Limits::new(&cfg);
    assert_eq!((l.offline_secs, l.offline_after_secs), (Some(1800.0), 1800));
    cfg.notifications.offline_alert_minutes = 0;
    assert_eq!(Limits::new(&cfg).offline_secs, None);
}

/// A patch job that runs on the host.
async fn patching(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar(
        "WITH u AS (INSERT INTO users (username, password_hash) VALUES ('ops', 'x') RETURNING id), \
         j AS (INSERT INTO patch_jobs (name, selection, status, created_by) \
           SELECT 'monthly', '{\"kind\":\"all\"}', 'running', id FROM u RETURNING id) \
         INSERT INTO patch_job_targets (job_id, agent_id, status) SELECT id, $1, 'running' FROM j RETURNING job_id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("job")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn uptime_counts_only_what_was_measured(pool: PgPool) {
    use invoker_database::repo::availability;
    const OFFLINE: i64 = 180;
    let ids = [
        host(&pool, "steady").await,
        host(&pool, "gone").await,
        host(&pool, "patched").await,
        host(&pool, "fresh").await,
    ];
    let [steady, gone, patched, _] = ids;
    let run = async |sql: &str| {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&pool)
            .await
            .expect("sql");
    };
    // Rows of today and yesterday together: the test may run at midnight.
    let figures = async |id: Uuid| -> (f64, f64, f64, i64) {
        sqlx::query_as(
            "SELECT COALESCE(sum(up_secs), 0), COALESCE(sum(down_secs), 0), COALESCE(sum(planned_secs), 0), \
               COALESCE(sum(outages), 0) FROM host_availability_daily WHERE agent_id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("figures")
    };
    let near = |a: f64, b: f64| assert!((a - b).abs() < 5.0, "{a} is not about {b}");
    let count = async || {
        availability::record(&pool, OFFLINE).await.expect("record");
    };

    // Without a server nothing is counted, and nothing at the first time.
    run(
        "UPDATE agents SET enrolled_at = now() - interval '2 days', last_seen_at = now(); \
         UPDATE agents SET last_seen_at = now() - interval '1 day' WHERE hostname = 'fresh'",
    )
    .await;
    count().await;
    alerts::note_reachable(&pool).await.expect("note");
    run("UPDATE alert_scan_state SET scanned_until = now() - interval '3 days' WHERE name = 'agents.reachable_since'").await;
    count().await;
    for id in ids {
        assert_eq!(figures(id).await, (0.0, 0.0, 0.0, 0));
    }

    // The worker counted a minute ago. Two hosts went away 9 minutes ago; one
    // of them is being patched.
    run(&format!(
        "UPDATE host_availability_state SET counted_until = now() - interval '2 minutes' WHERE agent_id = '{steady}'; \
         UPDATE host_availability_state SET counted_until = now() - interval '10 minutes' WHERE agent_id IN ('{gone}', '{patched}'); \
         UPDATE agents SET last_seen_at = now() - interval '9 minutes' WHERE id IN ('{gone}', '{patched}')"
    ))
    .await;
    let job: Uuid = patching(&pool, patched).await;
    count().await;
    let (up, down, planned, outages) = figures(steady).await;
    near(up, 120.0);
    assert_eq!((down, planned, outages), (0.0, 0.0, 0));
    let (up, down, planned, outages) = figures(gone).await;
    near(up, 60.0);
    near(down, 540.0);
    assert_eq!((planned, outages), (0.0, 1));
    let (_, down, planned, outages) = figures(patched).await;
    near(planned, 540.0);
    assert_eq!((down, outages), (0.0, 0));

    // Counting again adds nothing twice, and the outage stays one.
    count().await;
    near(figures(gone).await.1, 540.0);
    assert_eq!(figures(gone).await.3, 1);

    // The patch job ends, and the host is still away: now it is an outage.
    sqlx::query("UPDATE patch_job_targets SET status = 'timed_out' WHERE job_id = $1")
        .bind(job)
        .execute(&pool)
        .await
        .expect("end");
    let minute =
        "UPDATE host_availability_state SET counted_until = counted_until - interval '1 minute'";
    run(minute).await;
    count().await;
    let (_, down, planned, outages) = figures(patched).await;
    near(down, 60.0);
    near(planned, 540.0);
    assert_eq!(outages, 1);

    // The server was away: that time does not count, and an outage that goes
    // on is not a second one.
    let since = async |minutes: i32| {
        run(&format!(
            "UPDATE host_availability_state SET counted_until = now() - interval '3 hours'; \
             UPDATE alert_scan_state SET scanned_until = now() - interval '{minutes} minutes' WHERE name = 'agents.reachable_since'"
        ))
        .await;
    };
    let before = figures(gone).await;
    run(&format!(
        "UPDATE agents SET last_seen_at = now() - interval '4 hours' WHERE id = '{gone}'"
    ))
    .await;
    since(1).await;
    count().await;
    assert_eq!(figures(gone).await, before);
    since(10).await;
    count().await;
    near(figures(gone).await.1, before.1 + 600.0);
    assert_eq!(figures(gone).await.3, 1);

    // The worker was away: the same.
    let before = figures(gone).await;
    since(600).await;
    run("UPDATE alert_scan_state SET scanned_until = now() - interval '1 hour' WHERE name = 'availability.counted'").await;
    count().await;
    assert_eq!(figures(gone).await, before);
    run(minute).await;
    count().await;
    near(figures(gone).await.1, before.1 + 60.0);
    assert_eq!(figures(gone).await.3, 1);

    // Silent for longer than allowed, and back before the worker looked.
    let before = figures(steady).await;
    run(&format!(
        "UPDATE agents SET last_seen_at = now() WHERE id = '{steady}'; \
         UPDATE host_availability_state SET counted_until = now() - interval '200 seconds' WHERE agent_id = '{steady}'"
    ))
    .await;
    count().await;
    let after = figures(steady).await;
    near(after.1, before.1 + 200.0);
    assert_eq!((after.0, after.3), (before.0, before.3 + 1));

    // Enrolled again: the time without an enrollment does not count.
    let before = figures(gone).await;
    run(&format!(
        "UPDATE agents SET enrolled_at = now() - interval '4 minutes' WHERE id = '{gone}'; \
         UPDATE host_availability_state SET counted_until = now() - interval '9 hours' WHERE agent_id = '{gone}'"
    ))
    .await;
    count().await;
    near(figures(gone).await.1, before.1 + 240.0);

    // A span over midnight belongs to both days, and nothing is lost.
    run(&format!(
        "DELETE FROM host_availability_daily; \
         UPDATE alert_scan_state SET scanned_until = now() - interval '3 days' WHERE name = 'agents.reachable_since'; \
         UPDATE agents SET last_seen_at = now() - interval '30 hours', enrolled_at = now() - interval '9 days' WHERE id = '{gone}'; \
         UPDATE host_availability_state SET counted_until = now() - interval '30 hours' WHERE agent_id = '{gone}'"
    ))
    .await;
    count().await;
    near(figures(gone).await.1, 30.0 * 3600.0);
    let most: f64 = sqlx::query_scalar("SELECT max(down_secs) FROM host_availability_daily")
        .fetch_one(&pool)
        .await
        .expect("days");
    assert!(most <= 86_400.0, "{most}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_group_can_be_silent_for_longer(pool: PgPool) {
    host(&pool, "web01").await;
    let lab = host(&pool, "lab01").await;
    alerts::note_reachable(&pool).await.expect("note");
    sqlx::raw_sql(
        "UPDATE agents SET last_seen_at = now() - interval '1 hour'; \
         UPDATE alert_scan_state SET scanned_until = now() - interval '1 day' WHERE name = 'agents.reachable_since'; \
         INSERT INTO host_groups (name) VALUES ('lab'); \
         INSERT INTO alert_limits (group_id, limits, updater_name) \
           SELECT id, '{\"offline_alert_minutes\": 120}', 'x' FROM host_groups",
    )
    .execute(&pool)
    .await
    .expect("setup");
    sqlx::query(
        "INSERT INTO host_group_members (group_id, agent_id) SELECT id, $1 FROM host_groups",
    )
    .bind(lab)
    .execute(&pool)
    .await
    .expect("member");
    let cfg = AppConfig::default();
    let run = async || {
        let book = Book::load(&pool, &cfg).await.expect("limits");
        scan_with(&pool, &book).await.expect("scan");
    };
    run().await;
    assert_eq!(open(&pool).await, ["web01 is offline"]);
    sqlx::query("UPDATE agents SET last_seen_at = now() - interval '3 hours'")
        .execute(&pool)
        .await
        .expect("seen");
    run().await;
    assert_eq!(open(&pool).await, ["lab01 is offline", "web01 is offline"]);
}
