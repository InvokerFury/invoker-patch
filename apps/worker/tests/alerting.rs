//! Alert scanning against a real database: one open problem per host and
//! kind, re-notified only when it grows, updated quietly when it shrinks,
//! resolved with a recovery when it empties; facts over a time window are
//! raised once.

use invoker_worker::alerting::{ScanStats, scan};
use sqlx::PgPool;
use uuid::Uuid;

async fn host(pool: &PgPool, name: &str) -> Uuid {
    let os: i32 = sqlx::query_scalar(
        "INSERT INTO operating_systems (distro_id, version_id, name, family) \
         VALUES ('rocky', '9.4', 'Rocky Linux', 'rpm') \
         ON CONFLICT (tenant_id, distro_id, version_id) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("os");
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, operating_system_id, package_manager) \
         VALUES (md5($1), $1, '0.1.0', $2, 'dnf') RETURNING id",
    )
    .bind(name)
    .bind(os)
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn cve(pool: &PgPool, id: &str, kev: bool, epss: f32) {
    sqlx::query(
        "INSERT INTO cves (id, severity, kev, epss_score) VALUES ($1, 'high', $2, $3) \
         ON CONFLICT (id) DO UPDATE SET kev = $2, epss_score = $3",
    )
    .bind(id)
    .bind(kev)
    .bind(epss)
    .execute(pool)
    .await
    .expect("cve");
}

/// An open finding detected `age` ago.
async fn finding(pool: &PgPool, agent: Uuid, cve_id: &str, package: &str, risk: &str, age: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, \
           fixed_version, fix_available, state, confidence, distro, distro_version, risk_level, \
           first_detected_at, last_detected_at) \
         VALUES ($1, $2, $3, 'x86_64', '1.0-1', '1.0-2', true, 'vulnerable', 'high', 'rhel', '9', $4, \
           now() - interval '{age}', now())"
    )))
    .bind(agent)
    .bind(cve_id)
    .bind(package)
    .bind(risk)
    .execute(pool)
    .await
    .expect("finding");
}

async fn fix(pool: &PgPool, agent: Uuid, cve_id: &str) {
    sqlx::query(
        "UPDATE vulnerability_assessments SET state = 'fixed', resolved_at = now() - interval '5 minutes', \
           resolution = 'package_updated' WHERE agent_id = $1 AND cve_id = $2",
    )
    .bind(agent)
    .bind(cve_id)
    .execute(pool)
    .await
    .expect("fix");
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Ev {
    kind: String,
    state: String,
    severity: String,
    title: String,
    recovery: bool,
}

async fn events(pool: &PgPool, kind: &str) -> Vec<Ev> {
    sqlx::query_as(
        "SELECT kind, state, severity, title, recovery_of IS NOT NULL AS recovery FROM alert_events \
         WHERE kind = $1 ORDER BY id",
    )
    .bind(kind)
    .fetch_all(pool)
    .await
    .expect("events")
}

/// Pretend the fact scanner last ran 10 minutes ago.
async fn rewind(pool: &PgPool) {
    sqlx::query("UPDATE alert_scan_state SET scanned_until = now() - interval '10 minutes'")
        .execute(pool)
        .await
        .expect("rewind");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn kev_problem_lifecycle(pool: PgPool) {
    let web = host(&pool, "web01").await;
    cve(&pool, "CVE-2024-3094", true, 0.9).await;
    cve(&pool, "CVE-2024-6387", false, 0.01).await;
    finding(&pool, web, "CVE-2024-3094", "xz-libs", "critical", "1 day").await;
    finding(&pool, web, "CVE-2024-6387", "openssh", "high", "1 day").await;

    let s = scan(&pool, 0.5, &[]).await.expect("scan");
    // KEV, critical risk and high EPSS: one event each for the host.
    assert_eq!(s.raised, 3, "{s:?}");
    let kev = events(&pool, "vulnerability.kev").await;
    assert_eq!(kev.len(), 1);
    assert_eq!(kev[0].state, "open");
    assert_eq!(
        kev[0].title,
        "web01: 1 actively exploited vulnerability (CISA KEV)"
    );

    // An unchanged scan raises nothing (no repeated notifications).
    assert_eq!(
        scan(&pool, 0.5, &[]).await.expect("scan"),
        ScanStats::default()
    );
    let occurrences: i32 = sqlx::query_scalar("SELECT max(occurrences) FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("n");
    assert_eq!(occurrences, 1);

    // CISA adds the second CVE to KEV: material change, a new event
    // replaces the old one (which is closed without a recovery).
    cve(&pool, "CVE-2024-6387", true, 0.01).await;
    let s = scan(&pool, 0.5, &[]).await.expect("scan");
    assert_eq!(s.raised, 1, "{s:?}");
    let kev = events(&pool, "vulnerability.kev").await;
    assert_eq!(kev.len(), 2);
    assert_eq!(kev[0].state, "resolved");
    assert_eq!(kev[1].state, "open");
    assert!(!kev[1].recovery);
    let summary: String = sqlx::query_scalar(
        "SELECT summary FROM alert_events WHERE kind = 'vulnerability.kev' AND state = 'open'",
    )
    .fetch_one(&pool)
    .await
    .expect("summary");
    assert!(
        summary.starts_with("New: CVE-2024-6387. 2 actively"),
        "{summary}"
    );

    // One is fixed: the open event is updated quietly.
    fix(&pool, web, "CVE-2024-3094").await;
    let s = scan(&pool, 0.5, &[]).await.expect("scan");
    assert_eq!(s.raised, 0);
    assert!(s.updated >= 1, "{s:?}");
    assert_eq!(events(&pool, "vulnerability.kev").await.len(), 2);

    // The other is fixed too: resolved, with a recovery event.
    fix(&pool, web, "CVE-2024-6387").await;
    scan(&pool, 0.5, &[]).await.expect("scan");
    let kev = events(&pool, "vulnerability.kev").await;
    assert_eq!(kev.len(), 3);
    assert_eq!(kev[1].state, "resolved");
    assert!(kev[2].recovery);
    assert_eq!(
        kev[2].title,
        "web01: no actively exploited vulnerabilities (CISA KEV) remain"
    );
    assert_eq!(kev[2].severity, "critical", "recovery keeps the severity");
    // No open problem events are left for the host.
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_events WHERE state <> 'resolved' AND kind LIKE 'vulnerability.%'",
    )
    .fetch_one(&pool)
    .await
    .expect("open");
    assert_eq!(open, 0);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn facts_are_raised_once_per_window(pool: PgPool) {
    let web = host(&pool, "web01").await;
    let db = host(&pool, "db01").await;
    cve(&pool, "CVE-2025-0001", false, 0.0).await;
    cve(&pool, "CVE-2025-0002", false, 0.0).await;
    cve(&pool, "CVE-2025-0003", false, 0.0).await;
    // Seen before the window: not "new".
    finding(&pool, web, "CVE-2025-0001", "curl", "medium", "1 day").await;
    finding(&pool, db, "CVE-2025-0003", "libxml2", "high", "1 day").await;
    rewind(&pool).await;
    // Detected inside the window.
    finding(&pool, web, "CVE-2025-0002", "curl", "high", "5 minutes").await;
    // A fix appeared for an older finding.
    sqlx::query("UPDATE vulnerability_assessments SET fix_available_at = now() - interval '5 minutes' WHERE cve_id = 'CVE-2025-0001'")
        .execute(&pool)
        .await
        .expect("fix available");
    // And another one was remediated.
    fix(&pool, db, "CVE-2025-0003").await;
    // Detected too recently: left for the next window (assessments still
    // committing).
    finding(&pool, db, "CVE-2025-0001", "curl", "low", "10 seconds").await;

    let s = scan(&pool, 0.5, &[]).await.expect("scan");
    assert_eq!(s.facts, 3, "{s:?}");
    let new = events(&pool, "vulnerability.new").await;
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].title, "web01: 1 newly detected vulnerability");
    assert_eq!(new[0].severity, "high");
    assert_eq!(new[0].state, "resolved", "facts are informational");
    assert_eq!(
        events(&pool, "vulnerability.fix_available").await[0].title,
        "web01: 1 vulnerability with a newly available fix"
    );
    assert_eq!(
        events(&pool, "vulnerability.remediated").await[0].title,
        "db01: 1 vulnerability remediated (confirmed by a new assessment)"
    );
    // The window advanced: scanning again raises nothing new.
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").facts, 0);
    assert_eq!(events(&pool, "vulnerability.new").await.len(), 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn reboot_required_until_rebooted(pool: PgPool) {
    let web = host(&pool, "web01").await;
    sqlx::query("UPDATE agents SET reboot_required = true WHERE id = $1")
        .bind(web)
        .execute(&pool)
        .await
        .expect("reboot");
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").raised, 1);
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").raised, 0);
    sqlx::query("UPDATE agents SET reboot_required = false WHERE id = $1")
        .bind(web)
        .execute(&pool)
        .await
        .expect("rebooted");
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").resolved, 1);
    let ev = events(&pool, "host.reboot_required").await;
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0].state, "resolved");
    assert!(ev[1].recovery);
    assert_eq!(ev[1].title, "web01: rebooted");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn failed_service_until_it_runs_again(pool: PgPool) {
    let web = host(&pool, "web01").await;
    let set = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(sql)
                .bind(web)
                .execute(&pool)
                .await
                .expect("services");
        }
    };
    set(
        "INSERT INTO host_services (agent_id, name, description, state) VALUES \
           ($1, 'nginx', 'Web server', 'failed'), ($1, 'backup', '', 'failed'), \
           ($1, 'getty@tty1', 'Getty on tty1', 'failed'), ($1, 'sshd', 'SSH', 'running')",
    )
    .await;
    let ignored = ["getty@*".to_owned(), "ssh".to_owned()];
    let run = || scan(&pool, 0.5, &ignored);
    assert_eq!(run().await.expect("scan").raised, 2);
    assert_eq!(run().await.expect("scan"), Default::default());

    // Each service recovers on its own.
    set("UPDATE host_services SET state = 'running' WHERE agent_id = $1 AND name = 'nginx'").await;
    assert_eq!(run().await.expect("scan").resolved, 1);
    let ev = events(&pool, "host.service_failed").await;
    assert!(
        ev.iter()
            .any(|e| e.title == "web01: service nginx failed" && e.state == "resolved")
    );
    assert!(
        ev.iter()
            .any(|e| e.recovery && e.title == "web01: service nginx is no longer failed")
    );
    // Failing again is a new problem.
    set("UPDATE host_services SET state = 'failed' WHERE agent_id = $1 AND name = 'nginx'").await;
    assert_eq!(run().await.expect("scan").raised, 1);
    // A removed service and a newly ignored one both close.
    set("DELETE FROM host_services WHERE agent_id = $1 AND name = 'backup'").await;
    let all = ["*".to_owned()];
    assert_eq!(scan(&pool, 0.5, &all).await.expect("scan").resolved, 2);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn containers_with_a_problem_raise_and_recover(pool: PgPool) {
    let web = host(&pool, "web01").await;
    let set = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(sql)
                .bind(web)
                .execute(&pool)
                .await
                .expect("containers");
        }
    };
    set(
        "INSERT INTO host_containers (agent_id, container_id, name, image, image_id, state, health) \
         VALUES ($1, 'a', 'shop', 'shop:1', 'x', 'running', 'unhealthy'), \
           ($1, 'b', 'loop', 'loop:1', 'x', 'restarting', NULL), \
           ($1, 'c', 'ok', 'ok:1', 'x', 'running', 'healthy'), \
           ($1, 'd', 'plain', 'plain:1', 'x', 'running', NULL), \
           ($1, 'e', 'old', 'old:1', 'x', 'exited', 'unhealthy')",
    )
    .await;
    let run = || scan(&pool, 0.5, &[]);
    assert_eq!(run().await.expect("scan").raised, 2);
    assert_eq!(run().await.expect("scan"), Default::default());
    // Created again under the same name and still failing: the same alert.
    set("UPDATE host_containers SET container_id = 'a2' WHERE agent_id = $1 AND name = 'shop'")
        .await;
    assert_eq!(run().await.expect("scan"), Default::default());
    // A moment of running or starting between two crashes is no recovery.
    set("UPDATE host_containers SET health = 'healthy' WHERE agent_id = $1 AND name = 'shop'")
        .await;
    set("UPDATE host_containers SET state = 'running' WHERE agent_id = $1 AND name = 'loop'").await;
    assert_eq!(run().await.expect("scan"), Default::default());
    set(
        "UPDATE host_containers SET health = 'starting', since = now() - interval '1 hour' \
         WHERE agent_id = $1 AND name = 'shop'",
    )
    .await;
    assert_eq!(run().await.expect("scan"), Default::default());
    set("UPDATE host_containers SET health = 'healthy' WHERE agent_id = $1 AND name = 'shop'")
        .await;
    set("DELETE FROM host_containers WHERE agent_id = $1 AND name = 'loop'").await;
    assert_eq!(run().await.expect("scan").resolved, 2);
    let ev = events(&pool, "host.container_unhealthy").await;
    assert!(
        ev.iter()
            .any(|e| e.title == "web01: container shop fails its health check")
    );
    assert!(
        ev.iter()
            .any(|e| e.title == "web01: container loop keeps restarting")
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn end_of_life_is_raised_per_item_until_upgraded(pool: PgPool) {
    use invoker_database::repo::agents::{self, HostFilter};
    let web = host(&pool, "web01").await;
    let _ok = host(&pool, "ok01").await;
    sqlx::query(
        "INSERT INTO package_inventory (agent_id, name, arch, epoch, version, release, module) VALUES \
           ($1, 'nodejs', 'x86_64', 1, '18.20.8', '1.module+el9', 'nodejs:18'), \
           ($1, 'npm', 'x86_64', 1, '10.8.2', '1.module+el9', 'nodejs:18'), \
           ($1, 'php', 'x86_64', 0, '8.3.1', '1.module+el9', 'php:8.3')",
    )
    .bind(web)
    .execute(&pool)
    .await
    .expect("packages");
    // Dates relative to today, so the test does not expire.
    sqlx::raw_sql(
        "UPDATE os_lifecycle SET support_ends = current_date - 1 WHERE distro_id = 'rocky' AND release = '9'; \
         UPDATE module_lifecycle SET retired_on = current_date - 1 WHERE module = 'nodejs:18'; \
         UPDATE module_lifecycle SET retired_on = current_date WHERE module = 'php:8.3';",
    )
    .execute(&pool)
    .await
    .expect("dates");
    let s = scan(&pool, 0.5, &[]).await.expect("scan");
    assert_eq!(s.raised, 3, "two hosts with an old OS, one old stream");
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").raised, 0);
    let h = agents::get(&pool, web, 300).await.expect("host").host;
    assert_eq!(h.os_support.as_deref(), Some("ended"));
    assert_eq!(h.retired_modules.0.len(), 1);
    assert_eq!(h.retired_modules.0[0].module, "nodejs:18");

    // The OS is supported for a while longer: only the stream remains.
    sqlx::query(
        "UPDATE os_lifecycle SET support_ends = current_date + 10 WHERE distro_id = 'rocky'",
    )
    .execute(&pool)
    .await
    .expect("dates");
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").resolved, 2);
    let sum = agents::summary(&pool, 300, None).await.expect("summary");
    assert_eq!((sum.end_of_life, sum.support_ending_soon), (1, 2));
    let only = |v| HostFilter {
        end_of_life: Some(v),
        ..HostFilter::default()
    };
    for (v, name) in [(true, "web01"), (false, "ok01")] {
        let page = agents::list(&pool, &only(v), Default::default(), 300, None)
            .await
            .expect("list");
        assert_eq!((page.total, page.items[0].hostname.as_str()), (1, name));
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn every_assessed_release_has_support_dates(pool: PgPool) {
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT d || ' ' || r FROM (VALUES ('rhel','8'),('rhel','9'),('rhel','10'),('rocky','8'),('rocky','9'), \
           ('rocky','10'),('almalinux','8'),('almalinux','9'),('almalinux','10'),('ol','8'),('ol','9'),('ol','10'), \
           ('centos','9'),('centos','10'),('debian','12'),('debian','13'),('ubuntu','22.04'),('ubuntu','24.04'), \
           ('ubuntu','26.04')) v(d, r) \
         WHERE NOT EXISTS (SELECT 1 FROM os_lifecycle l WHERE l.distro_id = d AND l.release = r)",
    )
    .fetch_all(&pool)
    .await
    .expect("query");
    assert!(missing.is_empty(), "{missing:?}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_check_that_fails_twice_raises_one_alert(pool: PgPool) {
    let a = host(&pool, "web01").await;
    let check: Uuid = sqlx::query_scalar(
        "INSERT INTO service_checks (name, probe, severity, updater_name) \
         VALUES ('Web server', '{\"kind\": \"service\", \"name\": \"nginx\"}', 'critical', 'x') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("check");
    let found = async |ok: bool, failures: i16| {
        sqlx::query(
            "INSERT INTO service_check_results (agent_id, check_id, ok, failures, detail) \
             VALUES ($1, $2, $3, $4, 'the service is inactive') \
             ON CONFLICT (agent_id, check_id) DO UPDATE SET ok = $3, failures = $4",
        )
        .bind(a)
        .bind(check)
        .bind(ok)
        .bind(failures)
        .execute(&pool)
        .await
        .expect("result");
    };
    let run = async || scan(&pool, 0.5, &[]).await.expect("scan");
    // systemd calls the same service failed: that alert would say it twice.
    sqlx::query("INSERT INTO host_services (agent_id, name, state) VALUES ($1, 'nginx', 'failed')")
        .bind(a)
        .execute(&pool)
        .await
        .expect("service");

    found(false, 1).await;
    assert_eq!(run().await.raised, 0, "once can be a restart");
    found(false, 2).await;
    assert_eq!(run().await.raised, 1);
    assert_eq!(run().await, ScanStats::default(), "told once");
    let ev = events(&pool, "host.check_failed").await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].title, "web01: check Web server failed");
    assert_eq!(ev[0].severity, "critical");
    assert!(events(&pool, "host.service_failed").await.is_empty());

    // A change of the check reaches its open alert; a new severity is sent.
    sqlx::query("UPDATE service_checks SET name = 'Web'")
        .execute(&pool)
        .await
        .expect("name");
    let s = run().await;
    assert_eq!((s.updated, s.raised), (1, 0));
    sqlx::query("UPDATE service_checks SET severity = 'low'")
        .execute(&pool)
        .await
        .expect("severity");
    assert_eq!(run().await.raised, 1);
    assert_eq!(run().await, ScanStats::default());
    let ev = events(&pool, "host.check_failed").await;
    assert_eq!(
        (ev[0].state.as_str(), ev[1].severity.as_str()),
        ("resolved", "low")
    );
    assert_eq!(ev[1].title, "web01: check Web failed");

    // Without a result nothing is known: the problem stays.
    sqlx::query("DELETE FROM service_check_results")
        .execute(&pool)
        .await
        .expect("delete");
    sqlx::query("DELETE FROM host_services")
        .execute(&pool)
        .await
        .expect("delete");
    assert_eq!(run().await, ScanStats::default());
    found(true, 0).await;
    assert_eq!(run().await.resolved, 1);
    let ev = events(&pool, "host.check_failed").await;
    assert_eq!((ev[1].state.as_str(), ev[2].recovery), ("resolved", true));

    // A check that is switched off ends its alert as well.
    found(false, 2).await;
    assert_eq!(run().await.raised, 1);
    sqlx::query("UPDATE service_checks SET enabled = false")
        .execute(&pool)
        .await
        .expect("off");
    assert_eq!(run().await.resolved, 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_new_check_does_not_end_the_alert_of_a_failed_service(pool: PgPool) {
    let a = host(&pool, "web01").await;
    sqlx::query("INSERT INTO host_services (agent_id, name, state) VALUES ($1, 'nginx', 'failed')")
        .bind(a)
        .execute(&pool)
        .await
        .expect("service");
    assert_eq!(scan(&pool, 0.5, &[]).await.expect("scan").raised, 1);
    sqlx::query(
        "WITH c AS (INSERT INTO service_checks (name, probe, severity, updater_name) \
           VALUES ('Web', '{\"kind\": \"service\", \"name\": \"nginx.service\"}', 'high', 'x') RETURNING id) \
         INSERT INTO service_check_results (agent_id, check_id, ok, failures) SELECT $1, id, false, 1 FROM c",
    )
    .bind(a)
    .execute(&pool)
    .await
    .expect("check");
    assert_eq!(
        scan(&pool, 0.5, &[]).await.expect("scan"),
        ScanStats::default()
    );
}

/// Its old result says nothing when the agent went back to a version that
/// does not know the check.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_log_check_the_agent_cannot_run_raises_nothing(pool: PgPool) {
    let a = host(&pool, "web01").await;
    sqlx::query(
        "WITH c AS (INSERT INTO service_checks (name, probe, severity, updater_name) \
           VALUES ('Log', '{\"kind\": \"log\"}', 'high', 'x') RETURNING id) \
         INSERT INTO service_check_results (agent_id, check_id, ok, failures) SELECT $1, id, false, 2 FROM c",
    )
    .bind(a)
    .execute(&pool)
    .await
    .expect("check");
    let run = async || scan(&pool, 0.5, &[]).await.expect("scan");
    let knows = async |yes: bool| {
        sqlx::query("UPDATE agents SET reads_logs = $1")
            .bind(yes)
            .execute(&pool)
            .await
            .expect("agent");
    };
    assert_eq!(run().await.raised, 0);
    knows(true).await;
    assert_eq!(run().await.raised, 1);
    knows(false).await;
    assert_eq!(run().await.resolved, 1);
}
