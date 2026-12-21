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
         ON CONFLICT (distro_id, version_id) DO UPDATE SET name = EXCLUDED.name RETURNING id",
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

    let s = scan(&pool, 0.5).await.expect("scan");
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
    assert_eq!(scan(&pool, 0.5).await.expect("scan"), ScanStats::default());
    let occurrences: i32 = sqlx::query_scalar("SELECT max(occurrences) FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("n");
    assert_eq!(occurrences, 1);

    // CISA adds the second CVE to KEV: material change, a new event
    // replaces the old one (which is closed without a recovery).
    cve(&pool, "CVE-2024-6387", true, 0.01).await;
    let s = scan(&pool, 0.5).await.expect("scan");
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
    let s = scan(&pool, 0.5).await.expect("scan");
    assert_eq!(s.raised, 0);
    assert!(s.updated >= 1, "{s:?}");
    assert_eq!(events(&pool, "vulnerability.kev").await.len(), 2);

    // The other is fixed too: resolved, with a recovery event.
    fix(&pool, web, "CVE-2024-6387").await;
    scan(&pool, 0.5).await.expect("scan");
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

    let s = scan(&pool, 0.5).await.expect("scan");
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
    assert_eq!(scan(&pool, 0.5).await.expect("scan").facts, 0);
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
    assert_eq!(scan(&pool, 0.5).await.expect("scan").raised, 1);
    assert_eq!(scan(&pool, 0.5).await.expect("scan").raised, 0);
    sqlx::query("UPDATE agents SET reboot_required = false WHERE id = $1")
        .bind(web)
        .execute(&pool)
        .await
        .expect("rebooted");
    assert_eq!(scan(&pool, 0.5).await.expect("scan").resolved, 1);
    let ev = events(&pool, "host.reboot_required").await;
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0].state, "resolved");
    assert!(ev[1].recovery);
    assert_eq!(ev[1].title, "web01: rebooted");
}
