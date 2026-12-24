//! Vulnerability assessment against a real database: findings, evidence,
//! resolution only after the inventory changes, and request bookkeeping.

use invoker_database::repo::vulns;
use invoker_vulnerability_engine::risk::Sla;
use invoker_worker::assess;
use sqlx::PgPool;
use sqlx::types::Uuid;

async fn host(pool: &PgPool, distro: &str, version: &str, family: &str, kernel: &str) -> Uuid {
    let os: i32 = sqlx::query_scalar(
        "INSERT INTO operating_systems (distro_id, version_id, name, family) VALUES ($1, $2, $1, $3) \
         ON CONFLICT (distro_id, version_id) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(distro)
    .bind(version)
    .bind(family)
    .fetch_one(pool)
    .await
    .expect("os");
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, operating_system_id, kernel_version) \
         VALUES (md5(random()::text), $1, '0.1.0', $2, $3) RETURNING id",
    )
    .bind(format!("{distro}-{version}"))
    .bind(os)
    .bind(kernel)
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn install(pool: &PgPool, agent: Uuid, name: &str, epoch: i32, version: &str, release: &str) {
    sqlx::query(
        "INSERT INTO package_inventory (agent_id, name, arch, epoch, version, release) \
         VALUES ($1, $2, 'x86_64', $3, $4, $5)",
    )
    .bind(agent)
    .bind(name)
    .bind(epoch)
    .bind(version)
    .bind(release)
    .execute(pool)
    .await
    .expect("package");
}

async fn advisory(
    pool: &PgPool,
    id: &str,
    distro: &str,
    release: &str,
    package: &str,
    fixed: Option<&str>,
    cves: &[&str],
) {
    for c in cves {
        sqlx::query("INSERT INTO cves (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(c)
            .execute(pool)
            .await
            .expect("cve");
    }
    sqlx::query(
        "INSERT INTO vendor_advisories (id, kind, source, cve_ids) VALUES ($1, 'security', 'osv_rocky', $2) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(cves)
    .execute(pool)
    .await
    .expect("advisory");
    sqlx::query(
        "INSERT INTO advisory_packages (advisory_id, distro, distro_version, package, fixed_version) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(distro)
    .bind(release)
    .bind(package)
    .bind(fixed)
    .execute(pool)
    .await
    .expect("advisory package");
}

async fn open_findings(pool: &PgPool, agent: Uuid) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT cve_id, package, state FROM vulnerability_assessments \
         WHERE agent_id = $1 AND resolved_at IS NULL ORDER BY cve_id, package",
    )
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("findings")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn assessment_lifecycle(pool: PgPool) {
    advisory(
        &pool,
        "RLSA-1",
        "rocky",
        "9",
        "openssl-libs",
        Some("1:3.0.7-28.el9_4"),
        &["CVE-2024-0001", "CVE-2024-0002"],
    )
    .await;
    advisory(
        &pool,
        "RLSA-2",
        "rocky",
        "9",
        "bash",
        Some("5.1.8-9.el9"),
        &["CVE-2024-0003"],
    )
    .await;
    advisory(
        &pool,
        "RLSA-3",
        "rocky",
        "9",
        "glibc",
        None,
        &["CVE-2024-0004"],
    )
    .await;
    let rocky = host(&pool, "rocky", "9.4", "rpm", "5.14.0-427.el9.x86_64").await;
    install(&pool, rocky, "openssl-libs", 1, "3.0.7", "27.el9").await;
    install(&pool, rocky, "bash", 0, "5.1.8", "9.el9").await; // already fixed (backport build)
    install(&pool, rocky, "glibc", 0, "2.34", "100.el9").await;

    // New hosts are due right after enrollment.
    assert_eq!(
        assess::drain(&pool, &Sla::default()).await.expect("drain"),
        1
    );
    let open = open_findings(&pool, rocky).await;
    assert_eq!(
        open,
        [
            (
                "CVE-2024-0001".into(),
                "openssl-libs".into(),
                "vulnerable".into()
            ),
            (
                "CVE-2024-0002".into(),
                "openssl-libs".into(),
                "vulnerable".into()
            ),
            ("CVE-2024-0004".into(), "glibc".into(), "vulnerable".into()),
        ]
    );
    let (state, count, cves, due): (Option<String>, i32, i32, bool) = sqlx::query_as(
        "SELECT assessment_state, vulnerability_count, cve_count, assessment_requested_at IS NOT NULL \
         FROM agents WHERE id = $1",
    )
    .bind(rocky)
    .fetch_one(&pool)
    .await
    .expect("agent");
    assert_eq!(
        (state.as_deref(), count, cves, due),
        (Some("ok"), 3, 3, false)
    );

    // Evidence and source data come back through the read model.
    let page = vulns::list_for_host(
        &pool,
        rocky,
        &vulns::VulnFilter::default(),
        invoker_database::PageRequest {
            limit: 50,
            offset: 0,
        },
    )
    .await
    .expect("list");
    let ssl = page
        .items
        .iter()
        .find(|v| v.cve_id == "CVE-2024-0001")
        .expect("finding");
    assert_eq!(ssl.fixed_version.as_deref(), Some("1:3.0.7-28.el9_4"));
    assert_eq!(ssl.confidence, "high");
    assert_eq!(ssl.evidence.0[0]["advisory_id"], "RLSA-1");
    assert_eq!(ssl.evidence.0[0]["verdict"], "installed_older");
    let glibc = page
        .items
        .iter()
        .find(|v| v.package == "glibc")
        .expect("glibc");
    assert!(!glibc.fix_available);

    // Nothing is due: draining does no work and findings are unchanged.
    assert_eq!(
        assess::drain(&pool, &Sla::default()).await.expect("drain"),
        0
    );

    // The package is updated on the host; the next assessment resolves the
    // openssl findings from the inventory, not from any job result.
    sqlx::query("UPDATE package_inventory SET release = '28.el9_4' WHERE agent_id = $1 AND name = 'openssl-libs'")
        .bind(rocky)
        .execute(&pool)
        .await
        .expect("update");
    sqlx::query("DELETE FROM package_inventory WHERE agent_id = $1 AND name = 'glibc'")
        .bind(rocky)
        .execute(&pool)
        .await
        .expect("remove");
    vulns::request(&pool, rocky).await.expect("request");
    assert_eq!(
        assess::drain(&pool, &Sla::default()).await.expect("drain"),
        1
    );
    assert!(open_findings(&pool, rocky).await.is_empty());
    let resolutions: Vec<(String, String)> = sqlx::query_as(
        "SELECT cve_id, resolution FROM vulnerability_assessments WHERE agent_id = $1 AND state = 'fixed' \
         ORDER BY cve_id",
    )
    .bind(rocky)
    .fetch_all(&pool)
    .await
    .expect("resolved");
    assert_eq!(
        resolutions,
        [
            ("CVE-2024-0001".into(), "package_updated".into()),
            ("CVE-2024-0002".into(), "package_updated".into()),
            ("CVE-2024-0004".into(), "package_removed".into()),
        ]
    );
    let s = vulns::summary(&pool, None).await.expect("summary");
    assert_eq!((s.findings, s.resolved_30d, s.hosts_assessed), (0, 3, 1));

    // A downgrade brings the finding back as a new detection.
    sqlx::query("UPDATE package_inventory SET release = '27.el9' WHERE agent_id = $1 AND name = 'openssl-libs'")
        .bind(rocky)
        .execute(&pool)
        .await
        .expect("downgrade");
    vulns::request(&pool, rocky).await.expect("request");
    assess::drain(&pool, &Sla::default()).await.expect("drain");
    assert_eq!(open_findings(&pool, rocky).await.len(), 2);
    let hosts = vulns::affected_hosts(
        &pool,
        "CVE-2024-0001",
        invoker_database::PageRequest {
            limit: 10,
            offset: 0,
        },
        None,
    )
    .await
    .expect("affected");
    assert_eq!(hosts.total, 1);
    assert_eq!(hosts.items[0].hostname, "rocky-9.4");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn unsupported_and_missing_data_are_reported_not_hidden(pool: PgPool) {
    let arch = host(&pool, "arch", "rolling", "rpm", "6.9").await;
    let alma = host(&pool, "almalinux", "9.4", "rpm", "5.14").await;
    install(&pool, alma, "bash", 0, "5.1.8", "6.el9").await;
    assert_eq!(
        assess::drain(&pool, &Sla::default()).await.expect("drain"),
        2
    );
    let states: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT hostname, assessment_state FROM agents ORDER BY hostname")
            .fetch_all(&pool)
            .await
            .expect("agents");
    assert_eq!(
        states,
        [
            ("almalinux-9.4".into(), Some("no_data".into())),
            ("arch-rolling".into(), Some("unsupported".into())),
        ]
    );
    let s = vulns::summary(&pool, None).await.expect("summary");
    assert_eq!((s.hosts_assessed, s.hosts_unassessed), (0, 2));
    let _ = arch;
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn request_during_a_run_is_not_lost(pool: PgPool) {
    let h = host(&pool, "rocky", "9.4", "rpm", "5.14").await;
    let claims = vulns::claim_due(&pool, 10, 600).await.expect("claim");
    assert_eq!(claims.len(), 1);
    // Leased hosts are not handed out twice.
    assert!(
        vulns::claim_due(&pool, 10, 600)
            .await
            .expect("claim")
            .is_empty()
    );
    // New inventory arrives while the run is in progress.
    sqlx::query(
        "UPDATE agents SET assessment_requested_at = now() + interval '1 second' WHERE id = $1",
    )
    .bind(h)
    .execute(&pool)
    .await
    .expect("request");
    assess::assess_host(&pool, &claims[0], &Sla::default())
        .await
        .expect("assess");
    let due: bool =
        sqlx::query_scalar("SELECT assessment_requested_at IS NOT NULL FROM agents WHERE id = $1")
            .bind(h)
            .fetch_one(&pool)
            .await
            .expect("due");
    assert!(due, "the newer request stays queued");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn findings_are_risk_scored_with_explanations(pool: PgPool) {
    advisory(
        &pool,
        "RLSA-9",
        "rocky",
        "9",
        "openssl-libs",
        Some("1:3.0.7-28.el9_4"),
        &["CVE-2024-0009"],
    )
    .await;
    let h = host(&pool, "rocky", "9.4", "rpm", "5.14").await;
    install(&pool, h, "openssl-libs", 1, "3.0.7", "27.el9").await;
    assess::drain(&pool, &Sla::default()).await.expect("drain");
    let risk = |pool: PgPool| async move {
        sqlx::query_as::<_, (Option<i16>, Option<String>, serde_json::Value)>(
            "SELECT risk_score, risk_level, risk_factors FROM vulnerability_assessments WHERE cve_id = 'CVE-2024-0009'",
        )
        .fetch_one(&pool)
        .await
        .expect("risk")
    };
    let (score, level, factors) = risk(pool.clone()).await;
    assert_eq!((score, level.as_deref()), (Some(24), Some("low")));
    assert_eq!(factors[0]["factor"], "severity_unknown");

    // The vendor rates the advisory before NVD scores the CVE.
    sqlx::query("UPDATE vendor_advisories SET severity = 'important' WHERE id = 'RLSA-9'")
        .execute(&pool)
        .await
        .expect("vendor severity");
    vulns::rescore_host(&pool, h, &Sla::default())
        .await
        .expect("rescore");
    let (score, level, factors) = risk(pool.clone()).await;
    assert_eq!((score, level.as_deref()), (Some(42), Some("medium")));
    assert_eq!(factors[0]["factor"], "vendor_severity");

    // NVD scores it and CISA lists it as exploited: the rescore reflects it.
    sqlx::query("UPDATE cves SET cvss_score = 9.8, severity = 'critical', kev = true WHERE id = 'CVE-2024-0009'")
        .execute(&pool)
        .await
        .expect("intel");
    let s = vulns::rescore_all(&pool, &Sla::default())
        .await
        .expect("rescore");
    assert_eq!((s.scored, s.changed), (1, 1));
    let (score, level, factors) = risk(pool.clone()).await;
    assert_eq!((score, level.as_deref()), (Some(84), Some("critical")));
    let keys: Vec<&str> = factors
        .as_array()
        .expect("factors")
        .iter()
        .filter_map(|f| f["factor"].as_str())
        .collect();
    assert_eq!(keys, ["cvss", "kev"]);
    // Unchanged inputs write nothing.
    assert_eq!(
        vulns::rescore_all(&pool, &Sla::default())
            .await
            .expect("rescore")
            .changed,
        0
    );

    // Host context: a low-criticality host lowers the score.
    assert!(
        vulns::set_host_context(&pool, h, Some("low"), None)
            .await
            .expect("context")
    );
    vulns::rescore_host(&pool, h, &Sla::default())
        .await
        .expect("rescore");
    let (score, _, _) = risk(pool.clone()).await;
    assert_eq!(score, Some(74));
    let (max, crit, high): (i16, i32, i32) = sqlx::query_as(
        "SELECT max_risk_score, risk_critical_count, risk_high_count FROM agents WHERE id = $1",
    )
    .bind(h)
    .fetch_one(&pool)
    .await
    .expect("agent");
    assert_eq!((max, crit, high), (74, 0, 1));
}

/// Re-assessing a host whose packages and advisories did not change must not
/// rewrite its findings or evidence (at thousands of findings per host this
/// was the main database cost), while "last detected" still moves forward.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn unchanged_reassessment_writes_nothing(pool: PgPool) {
    advisory(
        &pool,
        "RLSA-9",
        "rocky",
        "9",
        "openssl-libs",
        Some("1:3.0.7-28.el9_4"),
        &["CVE-2024-0101", "CVE-2024-0102"],
    )
    .await;
    advisory(
        &pool,
        "RLSA-10",
        "rocky",
        "9",
        "glibc",
        None,
        &["CVE-2024-0103"],
    )
    .await;
    let h = host(&pool, "rocky", "9.4", "rpm", "5.14.0-427.el9.x86_64").await;
    install(&pool, h, "openssl-libs", 1, "3.0.7", "27.el9").await;
    install(&pool, h, "glibc", 0, "2.34", "100.el9").await;
    assert_eq!(
        assess::drain(&pool, &Sla::default()).await.expect("drain"),
        1
    );
    assert_eq!(open_findings(&pool, h).await.len(), 3);

    // Row versions (xmin) change on every write; capture them.
    let snapshot = |pool: PgPool| async move {
        let f: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, xmin::text FROM vulnerability_assessments WHERE agent_id = $1 ORDER BY id",
        )
        .bind(h)
        .fetch_all(&pool)
        .await
        .expect("findings");
        let e: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT e.assessment_id, e.advisory_id, e.xmin::text FROM vulnerability_evidence e \
             JOIN vulnerability_assessments v ON v.id = e.assessment_id WHERE v.agent_id = $1 \
             ORDER BY 1, 2",
        )
        .bind(h)
        .fetch_all(&pool)
        .await
        .expect("evidence");
        (f, e)
    };
    let before = snapshot(pool.clone()).await;
    assert!(!before.1.is_empty(), "evidence recorded");
    let assessed_before: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT assessed_at FROM agents WHERE id = $1")
            .bind(h)
            .fetch_one(&pool)
            .await
            .expect("at");

    vulns::request(&pool, h).await.expect("request");
    assert_eq!(
        assess::drain(&pool, &Sla::default()).await.expect("drain"),
        1
    );
    assert_eq!(
        snapshot(pool.clone()).await,
        before,
        "unchanged host rewrote rows"
    );

    // "Last detected" of open findings follows the latest successful assessment.
    let (last, assessed): (time::OffsetDateTime, time::OffsetDateTime) = sqlx::query_as(
        "SELECT max(GREATEST(v.last_detected_at, a.assessed_at)), a.assessed_at FROM vulnerability_assessments v \
         JOIN agents a ON a.id = v.agent_id WHERE v.agent_id = $1 GROUP BY a.assessed_at",
    )
    .bind(h)
    .fetch_one(&pool)
    .await
    .expect("last");
    assert!(Some(assessed) > assessed_before);
    assert_eq!(last, assessed);

    // A real change still updates the affected finding and its evidence.
    sqlx::query(
        "UPDATE advisory_packages SET fixed_version = '2.34-101.el9' WHERE advisory_id = 'RLSA-10'",
    )
    .execute(&pool)
    .await
    .expect("fix published");
    vulns::request(&pool, h).await.expect("request");
    assess::drain(&pool, &Sla::default()).await.expect("drain");
    let after = snapshot(pool.clone()).await;
    assert_ne!(after, before, "changed advisory was not applied");
    let glibc: (bool, Option<String>) = sqlx::query_as(
        "SELECT fix_available, fixed_version FROM vulnerability_assessments WHERE agent_id = $1 AND package = 'glibc'",
    )
    .bind(h)
    .fetch_one(&pool)
    .await
    .expect("glibc");
    assert!(glibc.0);
    assert_eq!(glibc.1.as_deref(), Some("2.34-101.el9"));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn module_streams_come_from_titles_and_the_inventory(pool: PgPool) {
    for (id, stream, fixed) in [
        ("RLSA-20", "20", "1:20.18.2-1.module+el9.5.0+1+a"),
        ("RLSA-22", "22", "1:22.13.1-1.module+el9.5.0+2+b"),
    ] {
        advisory(
            &pool,
            id,
            "rocky",
            "9",
            "nodejs",
            Some(fixed),
            &["CVE-2026-0001"],
        )
        .await;
        sqlx::query("UPDATE vendor_advisories SET summary = $2 WHERE id = $1")
            .bind(id)
            .bind(format!("Important: nodejs:{stream} security update"))
            .execute(&pool)
            .await
            .expect("title");
    }
    let mut hosts = Vec::new();
    for (stream, version) in [("nodejs:20", "20.18.2"), ("nodejs:22", "22.12.0")] {
        let h = host(&pool, "rocky", "9.5", "rpm", "5.14.0-503.el9.x86_64").await;
        install(&pool, h, "nodejs", 1, version, "1.module+el9.5.0+1+a").await;
        sqlx::query("UPDATE package_inventory SET module = $2 WHERE agent_id = $1")
            .bind(h)
            .bind(stream)
            .execute(&pool)
            .await
            .expect("module");
        hosts.push(h);
    }
    assess::drain(&pool, &Sla::default()).await.expect("drain");
    assert!(
        open_findings(&pool, hosts[0]).await.is_empty(),
        "nodejs:20 is fixed in its own stream"
    );
    assert_eq!(
        open_findings(&pool, hosts[1]).await,
        [("CVE-2026-0001".into(), "nodejs".into(), "vulnerable".into())],
        "the lower nodejs:20 fix does not cover nodejs:22"
    );
}
