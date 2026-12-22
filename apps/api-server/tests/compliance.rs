//! Patch compliance: SLA status per host, aging, remediation, patch
//! results, scope filters, history snapshots and permissions.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req};
use invoker_database::repo::compliance;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

async fn host(pool: &PgPool, name: &str, assessed: bool, criticality: &str, env: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, assessment_state, criticality, environment, reboot_required) \
         VALUES (md5($1), $1, '0.1.0', $2, $3, $4, $1 = 'db-01') RETURNING id",
    )
    .bind(name)
    .bind(assessed.then_some("ok"))
    .bind(criticality)
    .bind(env)
    .fetch_one(pool)
    .await
    .expect("agent")
}

/// One finding. `age` days since detection, SLA due `due` days from now
/// (negative: overdue), resolved `resolved` days ago.
#[allow(clippy::too_many_arguments)]
async fn finding(
    pool: &PgPool,
    agent: Uuid,
    cve: &str,
    risk: &str,
    age: i32,
    due: i32,
    resolved: Option<i32>,
    fix: bool,
) {
    sqlx::query(
        "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, fix_available, \
           state, confidence, distro, distro_version, risk_level, risk_score, first_detected_at, sla_due_at, resolved_at, resolution) \
         VALUES ($1, $2, 'pkg', 'x86_64', '1.0', $6, CASE WHEN $5::int IS NULL THEN 'vulnerable' ELSE 'fixed' END, \
           'high', 'ubuntu', '24.04', $3, 50, now() - make_interval(days => $4), now() + make_interval(days => $7), \
           now() - make_interval(days => $5), CASE WHEN $5::int IS NULL THEN NULL ELSE 'package_updated' END)",
    )
    .bind(agent)
    .bind(cve)
    .bind(risk)
    .bind(age)
    .bind(resolved)
    .bind(fix)
    .bind(due)
    .execute(pool)
    .await
    .expect("finding");
}

#[sqlx::test(migrations = "../../migrations")]
async fn compliance_summary_hosts_and_history(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for (id, kev) in [
        ("CVE-2024-0001", true),
        ("CVE-2024-0002", false),
        ("CVE-2024-0003", false),
    ] {
        sqlx::query("INSERT INTO cves (id, severity, kev) VALUES ($1, 'high', $2)")
            .bind(id)
            .bind(kev)
            .execute(&pool)
            .await
            .expect("cve");
    }
    // web-01: compliant (finding not yet due). db-01: two overdue, one a
    // critical with a fix on a critical host. lab-01: never assessed.
    let web = host(&pool, "web-01", true, "medium", "production").await;
    let db = host(&pool, "db-01", true, "critical", "production").await;
    let _lab = host(&pool, "lab-01", false, "low", "staging").await;
    finding(&pool, web, "CVE-2024-0002", "medium", 3, 20, None, true).await;
    finding(&pool, db, "CVE-2024-0001", "critical", 40, -39, None, true).await;
    finding(&pool, db, "CVE-2024-0002", "high", 100, -90, None, false).await;
    // Resolved: one within SLA (4 days to fix), one late.
    finding(&pool, web, "CVE-2024-0003", "high", 10, 1, Some(6), true).await;
    finding(&pool, db, "CVE-2024-0003", "low", 30, -20, Some(2), true).await;

    // Patch results in the last 30 days: 2 verified, 1 failed on db-01;
    // an older failure does not count. One job per target.
    for (agent, status, ago) in [
        (web, "verified", 1),
        (db, "verified", 2),
        (db, "failed", 3),
        (db, "failed", 45),
    ] {
        let job_status = if status == "verified" {
            "completed"
        } else {
            "failed"
        };
        sqlx::query(
            "WITH j AS (INSERT INTO patch_jobs (name, selection, status, created_by, finished_at) \
               VALUES ('j', '{\"kind\":\"security\"}', $4, (SELECT id FROM users LIMIT 1), \
                       now() - make_interval(days => $3)) RETURNING id) \
             INSERT INTO patch_job_targets (job_id, agent_id, status, finished_at) \
             SELECT j.id, $1, $2, now() - make_interval(days => $3) FROM j",
        )
        .bind(agent)
        .bind(status)
        .bind(ago)
        .bind(job_status)
        .execute(&pool)
        .await
        .expect("target");
    }

    let (s, sum) = h.admin("GET", "/api/v1/compliance/summary", None).await;
    assert_eq!(s, StatusCode::OK, "{sum}");
    let n = |k: &str| sum[k].as_i64().unwrap_or(-1);
    assert_eq!(
        (n("hosts"), n("hosts_assessed"), n("hosts_compliant")),
        (3, 2, 1)
    );
    assert_eq!(sum["compliance_percent"], 50.0);
    assert_eq!((n("open_findings"), n("kev_open"), n("overdue")), (3, 1, 2));
    assert_eq!((n("overdue_critical"), n("overdue_high")), (1, 1));
    assert_eq!(
        (
            n("age_0_7"),
            n("age_8_30"),
            n("age_31_90"),
            n("age_over_90")
        ),
        (1, 0, 1, 1)
    );
    assert_eq!(n("unpatched_critical_assets"), 1);
    assert_eq!(n("reboot_pending"), 1);
    assert_eq!(
        (n("remediated_30d"), n("remediated_within_sla_30d")),
        (2, 1)
    );
    assert_eq!(sum["mean_days_to_remediate_90d"], 16.0);
    assert_eq!(
        (
            n("patch_targets_30d"),
            n("patch_targets_succeeded_30d"),
            n("patch_targets_failed_30d")
        ),
        (3, 2, 1)
    );
    assert_eq!(sum["patch_success_percent_30d"], 66.7);
    assert_eq!(n("patch_jobs_failed_30d"), 1);

    // Scope: staging has only the unassessed host, so no percentage.
    let (_, st) = h
        .admin(
            "GET",
            "/api/v1/compliance/summary?environment=staging",
            None,
        )
        .await;
    assert_eq!(
        (st["hosts"].as_i64(), st["hosts_assessed"].as_i64()),
        (Some(1), Some(0))
    );
    assert_eq!(st["compliance_percent"], Value::Null);
    let (s, _) = h
        .admin(
            "GET",
            "/api/v1/compliance/summary?environment=Bad%20Env",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // Hosts: least compliant first; unassessed has no verdict.
    let (_, hosts) = h.admin("GET", "/api/v1/compliance/hosts", None).await;
    let rows = hosts["items"].as_array().expect("items");
    assert_eq!(rows[0]["hostname"], "db-01");
    assert_eq!(
        (rows[0]["compliant"].clone(), rows[0]["overdue"].as_i64()),
        (json!(false), Some(2))
    );
    assert!(rows[0]["oldest_overdue_since"].is_string());
    let lab = rows
        .iter()
        .find(|r| r["hostname"] == "lab-01")
        .expect("lab");
    assert_eq!(lab["compliant"], Value::Null);

    // History from snapshots; a second snapshot the same day replaces it.
    compliance::snapshot(&pool).await.expect("snap");
    finding(&pool, web, "CVE-2024-0001", "critical", 5, -1, None, true).await;
    assert_eq!(compliance::snapshot(&pool).await.expect("snap"), 3);
    sqlx::query(
        "INSERT INTO host_compliance_daily (day, agent_id, compliant, assessed, open_findings, overdue_findings, \
           risk_critical, risk_high, kev_findings, reboot_required) \
         VALUES ((now() AT TIME ZONE 'UTC')::date - 1, $1, true, true, 1, 0, 0, 0, 0, false)",
    )
    .bind(web)
    .execute(&pool)
    .await
    .expect("yesterday");
    let (s, hist) = h
        .admin(
            "GET",
            "/api/v1/compliance/history?days=7&environment=production",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{hist}");
    let pts = hist.as_array().expect("points");
    assert_eq!(pts.len(), 2);
    assert_eq!(
        (
            pts[0]["hosts"].as_i64(),
            pts[0]["compliance_percent"].as_f64()
        ),
        (Some(1), Some(100.0))
    );
    assert_eq!(
        (
            pts[1]["hosts"].as_i64(),
            pts[1]["hosts_compliant"].as_i64(),
            pts[1]["overdue_findings"].as_i64()
        ),
        (Some(2), Some(0), Some(3))
    );
    let (s, _) = h
        .admin("GET", "/api/v1/compliance/history?days=0", None)
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // Needs reports.read.
    let (s, _) = json_req(&h.app, "GET", "/api/v1/compliance/summary", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
