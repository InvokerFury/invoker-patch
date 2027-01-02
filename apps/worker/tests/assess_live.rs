//! Assessment of real agent reports against really synchronised advisories.
//!
//! Ignored by default: CI runs it after syncing distribution advisories and
//! collecting inventories inside distribution containers.
//!
//! ```text
//! DATABASE_URL=postgres://... ASSESS_REPORTS=dir-with-*.json \
//!   cargo test -p invoker-worker --test assess_live -- --ignored --nocapture
//! ```
//!
//! Each report is ingested through the same code path as an agent upload,
//! assessed, and compared with the security updates the host's own package
//! manager reports: a package the vendor marks as a pending security fix
//! should normally have a finding.

use std::collections::BTreeSet;

use invoker_agent_protocol::facts::InventoryReport;
use invoker_database::repo::{inventory, vulns};
use invoker_vulnerability_engine::risk::Sla;
use invoker_worker::assess;
use sqlx::PgPool;

#[tokio::test]
#[ignore = "needs synchronised advisories and agent reports (CI job assess-live)"]
async fn real_reports_are_assessed() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let dir = std::env::var("ASSESS_REPORTS").expect("ASSESS_REPORTS");
    let min_coverage: f64 = std::env::var("ASSESS_MIN_COVERAGE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.6);
    let pool = PgPool::connect(&url).await.expect("connect");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("reports dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no reports in {dir}");

    for path in files {
        let report: InventoryReport =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse report");
        report.validate().expect("valid report");
        let name = path
            .file_stem()
            .expect("stem")
            .to_string_lossy()
            .into_owned();
        let agent: sqlx::types::Uuid = sqlx::query_scalar(
            "WITH known AS (SELECT id FROM agents WHERE machine_id = md5($1)), \
               added AS (INSERT INTO agents (machine_id, hostname, agent_version) SELECT md5($1), $1, 'ci' \
                 WHERE NOT EXISTS (SELECT 1 FROM known) RETURNING id) \
             SELECT id FROM known UNION ALL SELECT id FROM added LIMIT 1",
        )
        .bind(&name)
        .fetch_one(&pool)
        .await
        .expect("agent");
        let mut tx = pool.begin().await.expect("tx");
        inventory::apply_report(&mut tx, agent, &report, None)
            .await
            .expect("ingest");
        tx.commit().await.expect("commit");
        vulns::request(&pool, agent).await.expect("request");
        assess::drain(&pool, &Sla::default()).await.expect("assess");

        let (state, detail, open, cves): (Option<String>, Option<String>, i32, i32) = sqlx::query_as(
            "SELECT assessment_state, assessment_detail, vulnerability_count, cve_count FROM agents WHERE id = $1",
        )
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("agent state");
        let flagged: BTreeSet<String> = sqlx::query_scalar(
            "SELECT DISTINCT package FROM vulnerability_assessments \
             WHERE agent_id = $1 AND resolved_at IS NULL AND fix_available AND NOT fix_requires_subscription",
        )
        .bind(agent)
        .fetch_all(&pool)
        .await
        .expect("flagged")
        .into_iter()
        .collect();
        // Security updates the package manager links to a CVE-bearing
        // vendor advisory (RPM) or ships from the security pocket (APT).
        let expected: BTreeSet<String> = report
            .updates
            .iter()
            .filter(|u| u.security && u.installed.is_some())
            .map(|u| u.name.clone())
            .filter(|n| n != "linux-libc-dev" && !n.starts_with("ca-certificates") && n != "tzdata")
            .collect();
        let covered = expected.intersection(&flagged).count();
        let extra: Vec<&String> = flagged.difference(&expected).collect();
        println!(
            "{name}: state={state:?} findings={open} cves={cves} | {detail}\n  pending security updates={} with findings={} findings without a pending update={}",
            expected.len(),
            covered,
            extra.len(),
            detail = detail.unwrap_or_default(),
        );
        let missing: Vec<&String> = expected.difference(&flagged).take(10).collect();
        if !missing.is_empty() {
            println!("  pending security updates without a finding (first 10): {missing:?}");
            // Show what was compared, so a miss can be diagnosed from the log.
            for name in missing.iter().take(5) {
                let installed = report
                    .updates
                    .iter()
                    .find(|u| &&u.name == name)
                    .map(|u| format!("{:?} -> {}", u.installed, u.version))
                    .unwrap_or_default();
                let fixes: Vec<(String, Option<String>)> = sqlx::query_as(
                    "SELECT advisory_id, fixed_version FROM advisory_packages \
                     WHERE package = $1 ORDER BY advisory_id DESC LIMIT 3",
                )
                .bind(name.as_str())
                .fetch_all(&pool)
                .await
                .unwrap_or_default();
                println!("    {name}: update {installed}; latest advisories {fixes:?}");
            }
        }
        if !extra.is_empty() {
            println!(
                "  findings with a fix but no pending update (first 10): {:?}",
                &extra[..extra.len().min(10)]
            );
        }
        assert_eq!(state.as_deref(), Some("ok"), "{name} was not assessed");
        if expected.len() >= 5 {
            let ratio = covered as f64 / expected.len() as f64;
            assert!(
                ratio >= min_coverage,
                "{name}: only {covered} of {} pending security updates have a finding",
                expected.len()
            );
        }
    }
}
