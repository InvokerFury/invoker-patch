//! Fleet gauges against a real database: the rendered Prometheus output
//! carries agent, vulnerability, compliance, intelligence and patch values.

use invoker_worker::fleet_metrics::{Settings, refresh};
use metrics_exporter_prometheus::PrometheusBuilder;
use sqlx::PgPool;

fn value(rendered: &str, series: &str) -> Option<f64> {
    rendered
        .lines()
        .find(|l| l.starts_with(series) && l[series.len()..].starts_with(' '))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn gauges_describe_the_fleet(pool: PgPool) {
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .expect("recorder");

    let os: i32 = sqlx::query_scalar(
        "INSERT INTO operating_systems (distro_id, version_id, name, family) \
         VALUES ('rocky', '9.4', 'Rocky Linux', 'rpm') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("os");
    for (name, seen, reboot) in [("web-1", true, true), ("web-2", false, false)] {
        sqlx::query(
            "INSERT INTO agents (machine_id, hostname, agent_version, operating_system_id, \
               package_manager, last_seen_at, reboot_required) \
             VALUES (md5($1), $1, '0.1.0', $2, 'dnf', CASE WHEN $3 THEN now() END, $4)",
        )
        .bind(name)
        .bind(os)
        .bind(seen)
        .bind(reboot)
        .execute(&pool)
        .await
        .expect("agent");
    }

    sqlx::query(
        "INSERT INTO cve_sources (provider, display_name, interval_secs) \
         VALUES ('cisa_kev', 'CISA KEV', 3600) ON CONFLICT (provider) DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("source");

    refresh(
        &pool,
        Settings {
            offline_after_secs: 300,
            stale_after_intervals: 3,
        },
    )
    .await
    .expect("refresh");

    let out = handle.render();
    assert_eq!(
        value(&out, r#"invoker_agents{state="online"}"#),
        Some(1.0),
        "{out}"
    );
    assert_eq!(value(&out, r#"invoker_agents{state="offline"}"#), Some(1.0));
    assert_eq!(value(&out, r#"invoker_agents{state="revoked"}"#), Some(0.0));
    assert_eq!(value(&out, "invoker_hosts_reboot_required"), Some(1.0));
    assert_eq!(
        value(&out, r#"invoker_open_findings{risk="critical"}"#),
        Some(0.0)
    );
    assert_eq!(
        value(&out, r#"invoker_patch_jobs{status="running"}"#),
        Some(0.0)
    );
    assert_eq!(
        value(&out, r#"invoker_patch_targets{status="verified"}"#),
        Some(0.0)
    );
    // An enabled source that never synchronised is stale and has no age.
    assert_eq!(
        value(&out, r#"invoker_intel_source_stale{provider="cisa_kev"}"#),
        Some(1.0),
        "{out}"
    );
    assert!(
        value(
            &out,
            r#"invoker_intel_source_age_seconds{provider="cisa_kev"}"#
        )
        .is_none_or(f64::is_nan)
    );
    // No host assessed yet: no compliance value rather than a made-up one.
    assert_eq!(value(&out, "invoker_hosts_assessed"), Some(0.0));
    assert!(
        value(&out, "invoker_compliance_ratio").is_none_or(f64::is_nan),
        "{out}"
    );
}
