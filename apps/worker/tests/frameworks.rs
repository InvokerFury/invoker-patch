//! Evidence that the worker collects: per customer, only when it is due, and
//! gone after its retention.

use invoker_config::RetentionConfig;
use invoker_database::scope;
use invoker_worker::{frameworks, retention};
use sqlx::PgPool;
use uuid::Uuid;

const OTHER: Uuid = Uuid::from_u128(0xb0);

async fn figure(pool: &PgPool, tenant: Uuid, collector: &str, label: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT f->>'value' FROM evidence e, jsonb_array_elements(e.facts) f \
         WHERE e.tenant_id = $1 AND e.collector = $2 AND f->>'label' = $3",
    )
    .bind(tenant)
    .bind(collector)
    .bind(label)
    .fetch_optional(pool)
    .await
    .expect("figure")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn evidence_covers_its_own_customer_only(pool: PgPool) {
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'Other')")
        .bind(OTHER)
        .execute(&pool)
        .await
        .expect("customer");
    for (tenant, hosts) in [(scope::DEFAULT_TENANT, 3), (OTHER, 1)] {
        sqlx::query(
            "INSERT INTO agents (tenant_id, machine_id, hostname, agent_version, package_manager, updates_refreshed_at, \
               security_update_count, assessment_state, assessed_at, last_inventory_at) \
             SELECT $1, md5($1::text || n), 'web-' || n, '0.7.0', 'dnf', now(), 2, 'ok', now(), now() FROM generate_series(1, $2) n",
        )
        .bind(tenant)
        .bind(hosts)
        .execute(&pool)
        .await
        .expect("hosts");
    }
    for sql in [
        "INSERT INTO host_metrics_latest (agent_id, sampled_at, sample, cpu, memory, disk, disk_mount) SELECT id, now(), '{}', 1, 1, 1, '/' FROM agents",
        "INSERT INTO host_metrics_hourly (agent_id, hour, samples, cpu_sum, cpu_max, iowait_sum, steal_sum, load1_sum, memory_sum, memory_max, disk_read_sum, disk_write_sum, net_rx_sum, net_tx_sum) \
         SELECT id, date_trunc('hour', now()), 2, 50, 30, 0, 0, 0, 80, 41, 0, 0, 0, 0 FROM agents",
        // Two disks run out, and what is off or gone is not under watch.
        "INSERT INTO host_filesystem_forecast (agent_id, mount_point, status, used_bytes, available_bytes, history_days, full_earliest, full_at) \
         SELECT id, m, s, 1, 0, 9, t, t FROM agents, (VALUES ('/', 'full', NULL), ('/var', 'filling', now() + interval '5 days'), \
         ('/srv', 'not_soon', NULL)) v(m, s, t) WHERE hostname = 'web-1'",
        "INSERT INTO external_checks (tenant_id, name, target, severity, interval_secs, updater_name, state, checked_at, expires_at, enabled) \
         SELECT id, 'old shop', '{\"kind\": \"certificate\"}', 'high', 300, 'x', 'failing', now(), now() - interval '9 days', false FROM tenants",
        "INSERT INTO benchmark_scans (agent_id, profile, status, finished_at, score, passed, failed) SELECT id, 'cis_level1_server', 'completed', now(), 71.25, 5, 2 FROM agents",
        "INSERT INTO external_checks (tenant_id, name, target, severity, interval_secs, updater_name, state, checked_at, expires_at) \
         SELECT id, 'shop', '{\"kind\": \"certificate\"}', 'high', 300, 'x', 'ok', now(), now() + interval '9 days' FROM tenants",
        "INSERT INTO snmp_devices (tenant_id, name, access, secret, severity, interval_secs, updater_name, state, answered_at) \
         SELECT id, 'sw', '{\"login\": {\"version\": \"v3\"}}', 'x', 'high', 300, 'x', 'ok', now() FROM tenants",
        "INSERT INTO decisions (tenant_id, action, subject_id, title, risk, outcome, basis, requester_name, decider_name) \
         SELECT id, 'patch.apply', id, 'x', 'high', 'approved', 'person', 'x', 'y' FROM tenants",
        "INSERT INTO security_incidents (tenant_id, number, title, severity, priority, keys, events, first_event_at, last_event_at) \
         SELECT id, 1, 'x', 'high', 50, '{x}', 1, now(), now() FROM tenants",
        "WITH s AS (INSERT INTO security_sources (tenant_id, name, kind) SELECT id, 'fw', 'syslog' FROM tenants RETURNING id, tenant_id) \
         INSERT INTO security_events (id, tenant_id, source_id, fingerprint, occurred_at, category, severity, title, raw) \
         SELECT gen_random_uuid(), tenant_id, id, md5('x'), now(), 'other', 'high', 'x', 'x' FROM s",
        "INSERT INTO audit_logs (tenant_id, actor_type, action, outcome) SELECT id, 'system', 'x.y', 'success' FROM tenants",
        "INSERT INTO users (tenant_id, username, password_hash) SELECT id, 'u' || id, 'x' FROM tenants",
        "INSERT INTO risks (tenant_id, number, title, asset, threat, likelihood, impact, judge_name, creator_name, review_on, treatment) \
         SELECT id, 1, 'x', 'x', 'x', 2, 5, 'x', 'x', current_date - 1, 'mitigate' FROM tenants",
    ] {
        sqlx::query(sql)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    let worker = scope::open_copy(&pool);
    // Every collector finds something, for both customers.
    assert_eq!(frameworks::run_once(&worker).await.expect("run"), 28);
    assert_eq!(
        frameworks::run_once(&worker).await.expect("again"),
        0,
        "not due"
    );
    for (collector, label, first, other) in [
        ("patching", "Hosts with pending security updates", "3", "1"),
        (
            "vulnerabilities",
            "Hosts assessed in the last 7 days",
            "3",
            "1",
        ),
        ("inventory", "Active hosts", "3", "1"),
        ("benchmarks", "Average score (0 to 100)", "71.3", "71.3"),
        (
            "capacity",
            "Average processor use (percent)",
            "25.0",
            "25.0",
        ),
        (
            "capacity",
            "Filesystems that are full, or expected to be within 30 days",
            "2",
            "2",
        ),
        ("certificates", "Checks that fail now", "0", "0"),
        (
            "certificates",
            "Certificates that end within 30 days, or have ended",
            "1",
            "1",
        ),
        ("network_devices", "Read with SNMP version 3", "1", "1"),
        ("changes", "Approved by a person", "1", "1"),
        ("incidents", "Open now", "1", "1"),
        (
            "risks",
            "High or critical with the measures of today",
            "1",
            "1",
        ),
        ("risks", "With an overdue review", "1", "1"),
        ("security_events", "Of these, high or critical", "1", "1"),
        ("accounts", "Active users with a password only", "1", "1"),
    ] {
        let of = async |t| figure(&pool, t, collector, label).await;
        assert_eq!(
            of(scope::DEFAULT_TENANT).await.as_deref(),
            Some(first),
            "{collector}"
        );
        assert_eq!(of(OTHER).await.as_deref(), Some(other), "{collector}");
    }

    let digests: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs a JOIN evidence e ON e.id::text = a.target_id AND e.tenant_id = a.tenant_id \
         WHERE a.action = 'evidence.collect' AND a.details->>'sha256' = e.digest",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(digests, 28);

    sqlx::raw_sql("ALTER TABLE evidence DISABLE TRIGGER evidence_no_change; \
        UPDATE evidence SET expires_on = current_date - CASE collector WHEN 'patching' THEN 1200 ELSE 100 END; \
        ALTER TABLE evidence ENABLE TRIGGER evidence_no_change")
        .execute(&pool)
        .await
        .expect("age");
    let forever = RetentionConfig {
        evidence_days: u32::MAX,
        ..RetentionConfig::default()
    };
    let p = retention::run_once(&worker, &forever).await.expect("long");
    assert_eq!(p.evidence, 0);
    let p = retention::run_once(&worker, &RetentionConfig::default())
        .await
        .expect("retention");
    assert_eq!(p.evidence, 2);
}
