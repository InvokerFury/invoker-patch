//! The worker serves all customers at once. What it creates for one must not
//! reach another.

use invoker_database::repo::alerts;
use invoker_database::scope;
use invoker_worker::{alerting, exceptions, patch_schedules};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::Duration;
use uuid::Uuid;

const OTHER: Uuid = Uuid::from_u128(0xb0);

/// Two customers with the same names for everything.
async fn customers(pool: &PgPool) {
    sqlx::raw_sql(
        "INSERT INTO tenants (id, name) VALUES ('00000000-0000-0000-0000-0000000000b0', 'Other'); \
         INSERT INTO cves (id, severity, cvss_score) VALUES ('CVE-2024-1111', 'high', 7.5);",
    )
    .execute(pool)
    .await
    .expect("customers");
    for tenant in [scope::DEFAULT_TENANT, OTHER] {
        let mut tx = pool.begin().await.expect("tx");
        scope::within(&mut tx, tenant).await.expect("scope");
        sqlx::raw_sql(
            "INSERT INTO agents (machine_id, hostname, agent_version, package_manager, reboot_required, package_count) \
               VALUES (md5('web'), 'web-01', '0.7.0', 'dnf', true, 7); \
             INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, \
               fix_available, state, confidence, distro, distro_version, risk_level) \
               SELECT id, 'CVE-2024-1111', 'openssl', 'x86_64', '1', true, 'vulnerable', 'high', 'rocky', '9', 'critical' FROM agents; \
             INSERT INTO notification_channels (name, kind, settings) VALUES ('ops', 'webhook', '{}'); \
             INSERT INTO alert_rules (name, min_severity, channel_ids, escalation_channel_ids, escalate_after_minutes) \
               SELECT 'all', 'info', ARRAY[id], ARRAY[id], 15 FROM notification_channels; \
             INSERT INTO host_groups (name) VALUES ('web'); \
             INSERT INTO host_group_members (group_id, agent_id) SELECT g.id, a.id FROM host_groups g, agents a;",
        )
        .execute(&mut *tx)
        .await
        .expect("rows");
        tx.commit().await.expect("commit");
    }
}

/// How often each customer appears in `sql`, which returns tenant ids.
async fn per_customer(pool: &PgPool, sql: &'static str) -> (usize, usize) {
    let ids: Vec<Uuid> = sqlx::query_scalar(sql).fetch_all(pool).await.expect(sql);
    let other = ids.iter().filter(|i| **i == OTHER).count();
    (ids.len() - other, other)
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn alerts_reach_only_the_channels_of_their_customer(pool: PgPool) {
    customers(&pool).await;
    let worker = scope::open_copy(&pool);
    alerting::scan(&worker, 0.5, &[]).await.expect("scan");
    let (first, other) = per_customer(&pool, "SELECT tenant_id FROM alert_events").await;
    assert!(first > 1 && first == other, "{first} and {other} alerts");
    alerts::route_pending(&worker, 100).await.expect("route");
    sqlx::query("UPDATE alert_events SET created_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .expect("age");
    alerts::escalate_due(&worker).await.expect("escalate");
    let pairs: Vec<(Uuid, Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT e.tenant_id, c.tenant_id, r.tenant_id, d.purpose FROM notification_deliveries d \
         JOIN alert_events e ON e.id = d.event_id JOIN notification_channels c ON c.id = d.channel_id \
         JOIN alert_rules r ON r.id = d.rule_id",
    )
    .fetch_all(&pool)
    .await
    .expect("deliveries");
    assert!(pairs.iter().any(|p| p.3 == "escalation"));
    assert!(pairs.len() >= 2 * (first - 1), "{pairs:?}");
    for (event, channel, rule, _) in &pairs {
        assert_eq!((event, event), (channel, rule));
    }
    // A recovery goes where the problem was.
    sqlx::query("UPDATE agents SET reboot_required = false")
        .execute(&pool)
        .await
        .expect("rebooted");
    alerting::scan(&worker, 0.5, &[]).await.expect("scan");
    let recovered = "SELECT tenant_id FROM alert_events WHERE recovery_of IS NOT NULL";
    assert_eq!(per_customer(&pool, recovered).await, (1, 1));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_exception_for_all_hosts_means_those_of_the_customer(pool: PgPool) {
    customers(&pool).await;
    let worker = scope::open_copy(&pool);
    sqlx::query(
        "INSERT INTO vulnerability_exceptions (tenant_id, cve_id, scope, scope_name, kind, reason, status, \
           expires_at, requester_name, decided_at) \
         VALUES ($1, 'CVE-2024-1111', 'all', 'All hosts', 'accepted_risk', 'behind a firewall', 'approved', \
           now() + interval '9 days', 'x', now())",
    )
    .bind(OTHER)
    .execute(&pool)
    .await
    .expect("exception");
    assert_eq!(exceptions::tick(&worker).await.expect("tick"), 1);
    let accepted = "SELECT a.tenant_id FROM vulnerability_assessments v JOIN agents a ON a.id = v.agent_id \
                    WHERE v.exception_id IS NOT NULL";
    assert_eq!(per_customer(&pool, accepted).await, (0, 1));

    sqlx::query("UPDATE vulnerability_exceptions SET expires_at = now()")
        .execute(&pool)
        .await
        .expect("expire");
    exceptions::tick(&worker).await.expect("tick");
    for sql in [
        "SELECT tenant_id FROM alert_events WHERE kind = 'exception.ended'",
        "SELECT tenant_id FROM audit_logs WHERE action = 'vulnerability_exception.end'",
    ] {
        assert_eq!(per_customer(&pool, sql).await, (0, 1), "{sql}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_patch_schedule_works_for_its_customer(pool: PgPool) {
    customers(&pool).await;
    let worker = scope::open_copy(&pool);
    sqlx::raw_sql(
        "INSERT INTO users (tenant_id, username, password_hash) VALUES ('00000000-0000-0000-0000-0000000000b0', 'other', 'x'); \
         INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM users u, roles r WHERE r.name = 'administrator'; \
         INSERT INTO patch_schedules (tenant_id, name, group_id, selection, canary_count, batch_size, max_parallel, \
           max_failures, apply_timeout_minutes, frequency, hour, minute, timezone, next_run_at, owner_id) \
         SELECT g.tenant_id, 'weekly', g.id, 'all', 1, 10, 5, 0, 60, 'daily', 1, 0, 'UTC', now(), u.id \
         FROM host_groups g JOIN users u ON u.tenant_id = g.tenant_id;",
    )
    .execute(&pool)
    .await
    .expect("schedule");
    assert_eq!(
        patch_schedules::tick(&worker, Duration::hours(1))
            .await
            .expect("tick"),
        1
    );
    for sql in [
        "SELECT tenant_id FROM patch_jobs",
        "SELECT a.tenant_id FROM patch_job_targets t JOIN agents a ON a.id = t.agent_id",
        "SELECT tenant_id FROM audit_logs WHERE action = 'patch_schedule.trigger'",
    ] {
        assert_eq!(per_customer(&pool, sql).await, (0, 1), "{sql}");
    }
    // Later work on the job, which is not done for one customer.
    let job: Uuid = sqlx::query_scalar("SELECT id FROM patch_jobs")
        .fetch_one(&pool)
        .await
        .expect("job");
    invoker_audit::record(
        &worker,
        &invoker_audit::Actor::system(),
        &invoker_audit::AuditEvent::new("patch_job.x").target("patch_job", job),
    )
    .await
    .expect("audit");
    let sql = "SELECT tenant_id FROM audit_logs WHERE action = 'patch_job.x'";
    assert_eq!(per_customer(&pool, sql).await, (0, 1));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_integration_links_only_hosts_of_its_customer(pool: PgPool) {
    customers(&pool).await;
    let worker = scope::open_copy(&pool);
    let id = Uuid::new_v4();
    let host = invoker_integrations::ExternalHost {
        external_id: "1".into(),
        name: "web-01".into(),
        display_name: None,
        ips: vec![],
        availability: "available",
        status: None,
        disabled: false,
    };
    sqlx::query("INSERT INTO integrations (id, tenant_id, kind, name, settings) VALUES ($1, $2, 'zabbix', 'z', '{}')")
        .bind(id)
        .bind(OTHER)
        .execute(&pool)
        .await
        .expect("integration");
    scope::tenant(OTHER, async {
        let mut tx = worker.begin().await.expect("tx");
        invoker_database::repo::integrations::apply_snapshot(&mut tx, id, &[host], &[], true)
            .await
            .expect("snapshot");
        tx.commit().await.expect("commit");
    })
    .await;
    let linked = "SELECT a.tenant_id FROM integration_hosts h JOIN agents a ON a.id = h.agent_id";
    assert_eq!(per_customer(&pool, linked).await, (0, 1));
    let due = invoker_database::repo::integrations::claim_due(&worker, 60)
        .await
        .expect("due");
    assert_eq!(due, Some((id, OTHER)));
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_package_trend_counts_each_customer(pool: PgPool) {
    customers(&pool).await;
    sqlx::query("INSERT INTO agents (machine_id, hostname, agent_version, package_count) VALUES (md5('db'), 'db', '0.7.0', 5)")
        .execute(&pool)
        .await
        .expect("host");
    invoker_database::repo::fleet::snapshot_packages(&pool)
        .await
        .expect("snapshot");
    let rows: Vec<(Uuid, i32, i64)> = sqlx::query_as(
        "SELECT tenant_id, hosts, total_packages FROM fleet_package_history ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("rows");
    assert_eq!(rows, [(scope::DEFAULT_TENANT, 2, 12), (OTHER, 1, 7)]);
}

/// Nothing new happens for a customer that is paused; the others go on.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_paused_customer_gets_no_jobs_or_messages(pool: PgPool) {
    customers(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO users (id, tenant_id, username, password_hash) SELECT md5(t.name)::uuid, t.id, 'u-' || lower(t.name), 'x' FROM tenants t; \
         INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM users u, roles r WHERE r.name = 'administrator'; \
         INSERT INTO patch_schedules (tenant_id, name, group_id, selection, canary_count, batch_size, max_parallel, max_failures, apply_timeout_minutes, \
             frequency, hour, minute, timezone, owner_id, next_run_at) \
           SELECT g.tenant_id, 's', g.id, 'all', 1, 10, 5, 0, 60, 'daily', 1, 0, 'UTC', u.id, now() - interval '1 minute' \
           FROM host_groups g JOIN users u ON u.tenant_id = g.tenant_id; \
         UPDATE tenants SET is_active = false WHERE name = 'Other';",
    )
    .execute(&pool)
    .await
    .expect("paused");
    let worker = scope::open_copy(&pool);
    let created = patch_schedules::tick(&worker, Duration::hours(1))
        .await
        .expect("tick");
    assert_eq!(created, 1);
    assert_eq!(
        per_customer(&pool, "SELECT tenant_id FROM patch_jobs").await,
        (1, 0)
    );
    // The missed run is not made up for when the customer is resumed.
    let due = "SELECT tenant_id FROM patch_schedules WHERE next_run_at <= now()";
    assert_eq!(per_customer(&pool, due).await, (0, 0));
    alerting::scan(&worker, 0.5, &[]).await.expect("scan");
    alerts::route_pending(&worker, 100).await.expect("route");
    let told = "SELECT e.tenant_id FROM notification_deliveries d JOIN alert_events e ON e.id = d.event_id";
    let (first, other) = per_customer(&pool, told).await;
    assert!(first > 0 && other == 0, "{first} and {other} messages");
    // Messages that were waiting already stay where they are.
    sqlx::raw_sql(
        "INSERT INTO notification_deliveries (event_id, rule_id, channel_id) \
         SELECT DISTINCT ON (e.tenant_id) e.id, r.id, c.id FROM alert_events e JOIN tenants t ON t.id = e.tenant_id \
         JOIN alert_rules r ON r.tenant_id = t.id JOIN notification_channels c ON c.tenant_id = t.id \
         WHERE t.name = 'Other'",
    )
    .execute(&pool)
    .await
    .expect("waiting");
    let claimed = alerts::claim_due(&worker, 100, 60).await.expect("claim");
    assert_eq!(claimed.len(), first);
    assert!(claimed.iter().all(|c| c.tenant_id != OTHER));
}

/// Two customers accept the same CVE for all of their hosts.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn customers_accept_the_same_cve(pool: PgPool) {
    customers(&pool).await;
    let accept = "INSERT INTO vulnerability_exceptions (tenant_id, cve_id, scope, scope_name, kind, reason, status, \
                    expires_at, requester_name) \
                  SELECT id, 'CVE-2024-1111', 'all', 'All hosts', 'accepted_risk', 'no fix is possible', 'requested', \
                    now() + interval '9 days', 'u' FROM tenants WHERE name = $1";
    for name in ["Default", "Other"] {
        sqlx::query(accept)
            .bind(name)
            .execute(&pool)
            .await
            .expect(name);
    }
    assert!(
        sqlx::query(accept)
            .bind("Other")
            .execute(&pool)
            .await
            .is_err()
    );
}

/// Compiling our larger queries takes seconds. The server of a normal
/// installation does it, unlike the one of the tests, so ask for it here.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn no_connection_compiles_queries(pool: PgPool) {
    let server = (*pool.connect_options()).clone().options([("jit", "on")]);
    let jit = "SHOW jit";
    let plain = PgPoolOptions::new().connect_lazy_with(server.clone());
    let on: String = sqlx::query_scalar(jit).fetch_one(&plain).await.expect(jit);
    assert_eq!(on, "on", "the test proves nothing");
    for (name, options) in [
        ("worker", scope::open(PgPoolOptions::new())),
        ("API", scope::closed(PgPoolOptions::new())),
    ] {
        let product = options.connect_lazy_with(server.clone());
        // The first use of a connection, and a later one.
        for _ in 0..2 {
            let got: String = sqlx::query_scalar(jit)
                .fetch_one(&product)
                .await
                .expect(jit);
            assert_eq!(got, "off", "{name}");
        }
        let got: String = scope::tenant(OTHER, sqlx::query_scalar(jit).fetch_one(&product))
            .await
            .expect(jit);
        assert_eq!(got, "off", "{name}, for a customer");
    }
}
