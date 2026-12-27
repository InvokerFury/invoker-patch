//! The first page: every part of it agrees with the page that it leads to,
//! and nobody sees a part that they may not read.

mod common;

use axum::http::StatusCode;
use common::{ADMIN_PW, Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;

const PARTS: [&str; 8] = [
    "agents",
    "monitoring",
    "incidents",
    "vulnerabilities",
    "frameworks",
    "risks",
    "approvals",
    "windows",
];

async fn seed(pool: &PgPool) {
    sqlx::raw_sql(
        "INSERT INTO agents (machine_id, hostname, agent_version, last_seen_at, runs_checks, checks_at, assessment_state)
           SELECT md5(n), n, '0.7.0', now(), true, now(), 'ok' FROM unnest(ARRAY['web-1', 'db-1']) n;
         INSERT INTO host_groups (name) VALUES ('web');
         INSERT INTO host_group_members (group_id, agent_id) SELECT g.id, a.id FROM host_groups g, agents a WHERE a.hostname = 'web-1';
         INSERT INTO cves (id, severity, cvss_score, kev) VALUES ('CVE-2024-0001', 'critical', 9.8, true), ('CVE-2024-0002', 'low', 2, false);
         INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, fix_available, state, confidence, distro, distro_version)
           SELECT a.id, 'CVE-2024-000' || CASE a.hostname WHEN 'db-1' THEN 1 ELSE 2 END, 'openssl', 'x86_64', '1', false, 'vulnerable', 'high', 'x', '1' FROM agents a;
         WITH c AS (INSERT INTO service_checks (name, probe, severity, updater_name)
             VALUES ('works', '{\"kind\": \"port\", \"port\": 1}', 'high', 'x'), ('fails', '{\"kind\": \"port\", \"port\": 2}', 'high', 'x'),
               ('waits', '{\"kind\": \"port\", \"port\": 3}', 'high', 'x') RETURNING id, name)
           INSERT INTO service_check_results (agent_id, check_id, ok) SELECT a.id, c.id, c.name = 'works' FROM c, agents a WHERE c.name <> 'waits';
         INSERT INTO external_checks (name, target, severity, interval_secs, updater_name, state, enabled)
           SELECT n, '{\"kind\": \"port\", \"host\": \"x\", \"port\": 1}', 'high', 300, 'x', s, e
           FROM (VALUES ('a', 'ok', true), ('b', 'failing', true), ('c', NULL, true), ('d', 'failing', false)) t(n, s, e);
         WITH d AS (INSERT INTO snmp_devices (name, access, secret, severity, interval_secs, updater_name, state)
             VALUES ('fine', '{}', 'x', 'high', 300, 'x', 'ok'), ('port', '{}', 'x', 'high', 300, 'x', 'ok'),
               ('ignored', '{}', 'x', 'high', 300, 'x', 'ok'), ('unclear', '{}', 'x', 'high', 300, 'x', 'unknown') RETURNING id, name)
           INSERT INTO snmp_ports (device_id, name, if_index, enabled, state, watched, bad)
           SELECT id, 'p1', 1, true, 'down', name = 'port', 2 FROM d WHERE name IN ('port', 'ignored');
         INSERT INTO security_incidents (number, title, severity, priority, agent_id, keys, events, first_event_at, last_event_at, status, verdict, closed_at)
           SELECT t.no, 'x', t.sev, 50, a.id, ARRAY['x'], 1, now(), now(), t.st, CASE WHEN t.st = 'closed' THEN 'benign' END, CASE WHEN t.st = 'closed' THEN now() END
           FROM (VALUES (1, 'critical', 'new', 'db-1'), (2, 'low', 'investigating', 'web-1'), (3, 'critical', 'closed', 'web-1')) t(no, sev, st, host)
           JOIN agents a ON a.hostname = t.host;
         INSERT INTO service_restarts (agent_id, services, requester_name) SELECT id, '{a.service}', 'x' FROM agents;
         INSERT INTO maintenance_windows (name, days_of_week, start_time, duration_minutes, enabled) VALUES
           ('always', '{1,2,3,4,5,6,7}', '00:00', 1440, true), ('off', '{1,2,3,4,5,6,7}', '00:00', 1440, false),
           ('later', ARRAY[EXTRACT(isodow FROM now() AT TIME ZONE 'UTC' + interval '2 days')::smallint], '12:00', 60, true);",
    )
    .execute(pool)
    .await
    .expect("seed");
}

async fn user(h: &Harness, pool: &PgPool, name: &str, role: &str) -> (String, String) {
    sqlx::query(
        "WITH u AS (INSERT INTO users (username, password_hash) \
           SELECT $1, password_hash FROM users WHERE username = 'admin' RETURNING id) \
         INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM u, roles r WHERE r.name = $2",
    )
    .bind(name)
    .bind(role)
    .execute(pool)
    .await
    .expect("user");
    login(&h.app, name, ADMIN_PW).await
}

async fn get(h: &Harness, who: &(String, String), uri: &str) -> (StatusCode, Value) {
    json_req(&h.app, "GET", uri, None, Some((&who.0, &who.1))).await
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn every_part_agrees_with_its_page(pool: PgPool) {
    let h = Harness::new(&pool).await;
    // Nothing is set up: every part is there and counts nothing.
    let (s, v) = h.admin("GET", "/api/v1/overview", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(PARTS.iter().all(|p| !v[p].is_null()), "{v}");
    assert_eq!(v["incidents"]["open"], 0);
    assert_eq!(v["windows"], json!([]));
    assert_eq!(v["frameworks"][0]["ready_percent"], Value::Null);

    seed(&pool).await;
    for (title, likelihood, impact, review) in [
        ("Worst", 5, 5, Some("2020-01-01")),
        ("High", 2, 5, None),
        ("Medium", 3, 3, None),
    ] {
        let (s, r) = h
            .admin(
                "POST",
                "/api/v1/compliance/risks",
                Some(json!({"title": title, "asset": "a", "threat": "t", "likelihood": likelihood, "impact": impact, "controls": []})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{r}");
        if let Some(day) = review {
            sqlx::query("UPDATE risks SET review_on = $1::text::date WHERE title = $2")
                .bind(day)
                .bind(title)
                .execute(&pool)
                .await
                .expect("review");
        }
    }
    let (_, v) = h.admin("GET", "/api/v1/overview", None).await;
    assert_eq!(
        v["incidents"],
        json!({"open": 2, "critical": 1, "high": 0, "unassigned": 2})
    );
    assert_eq!(
        v["risks"],
        json!({"open": 3, "critical": 1, "high": 1, "overdue": 1})
    );
    let m = &v["monitoring"];
    assert_eq!(
        m["service_checks"],
        json!({"total": 6, "failing": 2, "unknown": 2})
    );
    assert_eq!(
        m["external_checks"],
        json!({"total": 3, "failing": 1, "unknown": 1})
    );
    // A bad port counts only while somebody watches it.
    assert_eq!(
        m["network_devices"],
        json!({"total": 4, "failing": 1, "unknown": 1})
    );
    let windows = v["windows"].as_array().expect("windows");
    let names: Vec<_> = windows.iter().map(|w| (&w["name"], &w["open"])).collect();
    assert_eq!(
        names,
        [
            (&json!("always"), &json!(true)),
            (&json!("later"), &json!(false))
        ]
    );

    // A window that is off is there only while it holds up a job.
    sqlx::raw_sql(
        "INSERT INTO patch_jobs (name, selection, status, created_by, maintenance_window_id)
           SELECT 'held', '{}', 'approved', u.id, w.id FROM users u, maintenance_windows w WHERE w.name = 'off'",
    )
    .execute(&pool)
    .await
    .expect("job");
    let (_, now) = h.admin("GET", "/api/v1/overview", None).await;
    let held = &now["windows"][0];
    assert_eq!(
        (&held["name"], &held["enabled"], &held["at"], &held["jobs"]),
        (&json!("off"), &json!(false), &Value::Null, &json!(1))
    );

    // The same figures as on the pages behind the cards.
    for (part, uri) in [
        ("/agents", "/api/v1/hosts/summary"),
        ("/monitoring/hosts", "/api/v1/aiops/overview"),
        ("/vulnerabilities", "/api/v1/vulnerabilities/summary"),
        ("/frameworks", "/api/v1/compliance/frameworks"),
    ] {
        let (_, page) = h.admin("GET", uri, None).await;
        assert_eq!(v.pointer(part), Some(&page), "{part}");
    }
    for (part, uri) in [
        ("/approvals", "/api/v1/approvals?limit=1"),
        ("/incidents/open", "/api/v1/soc/incidents?status=open"),
        ("/monitoring/filling", "/api/v1/aiops/forecasts"),
        (
            "/monitoring/service_checks/failing",
            "/api/v1/aiops/checks/results?state=failing",
        ),
    ] {
        let (_, page) = h.admin("GET", uri, None).await;
        assert_eq!(v.pointer(part), Some(&page["total"]), "{part}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_part_needs_its_permission(pool: PgPool) {
    let h = Harness::new(&pool).await;
    seed(&pool).await;
    for (code, parts) in [
        ("hosts.read", vec!["agents"]),
        ("metrics.read", vec!["monitoring"]),
        ("security_events.read", vec!["incidents"]),
        ("vulnerabilities.read", vec!["vulnerabilities", "approvals"]),
        ("reports.read", vec!["frameworks", "risks"]),
        ("runbooks.read", vec!["approvals"]),
        ("patches.read", vec!["approvals", "windows"]),
        ("users.read", vec![]),
    ] {
        let name = code.replace('.', "_");
        sqlx::query(
            "WITH r AS (INSERT INTO roles (name, description) VALUES ($1, '') RETURNING id) \
             INSERT INTO role_permissions (role_id, permission_code) SELECT id, $2 FROM r",
        )
        .bind(&name)
        .bind(code)
        .execute(&pool)
        .await
        .expect("role");
        let who = user(&h, &pool, &name, &name).await;
        let (s, v) = get(&h, &who, "/api/v1/overview").await;
        if parts.is_empty() {
            assert_eq!(s, StatusCode::FORBIDDEN, "{code}: {v}");
            continue;
        }
        assert_eq!(s, StatusCode::OK, "{code}: {v}");
        let seen: Vec<_> = PARTS.into_iter().filter(|p| !v[p].is_null()).collect();
        assert_eq!(seen, parts, "{code}");
    }

    // Limited to one group: only what concerns its host, so not the job of
    // the other one either.
    sqlx::raw_sql(
        "WITH j AS (INSERT INTO patch_jobs (name, selection, status, created_by, maintenance_window_id)
             SELECT 'other', '{}', 'approved', u.id, w.id FROM users u, maintenance_windows w
             WHERE u.username = 'admin' AND w.name = 'always' RETURNING id)
           INSERT INTO patch_job_targets (job_id, agent_id) SELECT j.id, a.id FROM j, agents a WHERE a.hostname = 'db-1'",
    )
    .execute(&pool)
    .await
    .expect("job");
    let who = user(&h, &pool, "limited", "administrator").await;
    sqlx::raw_sql(
        "UPDATE users SET restricted_to_groups = true WHERE username = 'limited';
         INSERT INTO user_host_groups (user_id, group_id) SELECT u.id, g.id FROM users u, host_groups g WHERE u.username = 'limited';",
    )
    .execute(&pool)
    .await
    .expect("limit");
    let (s, v) = get(&h, &who, "/api/v1/overview").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["frameworks"], &v["risks"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(v["agents"]["total"], 1);
    assert_eq!(
        v["incidents"],
        json!({"open": 1, "critical": 0, "high": 0, "unassigned": 1})
    );
    assert_eq!(
        (&v["vulnerabilities"]["cves"], &v["vulnerabilities"]["kev"]),
        (&json!(1), &json!(0))
    );
    assert_eq!(v["approvals"], 1);
    assert_eq!(v["windows"][0]["jobs"], 0);
    let (_, all) = h.admin("GET", "/api/v1/overview", None).await;
    assert_eq!(all["windows"][0]["jobs"], 1);
    let (_, list) = get(&h, &who, "/api/v1/maintenance-windows").await;
    let list = list.as_array().expect("list");
    assert!(list.len() == 3 && list.iter().all(|w| w["jobs_using"] == 0));
    let m = &v["monitoring"];
    assert_eq!(m["hosts"]["hosts"], 1);
    assert_eq!(
        m["service_checks"],
        json!({"total": 3, "failing": 1, "unknown": 1})
    );
    assert_eq!(
        (&m["external_checks"], &m["network_devices"]),
        (&Value::Null, &Value::Null)
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn another_customer_counts_nothing_of_it(pool: PgPool) {
    let h = Harness::new(&pool).await;
    seed(&pool).await;
    let body = json!({"name": "Acme", "admin": {"username": "acme-admin", "password": ADMIN_PW}});
    let (s, v) = h.admin("POST", "/api/v1/tenants", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = 'acme-admin'")
        .execute(&pool)
        .await
        .expect("password");
    let who = login(&h.app, "acme-admin", ADMIN_PW).await;
    let (s, v) = get(&h, &who, "/api/v1/overview").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for part in [
        "/agents/total",
        "/monitoring/hosts/hosts",
        "/monitoring/service_checks/total",
        "/monitoring/external_checks/total",
        "/monitoring/network_devices/total",
        "/incidents/open",
        "/vulnerabilities/cves",
        "/risks/open",
        "/approvals",
    ] {
        assert_eq!(v.pointer(part), Some(&json!(0)), "{part}");
    }
    assert_eq!(v["windows"], json!([]));
}
