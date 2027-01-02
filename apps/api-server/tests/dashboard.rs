//! Data behind the dashboard: fleet overview, package trend, catalogues,
//! the fleet vulnerability list, SLA violations, and per-user alert reads.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use invoker_database::repo::fleet;
use serde_json::{Value, json};
use sqlx::PgPool;

async fn exec(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.expect("seed SQL");
}

/// Three hosts: `web-01` up to date and compliant, `db-01` with updates and
/// an overdue high-risk finding, `lab-01` whose update check failed.
async fn seed(pool: &PgPool) {
    exec(
        pool,
        "INSERT INTO operating_systems (distro_id, version_id, name, family)
           VALUES ('ubuntu', '24.04', 'Ubuntu 24.04 LTS', 'deb'), ('rocky', '9.4', 'Rocky Linux 9.4', 'rpm');
         INSERT INTO agents (machine_id, hostname, agent_version, operating_system_id, facts, package_count,
             updates_state, update_count, security_update_count, assessment_state, vulnerability_count, last_inventory_at)
           SELECT md5(n), n, '0.1.0', (SELECT id FROM operating_systems WHERE distro_id = d), jsonb_build_object('ip_addresses', jsonb_build_array(ip)),
             pkgs, st, upd, sec, ass, vul, now()
           FROM (VALUES ('web-01', 'ubuntu', '10.0.0.11', 2, 'ok', 0, 0, 'ok', 1),
                        ('db-01', 'rocky', '10.0.0.12', 1, 'ok', 2, 1, 'ok', 1),
                        ('lab-01', 'rocky', '10.0.0.13', 0, 'error', 0, 0, NULL, 0))
             AS t(n, d, ip, pkgs, st, upd, sec, ass, vul);
         INSERT INTO package_inventory (agent_id, name, arch, version, release)
           SELECT id, 'openssl', 'x86_64', '3.0.' || package_count, '1' FROM agents WHERE package_count > 0;
         INSERT INTO package_inventory (agent_id, name, arch, version) SELECT id, 'curl', 'x86_64', '8.0' FROM agents WHERE hostname = 'web-01';
         INSERT INTO package_updates (agent_id, name, arch, version, installed_version, is_security)
           SELECT id, 'openssl', 'x86_64', '3.0.9-1', '3.0.1-1', true FROM agents WHERE hostname = 'db-01';
         INSERT INTO repositories (agent_id, repo_id, name, enabled, url)
           SELECT id, 'baseos', 'BaseOS', hostname = 'db-01', 'https://mirror.example/baseos' FROM agents WHERE hostname <> 'web-01';
         INSERT INTO cves (id, severity, cvss_score, kev) VALUES ('CVE-2024-0001', 'critical', 9.8, true), ('CVE-2024-0002', NULL, NULL, false);
         INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, fixed_version, fix_available,
             state, confidence, distro, distro_version, risk_level, risk_score, first_detected_at, sla_due_at)
           SELECT a.id, c, 'openssl', 'x86_64', '3.0.1-1', fixed, fixed IS NOT NULL, 'vulnerable', 'high', 'x', '1', lvl, score,
             now() - interval '9 days', now() + due
           FROM (VALUES ('db-01', 'CVE-2024-0001', '3.0.9-1', 'high', 80, interval '-2 days'),
                        ('web-01', 'CVE-2024-0001', NULL, 'medium', 60, interval '20 days'),
                        ('web-01', 'CVE-2024-0002', NULL, 'low', 10, interval '80 days')) AS f(h, c, fixed, lvl, score, due)
           JOIN agents a ON a.hostname = f.h;
         INSERT INTO cve_history (cve_id, source, field, old_value, new_value)
           VALUES ('CVE-2024-0001', 'cisa_kev', 'kev', 'false', 'true');",
    )
    .await;
}

fn n(v: &Value, k: &str) -> i64 {
    v[k].as_i64().unwrap_or(-1)
}

#[sqlx::test(migrations = "../../migrations")]
async fn fleet_overview_and_trend(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (s, empty) = h.admin("GET", "/api/v1/fleet/overview", None).await;
    assert_eq!((s, n(&empty, "hosts")), (StatusCode::OK, 0), "{empty}");
    assert_eq!(empty["os"], json!([]));
    seed(&pool).await;
    let (_, o) = h.admin("GET", "/api/v1/fleet/overview", None).await;
    assert_eq!(n(&o, "hosts"), 3);
    assert_eq!(
        [
            "up_to_date",
            "needs_updates",
            "update_error",
            "update_unknown"
        ]
        .map(|k| n(&o, k)),
        [1, 1, 1, 0]
    );
    assert_eq!(
        ["compliant", "warning", "critical", "never_assessed"].map(|k| n(&o, k)),
        [1, 0, 1, 1]
    );
    assert_eq!(
        [
            "outdated_packages",
            "security_updates",
            "total_packages",
            "vulnerable_hosts"
        ]
        .map(|k| n(&o, k)),
        [2, 1, 3, 2]
    );
    assert_eq!(
        (o["os"][0]["distro"].as_str(), n(&o["os"][0], "hosts")),
        (Some("rocky"), 2)
    );

    // No snapshot yet: an empty list, not invented points.
    let (_, t) = h.admin("GET", "/api/v1/fleet/package-trend", None).await;
    assert_eq!(t, json!([]));
    fleet::snapshot_packages(&pool).await.expect("snapshot");
    fleet::snapshot_packages(&pool)
        .await
        .expect("same hour again");
    exec(
        &pool,
        "INSERT INTO fleet_package_history (captured_hour, hosts, hosts_reporting, total_packages, outdated_packages, security_updates) SELECT date_trunc('hour', now(), 'UTC') - make_interval(hours => g), 3, 2, 3, 5, 4
         FROM generate_series(1, 400) g",
    )
    .await;
    let (_, day) = h
        .admin("GET", "/api/v1/fleet/package-trend?days=1", None)
        .await;
    let day = day.as_array().expect("points").clone();
    assert!((23..=24).contains(&day.len()), "{}", day.len());
    let last = day.last().expect("point");
    assert_eq!(
        (n(last, "outdated_packages"), n(last, "hosts_reporting")),
        (2, 2)
    );
    let (_, month) = h
        .admin("GET", "/api/v1/fleet/package-trend?days=30", None)
        .await;
    assert!(
        month
            .as_array()
            .is_some_and(|m| (17..=18).contains(&m.len())),
        "one per day"
    );
    let (s, _) = h
        .admin("GET", "/api/v1/fleet/package-trend?days=0", None)
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(fleet::purge_older_than(&pool, 10).await.expect("purge") > 100);
}

#[sqlx::test(migrations = "../../migrations")]
async fn catalogues_and_host_filters(pool: PgPool) {
    let h = Harness::new(&pool).await;
    seed(&pool).await;
    let get = async |uri: &str| h.admin("GET", uri, None).await.1;

    let p = get("/api/v1/packages").await;
    assert_eq!(
        (n(&p, "total"), p["items"][0]["name"].as_str()),
        (2, Some("openssl")),
        "{p}"
    );
    let ssl = &p["items"][0];
    assert_eq!(
        ["hosts", "versions", "outdated_hosts", "security_hosts"].map(|k| n(ssl, k)),
        [2, 2, 1, 1]
    );
    assert_eq!(
        n(&get("/api/v1/packages?status=security").await, "total"),
        1
    );
    assert_eq!(n(&get("/api/v1/packages?search=CUR").await, "total"), 1);
    let on = get("/api/v1/packages/hosts?name=openssl").await;
    assert_eq!(on["items"][0]["hostname"], "db-01", "security update first");
    assert_eq!(on["items"][0]["available_version"], "3.0.9-1");
    assert_eq!(on["items"][1]["available_version"], Value::Null);

    let r = get("/api/v1/repositories").await;
    assert_eq!(
        (
            n(&r, "total"),
            n(&r["items"][0], "hosts"),
            n(&r["items"][0], "enabled_hosts")
        ),
        (1, 2, 1)
    );
    assert_eq!(
        n(&get("/api/v1/repositories?enabled=false").await, "total"),
        0
    );

    for (q, want) in [
        ("updates=current", "web-01"),
        ("updates=pending", "db-01"),
        ("updates=problem", "lab-01"),
        ("search=10.0.0.12", "db-01"),
    ] {
        let v = get(&format!("/api/v1/hosts?{q}")).await;
        assert_eq!(
            (n(&v, "total"), v["items"][0]["hostname"].as_str()),
            (1, Some(want)),
            "{q}"
        );
    }
    let v = get("/api/v1/hosts?sort=security").await;
    assert_eq!(v["items"][0]["ip_addresses"], json!(["10.0.0.12"]));
    for bad in [
        "hosts?sort=nope",
        "hosts?updates=x",
        "packages?sort=x",
        "packages/hosts?name=",
    ] {
        let (s, _) = h.admin("GET", &format!("/api/v1/{bad}"), None).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }

    let (s, body) = h
        .admin("GET", "/api/v1/reports/inventory?format=csv", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn fleet_vulnerabilities_and_violations(pool: PgPool) {
    let h = Harness::new(&pool).await;
    seed(&pool).await;
    let get = async |uri: &str| h.admin("GET", uri, None).await.1;

    let v = get("/api/v1/vulnerabilities").await;
    assert_eq!(n(&v, "total"), 2, "{v}");
    let top = &v["items"][0];
    assert_eq!(top["cve_id"], "CVE-2024-0001");
    assert_eq!(
        ["hosts", "findings", "overdue", "max_risk_score"].map(|k| n(top, k)),
        [2, 2, 1, 80]
    );
    assert_eq!(top["remediation"], "partial", "one of two hosts has a fix");
    assert_eq!(top["packages"], json!(["openssl"]));
    assert_eq!(top["fixed_versions"], json!(["3.0.9-1"]));
    // Host counts and remediation follow the filters.
    let v = get("/api/v1/vulnerabilities?os_distro=rocky").await;
    assert_eq!((n(&v, "total"), n(&v["items"][0], "hosts")), (1, 1));
    assert_eq!(v["items"][0]["remediation"], "available");
    for (q, total) in [
        ("severity=critical", 1),
        ("severity=unscored", 1),
        ("kev=true", 1),
        ("fix_available=true", 1),
        ("search=openssl", 2),
        ("search=0002", 1),
        ("limit=1&sort=cve", 2),
    ] {
        assert_eq!(
            n(&get(&format!("/api/v1/vulnerabilities?{q}")).await, "total"),
            total,
            "{q}"
        );
    }
    // A score of 0 has the severity "none". It is counted as low, so the list
    // of low ones has it too.
    let severity = "UPDATE cves SET severity = $1 WHERE id = 'CVE-2024-0002'";
    for (value, low) in [(Some("none"), 1), (None, 0)] {
        sqlx::query(severity)
            .bind(value)
            .execute(&pool)
            .await
            .expect("severity");
        let count = n(&get("/api/v1/vulnerabilities/summary").await, "low");
        let listed = n(&get("/api/v1/vulnerabilities?severity=low").await, "total");
        assert_eq!((count, listed), (low, low), "{value:?}");
    }
    for sort in ["risk", "cvss", "epss", "hosts", "newest", "cve"] {
        let (s, _) = h
            .admin("GET", &format!("/api/v1/vulnerabilities?sort={sort}"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{sort}");
    }

    let v = get("/api/v1/compliance/violations").await;
    assert_eq!(
        (n(&v, "total"), v["items"][0]["hostname"].as_str()),
        (1, Some("db-01"))
    );
    let sum = get("/api/v1/compliance/summary").await;
    assert_eq!(
        ["open_critical", "open_high", "open_medium", "open_low"].map(|k| n(&sum, k)),
        [0, 1, 1, 1]
    );
    assert_eq!(n(&get("/api/v1/compliance/policy").await, "high_days"), 7);
    let c = get("/api/v1/cves/changes").await;
    assert_eq!(
        (
            c["items"][0]["cve_id"].as_str(),
            c["items"][0]["field"].as_str()
        ),
        (Some("CVE-2024-0001"), Some("kev"))
    );
    let jobs = get("/api/v1/patch-jobs/summary").await;
    assert_eq!(n(&jobs, "total"), 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn alert_reads_are_personal(pool: PgPool) {
    let h = Harness::new(&pool).await;
    exec(
        &pool,
        "INSERT INTO alert_events (kind, severity, dedup_key, title, summary) VALUES
           ('vulnerability.kev', 'critical', 'a', 'KEV on db-01', 's'),
           ('patch.failed', 'high', 'b', 'Patch failed', 's'),
           ('host.reboot_required', 'low', 'c', 'Reboot', 's')",
    )
    .await;
    let get = async |uri: &str| h.admin("GET", uri, None).await.1;
    let o = get("/api/v1/alerts/overview").await;
    assert_eq!(
        ["unread", "open", "critical", "patch", "host"].map(|k| n(&o, k)),
        [3, 3, 1, 1, 1]
    );
    let list = get("/api/v1/alerts?category=patch").await;
    assert_eq!(
        (n(&list, "total"), &list["items"][0]["read"]),
        (1, &json!(false))
    );
    let id = n(&list["items"][0], "id");
    let one = get(&format!("/api/v1/alerts?id={id}")).await;
    assert_eq!(
        (n(&one, "total"), &one["items"][0]["title"]),
        (1, &json!("Patch failed"))
    );
    let (s, _) = h
        .admin("POST", &format!("/api/v1/alerts/{id}/read"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(n(&get("/api/v1/alerts?unread=true").await, "total"), 2);
    assert_eq!(n(&get("/api/v1/alerts?unread=false").await, "total"), 1);
    assert_eq!(n(&get("/api/v1/alerts?search=kev").await, "total"), 1);
    let (s, _) = h.admin("POST", "/api/v1/alerts/999999/read", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Another user still has all three unread; the alerts stay open.
    let role: String =
        sqlx::query_scalar("SELECT id::text FROM roles WHERE name = 'administrator'")
            .fetch_one(&pool)
            .await
            .expect("role");
    let (s, u) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": "reader1", "password": "A-Long-Passw0rd-x9", "role_ids": [role]})),
        )
        .await;
    assert!(s.is_success(), "{u}");
    exec(&pool, "UPDATE users SET must_change_password = false").await;
    let (cookie, csrf) = login(&h.app, "reader1", "A-Long-Passw0rd-x9").await;
    let (_, o) = json_req(
        &h.app,
        "GET",
        "/api/v1/alerts/overview",
        None,
        Some((&cookie, &csrf)),
    )
    .await;
    assert_eq!((n(&o, "unread"), n(&o, "open")), (3, 3), "{o}");

    let newest: i64 = sqlx::query_scalar("SELECT max(id) FROM alert_events")
        .fetch_one(&pool)
        .await
        .expect("id");
    exec(&pool, "INSERT INTO alert_events (kind, severity, dedup_key, title, summary) VALUES ('patch.started', 'info', 'd', 't', 's')").await;
    let (s, _) = h
        .admin(
            "POST",
            "/api/v1/alerts/read-all",
            Some(json!({"through_id": newest})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        n(&get("/api/v1/alerts/overview").await, "unread"),
        1,
        "later alert stays unread"
    );

    // User and role lists carry the names the pages show.
    let users = get("/api/v1/users").await;
    assert!(
        users["items"].as_array().is_some_and(|l| l
            .iter()
            .any(|u| u["username"] == "reader1" && u["roles"] == json!(["administrator"]))),
        "{users}"
    );
    let roles = get("/api/v1/roles").await;
    let roles = roles.as_array().cloned().unwrap_or_default();
    assert!(
        roles
            .iter()
            .any(|r| r["name"] == "administrator" && n(r, "user_count") == 2),
        "{roles:?}"
    );
}
