//! Accepting CVEs: validation, the second person, visibility and what the
//! finding views show.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const PATH: &str = "/api/v1/vulnerability-exceptions";
const PW: &str = "Accept-Battery-Staple-77";
const CVE: &str = "CVE-2024-1111";

async fn user(h: &Harness, pool: &PgPool, name: &str, permissions: &[&str]) -> (String, String) {
    let (s, r) = h
        .admin(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": name, "description": "", "permissions": permissions})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, u) = h
        .admin(
            "POST",
            "/api/v1/users",
            Some(json!({"username": name, "password": PW, "role_ids": [r["id"]]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false WHERE username = $1")
        .bind(name)
        .execute(pool)
        .await
        .expect("password");
    login(&h.app, name, PW).await
}

async fn host(pool: &PgPool, name: &str) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, assessment_state) \
         VALUES (md5(random()::text), $1, '0.6.0', 'ok') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("agent");
    sqlx::query(
        "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, \
           fix_available, state, confidence, distro, distro_version, notes, risk_score, risk_level) \
         VALUES ($1, $2, 'bash', 'x86_64', '1', true, 'vulnerable', 'high', 'rocky', '9', '{}', 85, 'critical')",
    )
    .bind(id)
    .bind(CVE)
    .execute(pool)
    .await
    .expect("finding");
    id
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_second_person_accepts(pool: PgPool) {
    let h = Harness::new(&pool).await;
    sqlx::query("INSERT INTO cves (id) VALUES ($1)")
        .bind(CVE)
        .execute(&pool)
        .await
        .expect("cve");
    let (web, db) = (host(&pool, "web-1").await, host(&pool, "db-1").await);
    let good = json!({"cve_id": CVE, "scope": "host", "agent_id": web, "kind": "mitigated",
        "reason": "The service is not reachable", "days": 30});
    for (field, value) in [
        ("cve_id", json!("CVE-1")),
        ("cve_id", json!("CVE-2024-9999")),
        ("scope", json!("all")),
        ("scope", json!("group")),
        ("agent_id", json!(null)),
        ("agent_id", json!(Uuid::new_v4())),
        ("kind", json!("ignore")),
        ("reason", json!("short")),
        ("reason", json!("x".repeat(2001))),
        ("days", json!(0)),
        ("days", json!(366)),
        ("package", json!("ba\nsh")),
        ("status", json!("approved")),
    ] {
        let mut b = good.clone();
        b[field] = value;
        let (s, r) = h.admin("POST", PATH, Some(b.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {b} {r}");
    }
    let (s, e) = h.admin("POST", PATH, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        (&e["status"], &e["scope_name"], &e["findings"]),
        (&json!("requested"), &json!("web-1"), &json!(1))
    );
    let (s, _) = h.admin("POST", PATH, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT, "asked twice");
    let one = format!("{PATH}/{}", e["id"].as_str().expect("id"));

    // Not by the requester, not without the permission.
    let (s, _) = h
        .admin("POST", &format!("{one}/approve"), Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let reader = user(&h, &pool, "reader", &["vulnerabilities.read"]).await;
    let as_reader = Some((reader.0.as_str(), reader.1.as_str()));
    for uri in [
        PATH.to_owned(),
        format!("{one}/approve"),
        format!("{one}/end"),
    ] {
        let body = if uri == PATH { good.clone() } else { json!({}) };
        let (s, _) = json_req(&h.app, "POST", &uri, Some(body), as_reader).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
    }

    let triage = ["vulnerabilities.read", "vulnerabilities.triage"];
    let second = user(&h, &pool, "second", &triage).await;
    let as_second = Some((second.0.as_str(), second.1.as_str()));
    let (s, r) = json_req(
        &h.app,
        "POST",
        &format!("{one}/approve"),
        Some(json!({"comment": "ok until March"})),
        as_second,
    )
    .await;
    assert_eq!(
        (s, &r["status"]),
        (StatusCode::OK, &json!("approved")),
        "{r}"
    );
    let (s, _) = json_req(
        &h.app,
        "POST",
        &format!("{one}/reject"),
        Some(json!({})),
        as_second,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "decided already");

    // The host's views follow once the worker has applied it.
    let hosts = invoker_database::repo::exceptions::stale_hosts(&pool)
        .await
        .expect("stale");
    assert_eq!(hosts, [web]);
    invoker_database::repo::vulns::apply_exceptions(&pool, web)
        .await
        .expect("apply");
    let findings = |status: &'static str| {
        let h = &h;
        async move {
            let uri = format!("/api/v1/hosts/{web}/vulnerabilities?status={status}");
            h.admin("GET", &uri, None).await.1
        }
    };
    assert_eq!(findings("open").await["total"], 0);
    let accepted = findings("accepted").await;
    assert_eq!(accepted["total"], 1);
    assert_eq!(accepted["items"][0]["exception_id"], e["id"]);
    assert!(accepted["items"][0]["accepted_until"].is_string());
    let (_, sum) = h
        .admin("GET", "/api/v1/vulnerabilities/summary", None)
        .await;
    assert_eq!((&sum["findings"], &sum["accepted"]), (&json!(1), &json!(1)));
    let (_, aff) = h
        .admin("GET", &format!("/api/v1/cves/{CVE}/hosts"), None)
        .await;
    let marks: Vec<(&Value, &Value)> = aff["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|x| (&x["hostname"], &x["accepted"]))
        .collect();
    assert_eq!(
        marks,
        [
            (&json!("db-1"), &json!(false)),
            (&json!("web-1"), &json!(true))
        ]
    );

    // Renewing replaces the old one; ending counts the finding again.
    let (s, renewed) = h.admin("POST", PATH, Some(good)).await;
    assert_eq!(s, StatusCode::CREATED, "{renewed}");
    let two = format!("{PATH}/{}", renewed["id"].as_str().expect("id"));
    let (s, _) = json_req(
        &h.app,
        "POST",
        &format!("{two}/approve"),
        Some(json!({})),
        as_second,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, l) = h.admin("GET", &format!("{PATH}?status=ended"), None).await;
    assert_eq!(l["items"][0]["end_reason"], "replaced");
    let (s, r) = h
        .admin(
            "POST",
            &format!("{two}/end"),
            Some(json!({"comment": "patched"})),
        )
        .await;
    assert_eq!((s, &r["end_reason"]), (StatusCode::OK, &json!("revoked")));
    invoker_database::repo::vulns::apply_exceptions(&pool, web)
        .await
        .expect("apply");
    assert_eq!(findings("open").await["total"], 1);
    let (_, log) = h.admin("GET", "/api/v1/audit-logs?limit=100", None).await;
    let log = log.to_string();
    for action in ["request", "approve", "revoke"] {
        assert!(
            log.contains(&format!("vulnerability_exception.{action}")),
            "{action}"
        );
    }

    // A user limited to a group sees and decides only what is theirs.
    let (_, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "web"})))
        .await;
    sqlx::query("INSERT INTO host_group_members (group_id, agent_id) VALUES ($1, $2)")
        .bind(g["id"].as_str().expect("id").parse::<Uuid>().expect("uuid"))
        .bind(web)
        .execute(&pool)
        .await
        .expect("member");
    let limited = user(&h, &pool, "limited", &triage).await;
    sqlx::query("UPDATE users SET restricted_to_groups = true WHERE username = 'limited'")
        .execute(&pool)
        .await
        .expect("limit");
    sqlx::query("INSERT INTO user_host_groups SELECT u.id, g.id FROM users u, host_groups g WHERE u.username = 'limited'")
        .execute(&pool)
        .await
        .expect("group");
    let as_limited = Some((limited.0.as_str(), limited.1.as_str()));
    let base = json!({"cve_id": CVE, "kind": "accepted_risk", "reason": "Accepted by the owner", "days": 7});
    let ask = |scope: Value| {
        let mut b = base.clone();
        for (k, v) in scope.as_object().expect("object") {
            b[k] = v.clone();
        }
        b
    };
    for (scope, status) in [
        (json!({"scope": "all"}), StatusCode::FORBIDDEN),
        (
            json!({"scope": "host", "agent_id": db}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"scope": "group", "group_id": g["id"]}),
            StatusCode::CREATED,
        ),
    ] {
        let (s, r) = json_req(&h.app, "POST", PATH, Some(ask(scope)), as_limited).await;
        assert_eq!(s, status, "{r}");
    }
    let (_, on_db) = h
        .admin(
            "POST",
            PATH,
            Some(ask(json!({"scope": "host", "agent_id": db}))),
        )
        .await;
    let (_, on_all) = h
        .admin("POST", PATH, Some(ask(json!({"scope": "all"}))))
        .await;
    assert_eq!(on_all["findings"], 2);
    // A rule for the group is told about the request for the group.
    let told: Vec<String> = sqlx::query_scalar(
        "SELECT details->>'scope' FROM alert_events WHERE kind = 'exception.approval_needed' \
           AND agent_id IS NULL AND $1 = ANY(host_ids) ORDER BY 1",
    )
    .bind(web)
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(told, ["All hosts", "web"]);
    let (_, l) = json_req(
        &h.app,
        "GET",
        &format!("{PATH}?status=requested"),
        None,
        as_limited,
    )
    .await;
    let mut seen: Vec<(String, i64)> = l["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|x| {
            (
                x["scope"].as_str().expect("scope").to_owned(),
                x["findings"].as_i64().expect("n"),
            )
        })
        .collect();
    seen.sort();
    assert_eq!(seen, [("all".to_owned(), 1), ("group".to_owned(), 1)]);
    for (x, status) in [
        (&on_db, StatusCode::NOT_FOUND),
        (&on_all, StatusCode::FORBIDDEN),
    ] {
        let uri = format!("{PATH}/{}/approve", x["id"].as_str().expect("id"));
        let (s, _) = json_req(&h.app, "POST", &uri, Some(json!({})), as_limited).await;
        assert_eq!(s, status);
    }
}
