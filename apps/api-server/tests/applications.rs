//! Applications: what belongs together, who may say so, and where it filters.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const URL: &str = "/api/v1/applications";

/// Heard of just now, or `false`: a day ago.
async fn host(pool: &PgPool, name: &str, ips: Value, online: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, facts, last_seen_at) \
         VALUES (md5($1), $1, '1', jsonb_build_object('ip_addresses', $2::jsonb), \
           now() - CASE WHEN $3 THEN interval '0' ELSE interval '1 day' END) RETURNING id",
    )
    .bind(name)
    .bind(ips)
    .bind(online)
    .fetch_one(pool)
    .await
    .expect("host")
}

async fn website(pool: &PgPool, name: &str, state: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO external_checks (name, target, severity, interval_secs, updater_name, state, detail, since, checked_at) \
         VALUES ($1, jsonb_build_object('kind', 'website', 'url', 'https://' || $1 || '.example/'), 'high', 60, 'x', $2, '', now(), now()) RETURNING id",
    )
    .bind(name)
    .bind(state)
    .fetch_one(pool)
    .await
    .expect("check")
}

/// Uptime of a host, and of a website, in December 2025.
async fn days(pool: &PgPool, host: Uuid, up: f64, down: f64) {
    sqlx::query("INSERT INTO host_availability_daily (agent_id, day, up_secs, down_secs, planned_secs, outages) VALUES ($1, '2025-12-01', $2, $3, 0, 1)")
        .bind(host)
        .bind(up)
        .bind(down)
        .execute(pool)
        .await
        .expect("day");
}

fn names(v: &Value) -> Vec<&str> {
    v.as_array()
        .expect("list")
        .iter()
        .map(|i| i["name"].as_str().or(i["hostname"].as_str()).expect("name"))
        .collect()
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_application_shows_its_parts_and_filters_by_them(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let ips = json!(["fe80::1", "2001:db8::7", "10.0.0.7", "192.0.2.7"]);
    let web = host(&pool, "web", ips, true).await;
    let db = host(&pool, "db", json!(["10.0.0.8"]), false).await;
    let other = host(&pool, "other", json!("nonsense"), true).await;
    let shop = website(&pool, "shop", "failing").await;
    website(&pool, "blog", "ok").await;
    days(&pool, web, 86_400.0, 0.0).await;
    days(&pool, db, 43_200.0, 43_200.0).await;
    days(&pool, other, 86_400.0, 0.0).await;
    for (kind, agent, details) in [
        ("host.offline", Some(db), json!({})),
        ("external.unavailable", None, json!({"check_id": shop})),
        // Not about monitoring, and not about a part.
        ("host.accounts_changed", Some(db), json!({})),
        ("host.offline", Some(other), json!({})),
    ] {
        sqlx::query("INSERT INTO alert_events (agent_id, kind, severity, dedup_key, title, summary, details) \
             VALUES ($1, $2, 'high', gen_random_uuid()::text, 't', '', $3)")
            .bind(agent)
            .bind(kind)
            .bind(details)
            .execute(&pool)
            .await
            .expect("alert");
    }
    let body = json!({"name": " Online shop ", "description": "Orders", "agent_ids": [web, db, web], "check_ids": [shop]});
    let (s, a) = h.admin("POST", URL, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!(a["name"], "Online shop");
    assert_eq!(
        a["hosts"],
        json!([
            {"id": db, "name": "db", "ip_addresses": ["10.0.0.8"], "online": false},
            {"id": web, "name": "web", "ip_addresses": ["10.0.0.7", "192.0.2.7", "2001:db8::7"], "online": true},
        ])
    );
    assert_eq!(names(&a["checks"]), ["shop"]);
    assert_eq!(a["checks"][0]["state"], "failing");
    assert_eq!(a["problems"], 2);
    let id = a["id"].as_str().expect("id").to_owned();

    let get = async |uri: String| {
        let (s, v) = h.admin("GET", &uri, None).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        v
    };
    // The list of servers.
    let hosts = get(format!(
        "/api/v1/aiops/hosts?application_id={id}&sort=hostname"
    ))
    .await;
    assert_eq!(
        (names(&hosts["items"]), &hosts["total"]),
        (vec!["db", "web"], &json!(2))
    );
    assert_eq!(hosts["items"][1]["ip_addresses"][0], "10.0.0.7");
    assert_eq!(
        (&hosts["items"][0]["online"], &hosts["items"][1]["online"]),
        (&json!(false), &json!(true))
    );
    let found = get("/api/v1/aiops/hosts?search=192.0.2".into()).await;
    assert_eq!(names(&found["items"]), ["web"]);
    let none = get(format!(
        "/api/v1/aiops/hosts?application_id={}",
        Uuid::new_v4()
    ))
    .await;
    assert_eq!(none["total"], 0);
    let all = get("/api/v1/aiops/hosts?sort=hostname".into()).await;
    assert_eq!(all["items"][1]["ip_addresses"], json!([]), "not a list");

    // Availability, apart and together.
    let time = "from=2025-12-01&to=2025-12-31";
    for (q, expected) in [
        ("show=hosts".to_owned(), vec!["db", "other", "web"]),
        ("show=checks".to_owned(), vec!["blog", "shop"]),
        (format!("application_id={id}"), vec!["db", "web", "shop"]),
        (format!("application_id={id}&show=checks"), vec!["shop"]),
        ("show=applications".to_owned(), vec!["db", "web", "shop"]),
    ] {
        let v = get(format!("/api/v1/availability?{time}&{q}")).await;
        assert_eq!(names(&v["items"]), expected, "{q}");
    }
    let v = get(format!("/api/v1/availability?{time}&show=hosts")).await;
    assert_eq!(v["items"][0]["addresses"], json!(["10.0.0.8"]));
    assert_eq!(v["items"][0]["applications"], json!(["Online shop"]));
    assert_eq!(v["items"][1]["applications"], json!([]));
    let v = get(format!("/api/v1/availability/applications?{time}")).await;
    assert_eq!(names(&v), ["Online shop"]);
    assert_eq!(
        (&v[0]["status"], &v[0]["worst"], &v[0]["totals"]["uptime"]),
        (&json!("missed"), &json!(50.0), &json!(75.0))
    );
    assert_eq!((&v[0]["hosts"], &v[0]["checks"]), (&json!(2), &json!(1)));
    let (s, v) = h.admin("GET", "/api/v1/availability?show=all", None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    // The download names what it is about.
    use tower::ServiceExt;
    let uri = format!("/api/v1/reports/availability?{time}&application_id={id}");
    let req = axum::http::Request::get(uri)
        .header("cookie", &h.cookie)
        .body(axum::body::Body::empty())
        .expect("request");
    let r = h.app.clone().oneshot(req).await.expect("answer");
    assert_eq!(r.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 24)
        .await
        .expect("body");
    let csv = String::from_utf8_lossy(&bytes);
    assert!(
        csv.contains("Online shop") && csv.contains("10.0.0.8"),
        "{csv}"
    );
    assert!(!csv.contains("other") && !csv.contains("blog"), "{csv}");

    // A revoked host is no longer a part. Without its parts nothing is lost.
    sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
        .bind(db)
        .execute(&pool)
        .await
        .expect("revoke");
    assert_eq!(names(&get(URL.into()).await[0]["hosts"]), ["web"]);
    let one = format!("{URL}/{id}");
    let (s, a) = h
        .admin(
            "PUT",
            &one,
            Some(json!({"name": "ONLINE SHOP", "agent_ids": [web]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["checks"], json!([]));
    // The revoked one stays in the month in which it was measured.
    let v = get(format!("/api/v1/availability?{time}&application_id={id}")).await;
    assert_eq!(names(&v["items"]), ["db", "web"]);
    assert_eq!(
        h.admin("DELETE", &one, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.admin("DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM agents) + (SELECT count(*) FROM external_checks)",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(left, 5, "hosts and checks stay");
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE target_type = 'application' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        [
            "application.create",
            "application.update",
            "application.delete"
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn what_may_be_entered_and_by_whom(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let web = host(&pool, "web", json!([]), true).await;
    let good = json!({"name": "Shop", "agent_ids": [web]});
    let (s, a) = h.admin("POST", URL, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let (s, v) = h
        .admin(
            "POST",
            URL,
            Some(json!({"name": "sHOP", "agent_ids": [web]})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let stranger = Uuid::new_v4();
    for bad in [
        json!({"name": "", "agent_ids": [web]}),
        json!({"name": "x".repeat(101), "agent_ids": [web]}),
        json!({"name": "a\u{7}", "agent_ids": [web]}),
        json!({"name": "x"}),
        json!({"name": "x", "agent_ids": [stranger]}),
        json!({"name": "x", "check_ids": [stranger]}),
        json!({"name": "x", "agent_ids": vec![web; 501]}),
        json!({"name": "x", "agent_ids": [web], "tenant_id": stranger}),
    ] {
        let (s, v) = h.admin("POST", URL, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }

    // An auditor sees applications and changes none.
    let role: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'auditor'")
        .fetch_one(&pool)
        .await
        .expect("role");
    let user =
        json!({"username": "reader", "password": "Initial-Passw0rd-123", "role_ids": [role]});
    let (s, u) = h.admin("POST", "/api/v1/users", Some(user)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let (cookie, csrf) = login(&h.app, "reader", "Initial-Passw0rd-123").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let (s, v) = json_req(&h.app, "GET", URL, None, auth).await;
    assert_eq!((s, v.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    let one = format!("{URL}/{}", a["id"].as_str().expect("id"));
    for (method, uri, body) in [
        ("POST", URL.to_owned(), Some(good.clone())),
        ("PUT", one.clone(), Some(good.clone())),
        ("DELETE", one.clone(), None),
    ] {
        let (s, v) = json_req(&h.app, method, &uri, body, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }

    // A user limited to host groups learns nothing about any of them, not
    // even by asking which of the own hosts are part of one.
    let (_, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "own"})))
        .await;
    let group = g["id"].as_str().expect("group");
    sqlx::query("INSERT INTO host_group_members (group_id, agent_id) VALUES ($1::uuid, $2)")
        .bind(group)
        .bind(web)
        .execute(&pool)
        .await
        .expect("member");
    let limit = format!(
        "/api/v1/users/{}/host-access",
        u["id"].as_str().expect("id")
    );
    let body = json!({"restricted": true, "group_ids": [group]});
    let (s, v) = h.admin("PUT", &limit, Some(body)).await;
    assert!(s.is_success(), "{v}");
    let (cookie, csrf) = login(&h.app, "reader", "Initial-Passw0rd-123").await;
    let auth = Some((cookie.as_str(), csrf.as_str()));
    let id = a["id"].as_str().expect("id");
    for (uri, status) in [
        (URL.to_owned(), StatusCode::FORBIDDEN),
        (
            "/api/v1/availability/applications".to_owned(),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("/api/v1/aiops/hosts?application_id={id}"),
            StatusCode::NOT_FOUND,
        ),
        (
            format!("/api/v1/availability?application_id={id}"),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/v1/availability?show=applications".to_owned(),
            StatusCode::NOT_FOUND,
        ),
        (
            format!("/api/v1/reports/availability?application_id={id}"),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (s, v) = json_req(&h.app, "GET", &uri, None, auth).await;
        assert_eq!(s, status, "{uri}: {v}");
    }
    let (s, v) = json_req(&h.app, "GET", "/api/v1/availability", None, auth).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["applications"], json!([]), "not named either");
}
