//! Questions to the AI, its providers and limits, through the API. How they
//! are answered is tested with the worker.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use invoker_secrets::SecretBox;
use serde_json::{Value, json};
use sqlx::PgPool;

const PROVIDERS: &str = "/api/v1/ai/providers";
const QUESTIONS: &str = "/api/v1/ai/questions";
const DIAGNOSES: &str = "/api/v1/ai/diagnoses";
const SETTINGS: &str = "/api/v1/ai/settings";
const KEY: &str = "sk-very-secret-0123456789";

async fn harness(pool: &PgPool) -> (Harness, String) {
    let mut h = Harness::new(pool).await;
    let key = SecretBox::generate_key().expect("key");
    h.state = h
        .state
        .with_secrets(SecretBox::new(Some(&key), &[]).expect("box"));
    h.app = invoker_api::router(h.state.clone());
    (h, key)
}

/// A server that always gives this answer.
async fn server(status: u16, answer: Value) -> String {
    let app = axum::Router::new()
        .route(
            "/v1/models",
            axum::routing::get(|| async { axum::Json(json!({"data": [{"id": "small"}]})) }),
        )
        .fallback(move || {
            let answer = answer.clone();
            async move {
                let status = StatusCode::from_u16(status).expect("status");
                (status, axum::Json(answer))
            }
        });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(l, app).await });
    url
}

fn provider(url: &str) -> Value {
    json!({
        "name": "llm", "secret": KEY, "input_price": 1_000_000, "output_price": 1_000_000,
        "settings": {"kind": "openai_compatible", "model": "large", "url": url},
    })
}

fn turned(on: bool) -> Option<Value> {
    Some(
        json!({"enabled": on, "monthly_tokens": 1_000_000, "monthly_cost": null, "requests_per_minute": 30}),
    )
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn ai_is_off_until_it_is_turned_on(pool: PgPool) {
    let (h, _) = harness(&pool).await;
    let ask = Some(json!({"question": "Which hosts are offline?"}));
    let (_, v) = h.admin("GET", SETTINGS, None).await;
    assert_eq!(
        (&v["enabled"], &v["updated_at"]),
        (&json!(false), &Value::Null)
    );
    let (s, _) = h.admin("POST", QUESTIONS, ask.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, v) = h.admin("PUT", SETTINGS, turned(true)).await;
    assert_eq!((s, &v["enabled"]), (StatusCode::OK, &json!(true)), "{v}");
    // On, but nobody to ask.
    let (s, _) = h.admin("POST", QUESTIONS, ask.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, v) = h.admin("GET", "/api/v1/ai/status", None).await;
    assert_eq!((&v["enabled"], &v["ready"]), (&json!(true), &json!(false)));

    let (s, v) = h
        .admin(
            "POST",
            PROVIDERS,
            Some(provider("https://llm.example.com/v1")),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, v) = h.admin("GET", "/api/v1/ai/status", None).await;
    assert_eq!(v["destinations"], json!(["llm.example.com"]));
    let secret = json!({"question": "Is password=hunter2hunter2 used on web-01?"});
    let (s, q) = h.admin("POST", QUESTIONS, Some(secret)).await;
    assert_eq!(
        (s, &q["status"]),
        (StatusCode::CREATED, &json!("waiting")),
        "{q}"
    );
    assert!(!q.to_string().contains("hunter2"), "{q}");
    for bad in ["", "   ", &"x".repeat(2001), "a\0b"] {
        let (s, _) = h
            .admin("POST", QUESTIONS, Some(json!({"question": bad})))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad:.5}");
    }
    // Three at a time.
    for expected in [
        StatusCode::CREATED,
        StatusCode::CREATED,
        StatusCode::CONFLICT,
    ] {
        let (s, _) = h.admin("POST", QUESTIONS, ask.clone()).await;
        assert_eq!(s, expected);
    }

    // Others may ask, but do not see what somebody else asked.
    let (_, roles) = h.admin("GET", "/api/v1/roles", None).await;
    for role in ["security_analyst", "auditor"] {
        let all = roles.as_array().expect("roles");
        let id = &all.iter().find(|r| r["name"] == role).expect("role")["id"];
        let (s, v) = h
            .admin(
                "POST",
                "/api/v1/users",
                Some(json!({"username": role, "password": common::ADMIN_PW, "role_ids": [id]})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    sqlx::query("UPDATE users SET must_change_password = false")
        .execute(&pool)
        .await
        .expect("password");
    let analyst = login(&h.app, "security_analyst", common::ADMIN_PW).await;
    let a = Some((analyst.0.as_str(), analyst.1.as_str()));
    let own = format!("{QUESTIONS}/{}", q["id"].as_str().expect("id"));
    assert_eq!(h.admin("GET", &own, None).await.0, StatusCode::OK);
    let (s, _) = json_req(&h.app, "GET", &own, None, a).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = json_req(&h.app, "GET", QUESTIONS, None, a).await;
    assert_eq!(v, json!([]));
    let (s, _) = json_req(&h.app, "PUT", SETTINGS, turned(false), a).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let auditor = login(&h.app, "auditor", common::ADMIN_PW).await;
    let a = Some((auditor.0.as_str(), auditor.1.as_str()));
    let (s, _) = json_req(&h.app, "POST", QUESTIONS, ask, a).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_key_is_never_shown_and_goes_nowhere_else(pool: PgPool) {
    let (h, key) = harness(&pool).await;
    let (s, p) = h
        .admin("POST", PROVIDERS, Some(provider("https://llm.example.com")))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    assert_eq!(p["has_secret"], json!(true));
    let uri = format!("{PROVIDERS}/{}", p["id"].as_str().expect("id"));

    let mut b = provider("https://llm.example.com/v1/");
    b.as_object_mut().expect("body").remove("secret");
    let (s, v) = h.admin("PUT", &uri, Some(b.clone())).await;
    assert_eq!(s, StatusCode::OK, "the same place: {v}");
    for (field, value) in [
        ("url", json!("https://attacker.example")),
        ("url", json!("https://llm.example.com:444")),
        ("kind", json!("ollama")),
        ("ca_pem", json!("-----BEGIN CERTIFICATE-----")),
    ] {
        let mut b = b.clone();
        b["settings"][field] = value;
        let (s, v) = h.admin("PUT", &uri, Some(b)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {v}");
    }
    let mut moved = b.clone();
    moved["settings"]["url"] = json!("https://new.example");
    moved["secret"] = json!("sk-other-key-987654321");
    let (s, _) = h.admin("PUT", &uri, Some(moved)).await;
    assert_eq!(s, StatusCode::OK);

    let anthropic =
        json!({"name": "a", "settings": {"kind": "anthropic", "model": "claude-opus-5-6"}});
    let (s, v) = h.admin("POST", PROVIDERS, Some(anthropic)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "needs a key: {v}");
    let mut one_price = provider("https://x.example");
    one_price["output_price"] = Value::Null;
    let (s, _) = h.admin("POST", PROVIDERS, Some(one_price)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let stored: Vec<String> = sqlx::query_scalar(
        "SELECT details::text FROM audit_logs UNION ALL SELECT secret FROM ai_providers",
    )
    .fetch_all(&pool)
    .await
    .expect("stored");
    let (_, list) = h.admin("GET", PROVIDERS, None).await;
    let all = format!("{stored:?} {list}");
    assert!(
        !all.contains("sk-very") && !all.contains("sk-other"),
        "{all}"
    );

    // A new master key also seals these keys.
    let new = SecretBox::generate_key().expect("key");
    let both = SecretBox::new(Some(&new), &[key]).expect("box");
    let id = both.key_id().expect("id").to_owned();
    let n = invoker_api::bootstrap::rotate_secrets(&pool, &both, &id)
        .await
        .expect("rotate");
    assert_eq!(n, 1);
    let sealed: String = sqlx::query_scalar("SELECT secret FROM ai_providers")
        .fetch_one(&pool)
        .await
        .expect("sealed");
    let context =
        invoker_ai::provider::key_context(p["id"].as_str().expect("id").parse().expect("id"));
    let alone = SecretBox::new(Some(&new), &[]).expect("box");
    assert_eq!(
        alone.open(&context, &sealed).expect("open"),
        "sk-other-key-987654321"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_test_says_what_is_wrong_and_is_counted(pool: PgPool) {
    let (h, _) = harness(&pool).await;
    let fine = json!({
        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}],
        "usage": {"prompt_tokens": 20, "completion_tokens": 1},
    });
    let good = server(200, fine).await;
    let unknown = server(404, json!({"error": {"message": "no model large"}})).await;
    let mut ids = vec![];
    for (name, url) in [("good", &good), ("unknown", &unknown)] {
        let mut b = provider(url);
        b["name"] = json!(name);
        let (s, v) = h.admin("POST", PROVIDERS, Some(b)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        ids.push(format!(
            "{PROVIDERS}/{}/test",
            v["id"].as_str().expect("id")
        ));
    }
    // It works while AI is off.
    let (_, v) = h.admin("POST", &ids[0], None).await;
    assert_eq!((&v["ok"], &v["error"]), (&json!(true), &Value::Null), "{v}");
    let (_, v) = h.admin("POST", &ids[1], None).await;
    assert_eq!(
        (&v["ok"], &v["models"]),
        (&json!(false), &json!(["small"])),
        "{v}"
    );
    let (_, list) = h.admin("GET", PROVIDERS, None).await;
    let states: Vec<&Value> = list
        .as_array()
        .expect("list")
        .iter()
        .map(|p| &p["state"])
        .collect();
    assert_eq!(states, [&json!("ok"), &json!("failing")]);
    let (_, u) = h.admin("GET", "/api/v1/ai/usage", None).await;
    let tokens: i64 = u
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|u| u["input_tokens"].as_i64())
        .sum();
    assert_eq!(tokens, 20, "{u}");
    let mut s = turned(false).expect("settings");
    s["monthly_tokens"] = json!(0);
    h.admin("PUT", SETTINGS, Some(s)).await;
    let (s, _) = h.admin("POST", &ids[0], None).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn answers_need_the_permissions_they_were_made_with(pool: PgPool) {
    let (h, _) = harness(&pool).await;
    h.admin("PUT", SETTINGS, turned(true)).await;
    h.admin("POST", PROVIDERS, Some(provider("https://llm.example.com")))
        .await;
    let ask = json!({"question": "?"});
    let (_, q) = h.admin("POST", QUESTIONS, Some(ask.clone())).await;
    let own = format!("{QUESTIONS}/{}", q["id"].as_str().expect("id"));
    sqlx::query(
        "UPDATE ai_runs SET status = 'answered', answer = 'web-01 has CVE-1', host_ids = ARRAY[gen_random_uuid()], \
           steps = '[{\"tool\": \"host_vulnerabilities\", \"input\": {}, \"outcome\": \"ok\", \"records\": 1}]'",
    )
    .execute(&pool)
    .await
    .expect("answer");
    let (_, v) = h.admin("GET", &own, None).await;
    assert_eq!(
        (&v["hidden"], &v["answer"]),
        (&json!(false), &json!("web-01 has CVE-1"))
    );

    let token = |name: &str, scopes: Value| json!({"name": name, "permissions": scopes});
    for (scopes, hidden) in [
        (json!(["ai.use"]), true),
        (json!(["ai.use", "vulnerabilities.read"]), false),
    ] {
        let (s, t) = h
            .admin("POST", "/api/v1/auth/tokens", Some(token("t", scopes)))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let bearer = format!("Bearer {}", t["secret"].as_str().expect("secret"));
        for uri in [own.as_str(), QUESTIONS] {
            let v = with_token(&h, uri, &bearer).await;
            let v = v.get(0).unwrap_or(&v);
            assert_eq!(v["hidden"], json!(hidden), "{uri}: {v}");
            assert_eq!(v.to_string().contains("CVE-1"), !hidden);
        }
    }

    // Limited to host groups: may ask, but not see hosts of others.
    sqlx::query("UPDATE users SET restricted_to_groups = true")
        .execute(&pool)
        .await
        .expect("limit");
    let (s, v) = h.admin("GET", &own, None).await;
    assert_eq!((s, &v["hidden"]), (StatusCode::OK, &json!(true)));
    let (s, v) = h.admin("POST", QUESTIONS, Some(ask)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_diagnosis_is_about_a_host_that_the_person_may_see(pool: PgPool) {
    let (h, _) = harness(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('a'), 'web-a', '1'), (md5('b'), 'web-b', '1'); \
         INSERT INTO alert_events (kind, severity, title, summary, dedup_key, agent_id) \
           SELECT 'host.reboot', 'high', hostname, 'x', hostname, id FROM agents;",
    )
    .execute(&pool)
    .await
    .expect("hosts");
    let hosts: Vec<(uuid::Uuid, i64)> = sqlx::query_as(
        "SELECT a.id, e.id FROM agents a JOIN alert_events e ON e.agent_id = a.id ORDER BY a.hostname",
    )
    .fetch_all(&pool)
    .await
    .expect("hosts");
    let [(a, alert_a), (b, alert_b)] = hosts[..] else {
        panic!("two hosts");
    };
    let body = |host: uuid::Uuid, alert: Option<i64>| {
        Some(json!({"host_id": host, "alert_id": alert, "question": " "}))
    };
    // Off, like everything else of the AI.
    let (s, _) = h.admin("POST", DIAGNOSES, body(a, None)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    h.admin("PUT", SETTINGS, turned(true)).await;
    h.admin("POST", PROVIDERS, Some(provider("https://llm.example.com")))
        .await;
    for (host, alert) in [
        (uuid::Uuid::new_v4(), None),
        (a, Some(alert_b)),
        (b, Some(9999)),
    ] {
        let (s, _) = h.admin("POST", DIAGNOSES, body(host, alert)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }
    let (s, q) = h.admin("POST", DIAGNOSES, body(a, Some(alert_a))).await;
    assert_eq!(s, StatusCode::CREATED, "{q}");
    assert_eq!(
        (&q["kind"], &q["hostname"], &q["question"]),
        (
            &json!("diagnosis"),
            &json!("web-a"),
            &json!("What is wrong with this host?")
        )
    );
    let details: Value =
        sqlx::query_scalar("SELECT details FROM audit_logs WHERE action = 'ai.ask'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(
        (&details["host"], &details["alert"]),
        (&json!(a), &json!(alert_a))
    );

    // Nor does a token that may not see hosts get the name, although nothing
    // was looked up yet.
    let token = json!({"name": "t", "permissions": ["ai.use"]});
    let (_, t) = h.admin("POST", "/api/v1/auth/tokens", Some(token)).await;
    let bearer = format!("Bearer {}", t["secret"].as_str().expect("secret"));
    let v = with_token(&h, QUESTIONS, &bearer).await;
    assert_eq!(v[0]["hidden"], json!(true));
    let text = v.to_string();
    assert!(
        !text.contains("web-a") && !text.contains(&a.to_string()),
        "{text}"
    );

    // Limited to host groups: neither a new one nor the name in the old one.
    sqlx::query("UPDATE users SET restricted_to_groups = true")
        .execute(&pool)
        .await
        .expect("limit");
    let (s, _) = h.admin("POST", DIAGNOSES, body(a, None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = h.admin("GET", QUESTIONS, None).await;
    assert_eq!(
        (&v[0]["hidden"], &v[0]["hostname"]),
        (&json!(true), &Value::Null)
    );
}

async fn with_token(h: &Harness, uri: &str, bearer: &str) -> Value {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let req = axum::http::Request::get(uri)
        .header("authorization", bearer)
        .body(axum::body::Body::empty())
        .expect("request");
    let r = h.app.clone().oneshot(req).await.expect("response");
    assert_eq!(r.status(), StatusCode::OK);
    let b = r.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&b).expect("json")
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_triage_is_shown_with_its_incident(pool: PgPool) {
    let (h, _) = harness(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('a'), 'web-a', '1'); \
         INSERT INTO security_incidents (number, title, severity, priority, host, agent_id, keys, events, first_event_at, \
           last_event_at) SELECT 1, 'Logins', 'high', 50, hostname, id, ARRAY['k'], 1, now(), now() FROM agents;",
    )
    .execute(&pool)
    .await
    .expect("incident");
    let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM security_incidents")
        .fetch_one(&pool)
        .await
        .expect("incident");
    let uri = format!("/api/v1/soc/incidents/{id}/triages");
    let said = |q: &str| Some(json!({ "question": q }));
    // Off, like everything else of the AI.
    let (s, _) = h.admin("POST", &uri, said("")).await;
    assert_eq!(s, StatusCode::CONFLICT);
    h.admin("PUT", SETTINGS, turned(true)).await;
    h.admin("POST", PROVIDERS, Some(provider("https://llm.example.com")))
        .await;
    let missing = format!("/api/v1/soc/incidents/{}/triages", uuid::Uuid::new_v4());
    for (method, body) in [("POST", said("")), ("GET", None)] {
        let (s, _) = h.admin(method, &missing, body).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method}");
    }
    let (s, q) = h
        .admin("POST", &uri, said(" password=hunter2hunter2 "))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{q}");
    assert_eq!(
        (&q["kind"], &q["incident_id"]),
        (&json!("triage"), &json!(id))
    );
    assert!(!q.to_string().contains("hunter2"), "{q}");
    // One at a time, and not among the questions of the person.
    let (s, v) = h.admin("POST", &uri, said("")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (_, v) = h.admin("GET", QUESTIONS, None).await;
    assert_eq!(v, json!([]));

    // Based on vulnerabilities: whoever may not see these gets no content.
    sqlx::query(
        "UPDATE ai_runs SET status = 'answered', answer = 'zzsecret', triage = '{\"events\": 1, \"verdict\": \"needs_person\", \
           \"leaning\": null, \"why\": null, \"confidence\": \"low\", \"facts\": [], \"against\": \"zzsecret\", \
           \"unknown\": [], \"advice\": [], \"unproven\": []}', \
           steps = '[{\"tool\": \"host_vulnerabilities\", \"input\": {}, \"outcome\": \"ok\", \"records\": 1}]'",
    )
    .execute(&pool)
    .await
    .expect("answer");
    let (_, v) = h.admin("GET", &uri, None).await;
    assert_eq!(
        (&v[0]["triage"]["against"], &v[0]["hidden"]),
        (&json!("zzsecret"), &json!(false))
    );
    let token = json!({"name": "t", "permissions": ["security_events.read"]});
    let (_, t) = h.admin("POST", "/api/v1/auth/tokens", Some(token)).await;
    let bearer = format!("Bearer {}", t["secret"].as_str().expect("secret"));
    let v = with_token(&h, &uri, &bearer).await;
    assert_eq!(v[0]["hidden"], json!(true));
    assert!(!v.to_string().contains("zzsecret"), "{v}");

    // A closed incident is decided.
    let close = json!({"status": "closed", "verdict": "benign", "note": "Our own scan"});
    let (s, _) = h
        .admin(
            "POST",
            &format!("/api/v1/soc/incidents/{id}/status"),
            Some(close),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = h.admin("POST", &uri, said("")).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Asking needs both rights, reading neither.
    for right in ["incidents.write", "ai.use"] {
        let without = "WITH r AS (DELETE FROM role_permissions WHERE permission_code = $1 RETURNING 1) SELECT count(*) FROM r";
        let gone: i64 = sqlx::query_scalar(without)
            .bind(right)
            .fetch_one(&pool)
            .await
            .expect("right");
        assert!(gone > 0);
        let (s, _) = h.admin("POST", &uri, said("")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{right}");
        let (s, _) = h.admin("GET", &uri, None).await;
        assert_eq!(s, StatusCode::OK, "{right}");
        sqlx::query(
            "INSERT INTO role_permissions SELECT id, $1 FROM roles WHERE name = 'administrator'",
        )
        .bind(right)
        .execute(&pool)
        .await
        .expect("right");
    }

    // Limited to host groups, and this host is in none of them.
    sqlx::query("UPDATE users SET restricted_to_groups = true")
        .execute(&pool)
        .await
        .expect("limit");
    for (method, body) in [("POST", said("")), ("GET", None)] {
        let (s, _) = h.admin(method, &uri, body).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method}");
    }
}
