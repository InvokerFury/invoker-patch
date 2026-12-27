//! Risk register: what a rating needs, and who may agree to accept a risk.

mod common;

use axum::http::StatusCode;
use common::{ADMIN_PW, Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;

const RISKS: &str = "/api/v1/compliance/risks";

type Who = (String, String);

/// A user with one of the built-in roles.
async fn user(h: &Harness, pool: &PgPool, name: &str, role: &str) -> Who {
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

async fn by(
    h: &Harness,
    who: &Who,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    json_req(&h.app, method, uri, body, Some((&who.0, &who.1))).await
}

fn day(offset: i64) -> String {
    (time::OffsetDateTime::now_utc().date() + time::Duration::days(offset)).to_string()
}

fn with(mut base: Value, patch: Value) -> Value {
    for (k, v) in patch.as_object().expect("patch") {
        base[k] = v.clone();
    }
    base
}

fn risk() -> Value {
    json!({"title": "Old web server", "asset": "Shop", "threat": "Known holes are used", "likelihood": 4, "impact": 5,
        "controls": [{"framework": "pci_dss", "control": "6.3"}, {"framework": "iso_27001", "control": "A.8.8"}]})
}

fn accepted() -> Value {
    with(
        risk(),
        json!({"treatment": "accept", "reason": "Replaced in spring", "review_on": day(90)}),
    )
}

async fn add(h: &Harness, body: Value) -> (String, Value) {
    let (s, v) = h.admin("POST", RISKS, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    (format!("{RISKS}/{}", v["id"].as_str().expect("id")), v)
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_rating_is_checked_and_scored(pool: PgPool) {
    let h = Harness::new(&pool).await;
    for (patch, why) in [
        (json!({"likelihood": 0}), "scale"),
        (json!({"impact": 6}), "scale"),
        (json!({"title": " "}), "title"),
        (json!({"residual_likelihood": 2}), "half of what is left"),
        (
            json!({"measures": "x", "residual_likelihood": 5, "residual_impact": 5}),
            "more is left than there was",
        ),
        (
            json!({"residual_likelihood": 1, "residual_impact": 5}),
            "smaller without a measure",
        ),
        (json!({"treatment": "ignore"}), "treatment"),
        (json!({"closed_reason": "Gone"}), "a new one is open"),
        (json!({"plan": "Card 4111 1111 1111 1111"}), "card number"),
        (
            json!({"controls": [{"framework": "pci_dss", "control": "99"}]}),
            "control",
        ),
        (
            json!({"owner_id": "00000000-0000-0000-0000-0000000000aa"}),
            "owner",
        ),
        (json!({"score": 1}), "unknown field"),
    ] {
        let (s, v) = h.admin("POST", RISKS, Some(with(risk(), patch))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{why}: {v}");
    }

    let (one, v) = add(&h, risk()).await;
    assert_eq!(
        (&v["number"], &v["score"], &v["level"], &v["state"]),
        (
            &json!(1),
            &json!(20),
            &json!("critical"),
            &json!("undecided")
        )
    );
    let treated = with(
        risk(),
        json!({"treatment": "mitigate", "measures": "Patched every week", "residual_likelihood": 1,
            "residual_impact": 5, "review_on": day(30)}),
    );
    let (s, v) = h.admin("PUT", &one, Some(treated.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["score"], &v["level"], &v["inherent_level"], &v["state"]),
        (
            &json!(5),
            &json!("medium"),
            &json!("critical"),
            &json!("in_treatment")
        )
    );
    assert_eq!(v["history"].as_array().map(Vec::len), Some(2));
    assert_eq!(v["history"][1]["entry"]["likelihood"], 4);

    // The plan is not a rating.
    let (_, v) = h
        .admin(
            "PUT",
            &one,
            Some(with(treated.clone(), json!({"plan": "New server"}))),
        )
        .await;
    assert_eq!(v["history"].as_array().map(Vec::len), Some(2));

    add(&h, with(risk(), json!({"title": "Second", "controls": []}))).await;
    let of = async |q: &str| {
        let (s, v) = h.admin("GET", &format!("{RISKS}{q}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let l = v.as_array().expect("list").clone();
        l.iter()
            .map(|r| r["number"].as_i64().expect("number"))
            .collect::<Vec<_>>()
    };
    assert_eq!(of("").await, [2, 1], "the highest score first");
    assert_eq!(of("?framework=iso_27001&control=A.8.8").await, [1]);
    assert_eq!(of("?control=A.8.8").await, [1]);
    assert!(of("?framework=iso_27001&control=A.8.9").await.is_empty());

    let gone = with(
        treated.clone(),
        json!({"closed_reason": "Server is switched off"}),
    );
    let (s, v) = h.admin("PUT", &one, Some(gone)).await;
    assert_eq!((s, &v["state"]), (StatusCode::OK, &json!("closed")), "{v}");
    assert_eq!(
        (of("").await, of("?closed=true").await),
        (vec![2], vec![2, 1])
    );
    let (_, v) = h.admin("PUT", &one, Some(treated)).await;
    assert_eq!(v["state"], "in_treatment", "open again");

    let late = "UPDATE risks SET review_on = current_date - 1 WHERE number = 1";
    sqlx::query(late).execute(&pool).await.expect("late");
    let (_, v) = h.admin("GET", &one, None).await;
    assert_eq!(
        (&v["state"], &v["overdue"]),
        (&json!("needs_review"), &json!(true))
    );
    let gone = sqlx::query("DELETE FROM risk_history").execute(&pool).await;
    assert!(gone.is_err(), "history stays");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_second_person_agrees_to_accept_a_risk(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let bob = user(&h, &pool, "bob", "administrator").await;
    for patch in [
        json!({"reason": "Because"}),
        json!({"review_on": null}),
        json!({"review_on": day(-1)}),
        json!({"review_on": day(400)}),
    ] {
        let (s, v) = h.admin("POST", RISKS, Some(with(accepted(), patch))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    }
    // A far date from another treatment does not become the date of an acceptance.
    let far = json!({"treatment": "mitigate", "review_on": day(900)});
    let (one, _) = add(&h, with(accepted(), far)).await;
    let (s, _) = h
        .admin(
            "PUT",
            &one,
            Some(with(accepted(), json!({"review_on": day(900)}))),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, v) = h.admin("PUT", &one, Some(accepted())).await;
    assert_eq!((s, &v["state"]), (StatusCode::OK, &json!("waiting")), "{v}");
    assert_eq!(v["may_approve"], false, "not by whoever decided");
    let approve = format!("{one}/approve");
    let seen = json!({"judged_at": v["judged_at"]});
    let (s, _) = h.admin("POST", &approve, Some(seen.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Changed after it was read.
    let other = with(accepted(), json!({"impact": 4}));
    h.admin("PUT", &one, Some(other.clone())).await;
    let (s, _) = by(&h, &bob, "POST", &approve, Some(seen)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, v) = by(&h, &bob, "GET", &one, None).await;
    assert_eq!(v["may_approve"], true);
    let seen = json!({"judged_at": v["judged_at"]});
    let (s, v) = by(&h, &bob, "POST", &approve, Some(seen.clone())).await;
    assert_eq!(
        (s, &v["state"]),
        (StatusCode::OK, &json!("accepted")),
        "{v}"
    );
    assert_eq!(
        (&v["approver_name"], &v["history"][0]["approved"]),
        (&json!("bob"), &json!(true))
    );
    let (s, _) = by(&h, &bob, "POST", &approve, Some(seen)).await;
    assert_eq!(s, StatusCode::CONFLICT, "twice");

    // The plan and the controls are not what was agreed to. The rating is.
    let plan = with(
        other.clone(),
        json!({"plan": "Buy a new one", "controls": []}),
    );
    let (_, v) = h.admin("PUT", &one, Some(plan)).await;
    assert_eq!(
        (&v["state"], &v["controls"]),
        (&json!("accepted"), &json!([]))
    );
    let (_, v) = h.admin("PUT", &one, Some(accepted())).await;
    assert_eq!(
        (&v["state"], &v["approver_name"]),
        (&json!("waiting"), &Value::Null)
    );

    // Correcting a word does not make somebody else the one who decided.
    let (_, v) = by(
        &h,
        &bob,
        "PUT",
        &one,
        Some(with(accepted(), json!({"title": "Old shop"}))),
    )
    .await;
    assert_eq!(
        (&v["judge_name"], &v["may_approve"]),
        (&json!("bob"), &json!(false))
    );
    let seen = json!({"judged_at": v["judged_at"]});
    for who in [&(h.cookie.clone(), h.csrf.clone()), &bob] {
        let (s, _) = by(&h, who, "POST", &approve, Some(seen.clone())).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // Nobody agrees to something that has ended.
    let cat = user(&h, &pool, "cat", "administrator").await;
    let late = "UPDATE risks SET review_on = current_date - 1";
    sqlx::query(late).execute(&pool).await.expect("late");
    let (_, v) = by(&h, &cat, "GET", &one, None).await;
    assert_eq!(
        (&v["state"], &v["may_approve"]),
        (&json!("waiting"), &json!(false))
    );
    let (s, _) = by(&h, &cat, "POST", &approve, Some(seen)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let past = with(
        accepted(),
        json!({"title": "Old shop", "review_on": day(-1)}),
    );
    let plan = with(past.clone(), json!({"plan": "Soon"}));
    let (s, _) = h.admin("PUT", &one, Some(plan)).await;
    assert_eq!(s, StatusCode::OK, "the plan alone");
    let (s, _) = h
        .admin("PUT", &one, Some(with(past, json!({"impact": 2}))))
        .await;
    assert_eq!(
        s,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a new rating needs a new date"
    );

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE target_type = 'risk' AND outcome = 'success' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        [
            "risk.add",
            "risk.update",
            "risk.update",
            "risk.approve",
            "risk.update",
            "risk.update",
            "risk.update",
            "risk.update"
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_register_has_a_limit(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (one, _) = add(&h, risk()).await;
    let closed = with(risk(), json!({"closed_reason": "Gone"}));
    h.admin("PUT", &one, Some(closed)).await;
    sqlx::query(
        "INSERT INTO risks (number, title, asset, threat, likelihood, impact, creator_name, judge_name) \
         SELECT n, 'x', 'x', 'x', 1, 1, 'x', 'x' FROM generate_series(2, 1001) n",
    )
    .execute(&pool)
    .await
    .expect("risks");
    for (method, uri) in [("POST", RISKS), ("PUT", one.as_str())] {
        let (s, v) = h.admin(method, uri, Some(risk())).await;
        assert_eq!(s, StatusCode::CONFLICT, "{method}: {v}");
    }
    let (_, v) = h.admin("GET", &one, None).await;
    assert_eq!(v["state"], "closed", "nothing was stored");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn readers_read_and_the_register_is_a_report(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let auditor = user(&h, &pool, "ann", "auditor").await;
    let (one, v) = add(&h, accepted()).await;
    let (s, v2) = by(&h, &auditor, "GET", &one, None).await;
    assert_eq!((s, &v2["may_approve"]), (StatusCode::OK, &json!(false)));
    let seen = json!({"judged_at": v["judged_at"]});
    for (method, uri, body) in [
        ("POST", RISKS.to_owned(), risk()),
        ("PUT", one.clone(), risk()),
        ("POST", format!("{one}/approve"), seen),
    ] {
        let (s, _) = by(&h, &auditor, method, &uri, Some(body)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    let get = async |uri: &str| {
        use tower::ServiceExt;
        let req = axum::http::Request::get(uri)
            .header("cookie", &h.cookie)
            .body(axum::body::Body::empty())
            .expect("req");
        let r = h.app.clone().oneshot(req).await.expect("report");
        let s = r.status();
        let body = axum::body::to_bytes(r.into_body(), 1 << 24).await;
        (s, body.expect("body"))
    };
    let (s, csv) = get("/api/v1/reports/risks").await;
    let csv = String::from_utf8_lossy(&csv);
    assert_eq!(s, StatusCode::OK, "{csv}");
    for part in ["Old web server", "4 x 5 = 20", "Waiting", "pci_dss 6.3"] {
        assert!(csv.contains(part), "{part}: {csv}");
    }
    let (s, pdf) = get("/api/v1/reports/risks?format=pdf").await;
    assert!(s.is_success() && pdf.starts_with(b"%PDF"));
    let (s, _) = get("/api/v1/reports/risks?environment=production").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "no filters");
}
