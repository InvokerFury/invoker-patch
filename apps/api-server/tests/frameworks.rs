//! PCI DSS and ISO/IEC 27001: what a judgement needs, who may agree, and
//! that evidence cannot change unnoticed.

mod common;

use axum::http::StatusCode;
use base64::Engine;
use common::{ADMIN_PW, Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;

const PCI: &str = "/api/v1/compliance/frameworks/pci_dss";
const EVIDENCE: &str = "/api/v1/compliance/evidence";
const FINDINGS: &str = "/api/v1/compliance/findings";

type Who = (String, String);

/// A user with one of the built-in roles.
/// Time cannot pass in a test, and the database refuses another last day.
const AGED: &str = "ALTER TABLE evidence DISABLE TRIGGER evidence_no_change; \
    UPDATE evidence SET expires_on = current_date - 2; ALTER TABLE evidence ENABLE TRIGGER evidence_no_change";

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

fn evidence(title: &str) -> Value {
    json!({"title": title, "kind": "organizational", "note": "Signed by the board", "expires_on": day(60),
        "controls": [{"framework": "pci_dss", "control": "6.3"}, {"framework": "iso_27001", "control": "A.8.8"}]})
}

fn with(mut base: Value, patch: Value) -> Value {
    for (k, v) in patch.as_object().expect("patch") {
        base[k] = v.clone();
    }
    base
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn implemented_lasts_as_long_as_its_evidence(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let one = format!("{PCI}/controls/6.3");
    let (s, v) = h.admin("GET", "/api/v1/compliance/frameworks", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (&v[0]["controls"], &v[1]["controls"]),
        (&json!(63), &json!(116))
    );
    assert_eq!(
        (&v[0]["not_assessed"], &v[0]["ready_percent"]),
        (&json!(63), &Value::Null)
    );

    let judged = json!({"status": "implemented", "statement": "Patched every month"});
    let (s, v) = h.admin("PUT", &one, Some(judged.clone())).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "no evidence: {v}");

    let (s, e) = h.admin("POST", EVIDENCE, Some(evidence("Policy"))).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let (s, v) = h.admin("PUT", &one, Some(judged.clone())).await;
    assert_eq!(
        (s, &v["counts_as"]),
        (StatusCode::OK, &json!("implemented")),
        "{v}"
    );
    assert_eq!(v["evidence"]["valid"], 1);
    // One piece is evidence for controls of both frameworks, and decides neither.
    let (_, iso) = h
        .admin(
            "GET",
            "/api/v1/compliance/frameworks/iso_27001/controls/A.8.8",
            None,
        )
        .await;
    assert_eq!(
        (&iso["evidence"]["valid"], &iso["counts_as"]),
        (&json!(1), &json!("not_assessed"))
    );

    // Rejected or expired, it does not carry the judgement any more.
    let id = e["id"].as_str().expect("id");
    let review = format!("{EVIDENCE}/{id}/review");
    let (s, _) = h
        .admin("POST", &review, Some(json!({"review": "rejected"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = h.admin("GET", &one, None).await;
    assert_eq!(v["counts_as"], "needs_review", "{v}");
    let (_, v) = h.admin("GET", "/api/v1/compliance/frameworks", None).await;
    assert_eq!(v[0]["without_valid_evidence"], 1);
    h.admin("POST", &review, Some(json!({"review": "accepted"})))
        .await;
    let (_, v) = h.admin("GET", &one, None).await;
    assert_eq!(v["counts_as"], "implemented");
    let longer = sqlx::query("UPDATE evidence SET expires_on = expires_on + 1")
        .execute(&pool)
        .await;
    assert!(longer.is_err(), "the last day is part of the content");
    sqlx::raw_sql(AGED).execute(&pool).await.expect("expire");
    let (_, v) = h.admin("GET", &one, None).await;
    assert_eq!(v["counts_as"], "needs_review");
    assert_eq!(
        (&v["evidence"]["valid"], &v["evidence"]["expired"]),
        (&json!(0), &json!(1))
    );

    // An overdue review does the same.
    let late = with(judged, json!({"status": "partial", "review_on": day(-2)}));
    let (s, v) = h.admin("PUT", &one, Some(late)).await;
    assert_eq!(
        (s, &v["counts_as"]),
        (StatusCode::OK, &json!("needs_review")),
        "{v}"
    );
    let steps: Vec<&str> = v["history"]
        .as_array()
        .expect("history")
        .iter()
        .filter_map(|s| s["status"].as_str())
        .collect();
    assert_eq!(steps, ["partial", "implemented"]);
    let (_, v) = h
        .admin("GET", &format!("{PCI}/changes?since={}", day(-1)), None)
        .await;
    assert_eq!(
        v,
        json!([{"control": "6.3", "before": "not_assessed", "now": "partial"}])
    );

    for (uri, patch) in [
        (one.as_str(), json!({"status": "certified"})),
        (&one, json!({"status": "not_applicable", "statement": "no"})),
        (
            &one,
            json!({"status": "partial", "statement": "card 4111 1111 1111 1111"}),
        ),
        (&one, json!({"status": "partial", "tested_on": day(3)})),
        (
            &one,
            json!({"status": "partial", "owner_id": uuid::Uuid::new_v4()}),
        ),
        (&one, json!({"status": "partial", "review_on": "soon"})),
    ] {
        let (s, v) = h.admin("PUT", uri, Some(patch.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{patch}: {v}");
    }
    for uri in [
        format!("{PCI}/controls/99.9"),
        "/api/v1/compliance/frameworks/soc2/controls".into(),
    ] {
        assert_eq!(h.admin("GET", &uri, None).await.0, StatusCode::NOT_FOUND);
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_second_person_agrees_that_a_control_does_not_apply(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let ann = user(&h, &pool, "ann", "security_analyst").await;
    let one = format!("{PCI}/controls/9.5");
    let approve = format!("{one}/approve");
    let body = json!({"status": "not_applicable", "statement": "There are no card readers"});
    let seen = |v: &Value| Some(json!({"judged_at": v["judgement"]["judged_at"]}));
    let early = json!({"judged_at": "2026-01-01T00:00:00Z"});
    assert_eq!(
        h.admin("POST", &approve, Some(early)).await.0,
        StatusCode::CONFLICT
    );
    let (s, v) = h.admin("PUT", &one, Some(body.clone())).await;
    assert_eq!(
        (s, &v["counts_as"]),
        (StatusCode::OK, &json!("needs_review"))
    );
    assert_eq!(v["may_approve"], false);
    let first = seen(&v);
    let (s, v) = h.admin("POST", &approve, first.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    // Nobody agrees to something else than what they read.
    let dated = with(body.clone(), json!({"review_on": day(300)}));
    h.admin("PUT", &one, Some(dated.clone())).await;
    let (s, v) = by(&h, &ann, "POST", &approve, first).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (_, v) = by(&h, &ann, "GET", &one, None).await;
    assert_eq!(v["may_approve"], true);
    let (s, v) = by(&h, &ann, "POST", &approve, seen(&v)).await;
    assert_eq!(
        (s, &v["counts_as"]),
        (StatusCode::OK, &json!("not_applicable")),
        "{v}"
    );
    assert_eq!(v["judgement"]["approver_name"], "ann");
    assert_eq!(v["history"][0]["approved"], true);

    // Another date or reason has to be agreed to again, a plan does not.
    let planned = with(dated.clone(), json!({"plan": "Ask the bank"}));
    let (_, v) = h.admin("PUT", &one, Some(planned.clone())).await;
    assert_eq!(v["counts_as"], "not_applicable");
    let later = with(planned, json!({"review_on": day(600)}));
    let (_, v) = by(&h, &ann, "PUT", &one, Some(later)).await;
    assert_eq!(
        (&v["counts_as"], &v["history"][0]["actor_name"]),
        (&json!("needs_review"), &json!("ann")),
        "{v}"
    );
    let other = with(
        body,
        json!({"statement": "Card readers belong to the bank"}),
    );
    let (_, v) = h.admin("PUT", &one, Some(other)).await;
    assert_eq!(v["counts_as"], "needs_review", "{v}");
    let gone = sqlx::query("DELETE FROM framework_control_history")
        .execute(&pool)
        .await;
    assert!(gone.is_err(), "the history stays");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn evidence_cannot_change_unnoticed(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let bytes = b"<script>alert(1)</script>".to_vec();
    let file = json!({"name": "../board minutes.txt", "base64": base64::engine::general_purpose::STANDARD.encode(&bytes)});
    let (s, e) = h
        .admin(
            "POST",
            EVIDENCE,
            Some(with(evidence("Minutes"), json!({"file": file}))),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        (&e["file_name"], &e["file_bytes"]),
        (&json!(".._board_minutes.txt"), &json!(bytes.len()))
    );
    let one = format!("{EVIDENCE}/{}", e["id"].as_str().expect("id"));
    let (_, v) = h.admin("GET", &format!("{one}/check"), None).await;
    assert_eq!(v["intact"], true);
    let resp = {
        use axum::body::Body;
        use tower::ServiceExt;
        let req = axum::http::Request::get(format!("{one}/file"))
            .header("cookie", &h.cookie)
            .body(Body::empty())
            .expect("req");
        h.app.clone().oneshot(req).await.expect("file")
    };
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    assert!(
        resp.headers()["content-disposition"]
            .to_str()
            .expect("d")
            .starts_with("attachment")
    );
    let got = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    assert_eq!(got.as_ref(), bytes);

    let changed = sqlx::query("UPDATE evidence SET note = 'x'")
        .execute(&pool)
        .await;
    assert!(changed.is_err(), "the database refuses it");
    // Somebody who can turn the trigger off is still found out.
    sqlx::raw_sql(
        "ALTER TABLE evidence DISABLE TRIGGER evidence_no_change; UPDATE evidence SET note = 'x'; \
         ALTER TABLE evidence ENABLE TRIGGER evidence_no_change",
    )
    .execute(&pool)
    .await
    .expect("tamper");
    let (_, v) = h.admin("GET", &format!("{one}/check"), None).await;
    assert_eq!(v["intact"], false);
    let (s, _) = h.admin("GET", &format!("{one}/file"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let link = json!({"controls": [{"framework": "pci_dss", "control": "12.1"}]});
    let (s, v) = h.admin("PUT", &one, Some(link)).await;
    assert_eq!(
        (s, v["controls"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(1))
    );
    assert_eq!(
        h.admin("DELETE", &one, None).await.0,
        StatusCode::NO_CONTENT
    );
    let digest: String = sqlx::query_scalar(
        "SELECT details->>'sha256' FROM audit_logs WHERE action = 'evidence.delete'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(digest, e["digest"]);

    for bad in [
        json!({"note": ""}),
        json!({"note": "the password is password=Sup3rSecret99"}),
        json!({"kind": "certified"}),
        json!({"link": "javascript:alert(1)"}),
        json!({"expires_on": day(-1)}),
        json!({"controls": []}),
        json!({"controls": [{"framework": "pci_dss", "control": "A.8.8"}]}),
        json!({"file": {"name": "x.txt", "base64": "***"}}),
        json!({"file": {"name": "x.txt", "base64": ""}}),
        // A page, although its content is harmless text.
        json!({"file": {"name": "x.html", "base64": "eA=="}}),
        json!({"file": {"name": "x.pdf", "base64": "eA=="}}),
        json!({"digest": "x"}),
    ] {
        let (s, v) = h
            .admin("POST", EVIDENCE, Some(with(evidence("x"), bad.clone())))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }
}

/// A file may be larger than other requests, up to its own limit.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_file_has_its_own_size_limit(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let of = |n: usize| {
        let mut bytes = b"%PDF-".to_vec();
        bytes.resize(n, 7);
        let base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        with(
            evidence("Scan"),
            json!({"file": {"name": "scan.pdf", "base64": base64}}),
        )
    };
    let max = 10 * 1024 * 1024;
    let (s, _) = h.admin("POST", EVIDENCE, Some(of(max))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = h.admin("POST", EVIDENCE, Some(of(max + 1))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = h.admin("POST", EVIDENCE, Some(of(max + 200_000))).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let (s, _) = h.admin("POST", FINDINGS, Some(of(3 * 1024 * 1024))).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn readers_do_not_write_or_see_restricted_evidence(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let auditor = user(&h, &pool, "eva", "auditor").await;
    let operator = user(&h, &pool, "olaf", "patch_operator").await;
    let secret = with(evidence("Pentest"), json!({"restricted": true}));
    let (_, e) = h.admin("POST", EVIDENCE, Some(secret)).await;
    h.admin("POST", EVIDENCE, Some(evidence("Policy"))).await;
    let one = format!("{EVIDENCE}/{}", e["id"].as_str().expect("id"));

    let (s, v) = by(&h, &auditor, "GET", EVIDENCE, None).await;
    assert_eq!((s, &v["total"]), (StatusCode::OK, &json!(1)), "{v}");
    assert!(!v.to_string().contains("Pentest"));
    for uri in [format!("{one}/check"), format!("{one}/file")] {
        assert_eq!(
            by(&h, &auditor, "GET", &uri, None).await.0,
            StatusCode::NOT_FOUND
        );
    }
    let finding = json!({"title": "x", "severity": "low"});
    for (method, uri, body) in [
        ("POST", EVIDENCE.to_owned(), Some(evidence("x"))),
        ("POST", format!("{EVIDENCE}/collect"), None),
        ("PUT", one.clone(), Some(json!({"controls": []}))),
        ("DELETE", one.clone(), None),
        (
            "POST",
            format!("{one}/review"),
            Some(json!({"review": "accepted"})),
        ),
        (
            "PUT",
            format!("{PCI}/controls/6.3"),
            Some(json!({"status": "partial"})),
        ),
        (
            "POST",
            format!("{PCI}/controls/6.3/approve"),
            Some(json!({"judged_at": "2026-01-01T00:00:00Z"})),
        ),
        (
            "POST",
            FINDINGS.to_owned(),
            Some(json!({"framework": "pci_dss", "control": "6.3", "finding": finding})),
        ),
        ("GET", "/api/v1/compliance/owners".to_owned(), None),
    ] {
        let (s, v) = by(&h, &auditor, method, &uri, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }
    let (s, _) = by(&h, &operator, "GET", "/api/v1/compliance/frameworks", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn findings_are_assigned_and_resolved(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (_, owners) = h.admin("GET", "/api/v1/compliance/owners", None).await;
    let owner = owners[0]["id"].clone();
    let body = json!({"title": "No review of rules", "severity": "high", "owner_id": owner, "due_on": day(-1)});
    let new = json!({"framework": "pci_dss", "control": "1.2", "finding": body});
    let (s, v) = h.admin("POST", FINDINGS, Some(new.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let one = format!("{FINDINGS}/{}", v["id"].as_str().expect("id"));
    let (_, v) = h.admin("GET", FINDINGS, None).await;
    assert_eq!(
        (&v[0]["overdue"], &v[0]["owner_name"]),
        (&json!(true), &json!("admin"))
    );
    let (_, v) = h.admin("GET", "/api/v1/compliance/frameworks", None).await;
    assert_eq!(v[0]["open_findings"], 1);

    let done = with(body.clone(), json!({"resolution": "Reviewed on Monday"}));
    assert_eq!(
        h.admin("PUT", &one, Some(done)).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, v) = h.admin("GET", FINDINGS, None).await;
    assert_eq!(v, json!([]));
    let (_, v) = h
        .admin("GET", &format!("{FINDINGS}?resolved=true"), None)
        .await;
    assert_eq!(
        (&v[0]["resolver_name"], &v[0]["overdue"]),
        (&json!("admin"), &json!(false))
    );
    assert_eq!(
        h.admin("PUT", &one, Some(body)).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, v) = h.admin("GET", FINDINGS, None).await;
    assert_eq!(v[0]["resolution"], Value::Null, "open again");
    // Every id that a client gets works in filters and bodies too.
    let iso = with(
        new.clone(),
        json!({"framework": "iso_27001", "control": "A.8.8"}),
    );
    let (s, v) = h.admin("POST", FINDINGS, Some(iso)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for (f, c) in [("pci_dss", "1.2"), ("iso_27001", "A.8.8")] {
        for list in [FINDINGS, EVIDENCE] {
            let url = format!("{list}?framework={f}&control={c}");
            let (s, v) = h.admin("GET", &url, None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            if list == FINDINGS {
                assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
            }
        }
    }
    let bad = with(new, json!({"control": "A.5.1"}));
    assert_eq!(
        h.admin("POST", FINDINGS, Some(bad)).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_platform_collects_only_what_it_has(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let collect = format!("{EVIDENCE}/collect");
    let (s, v) = h.admin("POST", &collect, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, all) = h.admin("GET", EVIDENCE, None).await;
    let mut from: Vec<&str> = all["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|e| e["collector"].as_str())
        .collect();
    from.sort_unstable();
    let digests: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs a JOIN evidence e ON e.id::text = a.target_id \
         WHERE a.action = 'evidence.collect' AND a.details->>'sha256' = e.digest",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(digests, 2);
    // No hosts, no events: nothing is said about them.
    assert_eq!(from, ["accounts", "audit_log"]);
    let accounts = all["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|e| e["collector"] == "accounts")
        .expect("accounts");
    assert_eq!(
        accounts["facts"][0],
        json!({"label": "Active users", "value": "1"})
    );
    let check = format!("{EVIDENCE}/{}/check", accounts["id"].as_str().expect("id"));
    assert_eq!(h.admin("GET", &check, None).await.1["intact"], true);
    let (_, v) = h.admin("POST", &collect, None).await;
    assert_eq!(v["stored"], 0, "pressed twice");
    let (_, v) = h.admin("GET", "/api/v1/compliance/frameworks", None).await;
    assert_eq!(
        (&v[0]["not_assessed"], &v[1]["not_assessed"]),
        (&json!(63), &json!(116)),
        "it judges nothing"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_assessment_is_a_report(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let body = json!({"status": "partial", "statement": "=HYPERLINK(1)", "plan": "Finish it"});
    h.admin("PUT", &format!("{PCI}/controls/6.3"), Some(body))
        .await;
    let get = async |uri: &str| {
        use tower::ServiceExt;
        let req = axum::http::Request::get(uri)
            .header("cookie", &h.cookie)
            .body(axum::body::Body::empty())
            .expect("req");
        let r = h.app.clone().oneshot(req).await.expect("report");
        (
            r.status(),
            axum::body::to_bytes(r.into_body(), 1 << 24)
                .await
                .expect("body"),
        )
    };
    let (s, csv) = get("/api/v1/reports/pci_dss").await;
    let csv = String::from_utf8_lossy(&csv);
    assert_eq!(s, StatusCode::OK, "{csv}");
    assert!(csv.contains("'=HYPERLINK(1)"), "{csv}");
    assert_eq!(csv.matches("Not assessed").count(), 62);
    let (s, pdf) = get("/api/v1/reports/iso_27001?format=pdf").await;
    assert!(s.is_success() && pdf.starts_with(b"%PDF"));
    let (s, _) = get("/api/v1/reports/pci_dss?environment=production").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}
