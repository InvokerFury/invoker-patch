//! Report exports: CSV and PDF, filters, formula-injection guard, limits,
//! freshness warning, audit and permissions.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::Harness;
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

struct Resp {
    status: StatusCode,
    ctype: String,
    disposition: String,
    omitted: String,
    body: Vec<u8>,
}

async fn get(h: &Harness, uri: &str) -> Resp {
    let req = Request::builder()
        .uri(uri)
        .header(header::COOKIE, &h.cookie)
        .body(Body::empty())
        .expect("req");
    let resp = h.app.clone().oneshot(req).await.expect("resp");
    let hv = |n: &str| {
        resp.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let (status, ctype, disposition, omitted) = (
        resp.status(),
        hv("content-type"),
        hv("content-disposition"),
        hv("x-report-omitted-rows"),
    );
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("b")
        .to_bytes()
        .to_vec();
    Resp {
        status,
        ctype,
        disposition,
        omitted,
        body,
    }
}

async fn seed(pool: &PgPool) -> (Uuid, Uuid) {
    let mk = |name: &'static str, env: &'static str| async move {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO agents (machine_id, hostname, agent_version, assessment_state, environment) \
             VALUES (md5($1), $1, '0.1.0', 'ok', $2) RETURNING id",
        )
        .bind(name)
        .bind(env)
        .fetch_one(pool)
        .await
        .expect("agent")
    };
    let web = mk("web-01", "production").await;
    let lab = mk("lab-01", "staging").await;
    for (id, sev, kev) in [
        ("CVE-2024-0001", "critical", true),
        ("CVE-2024-0002", "medium", false),
    ] {
        sqlx::query("INSERT INTO cves (id, severity, kev, cvss_score) VALUES ($1, $2, $3, 9.8)")
            .bind(id)
            .bind(sev)
            .bind(kev)
            .execute(pool)
            .await
            .expect("cve");
    }
    for (agent, cve, pkg, resolved) in [
        (web, "CVE-2024-0001", "=cmd|' /C calc'!A0", false),
        (web, "CVE-2024-0002", "zlib", true),
        (lab, "CVE-2024-0002", "zlib", false),
    ] {
        sqlx::query(
            "INSERT INTO vulnerability_assessments (agent_id, cve_id, package, arch, installed_version, fix_available, \
               state, confidence, distro, distro_version, risk_level, risk_score, sla_due_at, resolved_at, resolution) \
             VALUES ($1, $2, $3, 'x86_64', '1.0', true, CASE WHEN $4 THEN 'fixed' ELSE 'vulnerable' END, 'high', \
               'ubuntu', '24.04', 'high', 70, now() - interval '1 day', \
               CASE WHEN $4 THEN now() END, CASE WHEN $4 THEN 'package_updated' END)",
        )
        .bind(agent)
        .bind(cve)
        .bind(pkg)
        .bind(resolved)
        .execute(pool)
        .await
        .expect("finding");
    }
    sqlx::query(
        "WITH j AS (INSERT INTO patch_jobs (name, selection, status, created_by, finished_at) \
           VALUES ('Fix xz', '{\"kind\":\"cves\",\"ids\":[\"CVE-2024-0001\"]}', 'completed', \
                   (SELECT id FROM users LIMIT 1), now()) RETURNING id) \
         INSERT INTO patch_job_targets (job_id, agent_id, status, finished_at, plan_changes) \
         SELECT j.id, $1, 'verified', now(), 2 FROM j",
    )
    .bind(web)
    .execute(pool)
    .await
    .expect("job");
    (web, lab)
}

#[sqlx::test(migrations = "../../migrations")]
async fn csv_and_pdf_reports(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (web, _) = seed(&pool).await;

    // Vulnerabilities CSV: open only by default, highest risk first,
    // formulas neutralised.
    let r = get(&h, "/api/v1/reports/vulnerabilities").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.ctype.starts_with("text/csv"));
    assert!(
        r.disposition.contains("invoker-vulnerabilities-"),
        "{}",
        r.disposition
    );
    assert_eq!(r.omitted, "0");
    let csv = String::from_utf8(r.body).expect("utf8");
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines[0].starts_with("Host,Environment,Groups,OS,CVE,"));
    assert_eq!(lines.len(), 3, "{csv}");
    assert!(csv.contains(",'=cmd|' /C calc'!A0,"), "{csv}");
    assert!(!csv.contains(",=cmd"));

    let r = get(
        &h,
        "/api/v1/reports/vulnerabilities?status=all&environment=production",
    )
    .await;
    let csv = String::from_utf8(r.body).expect("utf8");
    assert_eq!(csv.lines().count(), 3, "{csv}");
    assert!(csv.contains("fixed (package updated)"));
    let r = get(
        &h,
        "/api/v1/reports/vulnerabilities?severity=critical&cve_id=cve-2024-0001",
    )
    .await;
    assert_eq!(String::from_utf8(r.body).expect("utf8").lines().count(), 2);
    let r = get(
        &h,
        &format!("/api/v1/reports/vulnerabilities?agent_id={web}&from=2000-01-01&to=2000-01-02"),
    )
    .await;
    assert_eq!(String::from_utf8(r.body).expect("utf8").lines().count(), 1);

    // PDF: a document, with the stale intelligence warning (no source has
    // ever synced in this database).
    let r = get(&h, "/api/v1/reports/vulnerabilities?format=pdf").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.ctype, "application/pdf");
    assert!(r.body.starts_with(b"%PDF-"));
    let text = String::from_utf8_lossy(&r.body);
    assert!(
        text.contains("not current"),
        "freshness warning missing: {}",
        text.lines()
            .filter(|l| l.contains("Tj"))
            .take(6)
            .collect::<Vec<_>>()
            .join(" / ")
    );

    // Benchmark results do not depend on the CVE sources.
    let r = get(&h, "/api/v1/reports/benchmark?format=pdf").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&r.body).contains("not current"));

    let r = get(&h, "/api/v1/reports/compliance?format=pdf").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&r.body).contains("Patch compliance report"));
    let r = get(&h, "/api/v1/reports/compliance").await;
    let csv = String::from_utf8(r.body).expect("utf8");
    assert!(csv.starts_with("Host,Environment"));
    assert!(csv.contains("web-01,production,,"));

    let r = get(
        &h,
        "/api/v1/reports/patches?cve_id=CVE-2024-0001&status=verified",
    )
    .await;
    let csv = String::from_utf8(r.body).expect("utf8");
    assert!(csv.contains("Fix xz,completed,cves,web-01"), "{csv}");
    let r = get(&h, "/api/v1/reports/patches?cve_id=CVE-2024-9999").await;
    assert_eq!(String::from_utf8(r.body).expect("utf8").lines().count(), 1);

    // Validation.
    for bad in [
        "/api/v1/reports/vulnerabilities?format=xlsx",
        "/api/v1/reports/vulnerabilities?from=2024-13-01",
        "/api/v1/reports/vulnerabilities?from=2024-02-01&to=2024-01-01",
        "/api/v1/reports/vulnerabilities?severity=urgent",
        "/api/v1/reports/vulnerabilities?status=verified",
        "/api/v1/reports/patches?status=open",
        "/api/v1/reports/vulnerabilities?cve_id=nope",
    ] {
        assert_eq!(
            get(&h, bad).await.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}"
        );
    }
    assert_eq!(
        get(&h, "/api/v1/reports/users").await.status,
        StatusCode::NOT_FOUND
    );

    // Every export is audited.
    let exports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'report.export'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(exports, 10);

    // Without a session: 401.
    let req = Request::builder()
        .uri("/api/v1/reports/vulnerabilities")
        .body(Body::empty())
        .expect("req");
    let resp = h.app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn branding(pool: PgPool) {
    use base64::Engine;
    use serde_json::json;
    const URI: &str = "/api/v1/branding";
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let h = Harness::new(&pool).await;
    let logo = invoker_reporting::logo::Logo {
        width: 3,
        height: 1,
        rgb: vec![9; 9],
        alpha: vec![255, 128, 0],
    };
    let mut png = logo.encode().expect("png");
    let clean = b64(&png);
    png.extend(b"<script>alert(1)</script>");

    for bad in [
        json!({"organization": "x".repeat(61), "logo": null}),
        json!({"organization": "a\u{202e}b", "logo": null}),
        json!({"organization": null, "logo": "not base64!"}),
        json!({"organization": null, "logo": b64(b"<svg onload='alert(1)'/>")}),
        json!({"organization": null, "logo": null, "product_name": "Other"}),
    ] {
        let (s, r) = h.admin("PUT", URI, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad} {r}");
    }
    let good = json!({"organization": " Example Corp ", "logo": b64(&png)});
    let (s, r) = h.admin("PUT", URI, Some(good)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // Stored from the pixels, so what was appended is gone.
    let want = json!({"organization": "Example Corp", "logo": clean});
    assert_eq!(r, want);
    // The login page reads it without a session; saving it again keeps it.
    let (s, r) = common::json_req(&h.app, "GET", URI, None, None).await;
    assert_eq!((s, &r), (StatusCode::OK, &want));
    let (s, r) = h.admin("PUT", URI, Some(want.clone())).await;
    assert_eq!((s, r), (StatusCode::OK, want));

    let r = get(&h, "/api/v1/reports/compliance?format=pdf").await;
    let text = String::from_utf8_lossy(&r.body).into_owned();
    assert!(text.contains("Example Corp - Invoker Unified Platform") && text.contains("/Logo Do"));

    let (s, r) = h
        .admin("PUT", URI, Some(json!({"organization": "", "logo": null})))
        .await;
    assert_eq!(
        (s, r),
        (StatusCode::OK, json!({"organization": null, "logo": null}))
    );
    let details: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM audit_logs WHERE action = 'branding.update' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(details.len(), 3);
    assert_eq!(
        details[0],
        json!({"organization": "Example Corp", "logo": true})
    );
}
