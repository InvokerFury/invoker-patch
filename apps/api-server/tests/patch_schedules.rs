//! Patch schedule API: validation, permissions, the guards on what a
//! schedule uses, and approval of the jobs it creates.

mod common;

use axum::http::StatusCode;
use common::{Harness, json_req, login};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const PATH: &str = "/api/v1/patch-schedules";
const PW: &str = "Sign-Off-Battery-Staple-77";

/// A user holding a new role with these permissions, signed in.
async fn user_with(
    h: &Harness,
    pool: &PgPool,
    name: &str,
    permissions: &[&str],
) -> (String, String) {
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

async fn group_and_window(h: &Harness) -> (Value, Value) {
    let (s, g) = h
        .admin("POST", "/api/v1/host-groups", Some(json!({"name": "web"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let (s, w) = h
        .admin(
            "POST",
            "/api/v1/maintenance-windows",
            Some(
                json!({"name": "Saturday night", "days_of_week": [6], "start_time": "22:00",
                "duration_minutes": 240, "utc_offset_minutes": 420}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{w}");
    (g["id"].clone(), w["id"].clone())
}

fn schedule(group: &Value, window: &Value) -> Value {
    json!({"name": "Weekly", "group_id": group, "selection": "security", "maintenance_window_id": window,
        "auto_start": true, "frequency": "weekly", "weekday": 5, "hour": 9, "minute": 0,
        "timezone": "Asia/Jakarta"})
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn schedules(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (g, w) = group_and_window(&h).await;
    let good = schedule(&g, &w);
    for (field, value) in [
        ("name", json!("")),
        ("group_id", json!(Uuid::new_v4())),
        ("group_id", json!(null)),
        // Only what can be planned again every time.
        ("selection", json!("remove")),
        ("selection", json!({"kind": "all"})),
        ("reboot", json!("always")),
        ("maintenance_window_id", json!(Uuid::new_v4())),
        // Starting on approval without a window would patch at once.
        ("maintenance_window_id", json!(null)),
        ("canary_count", json!(101)),
        ("max_parallel", json!(0)),
        ("apply_timeout_minutes", json!(5)),
        ("frequency", json!("hourly")),
        ("weekday", json!(null)),
        ("minute", json!(60)),
        ("timezone", json!("Mars/Base")),
        ("command", json!("reboot")),
    ] {
        let mut b = good.clone();
        b[field] = value;
        let (s, r) = h.admin("POST", PATH, Some(b.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {b} {r}");
    }
    let (s, c) = h.admin("POST", PATH, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(
        (
            &c["group_name"],
            &c["maintenance_window"],
            &c["canary_count"]
        ),
        (&json!("web"), &json!("Saturday night"), &json!(1))
    );
    assert!(
        c["next_run_at"]
            .as_str()
            .expect("time")
            .ends_with("T02:00:00Z"),
        "{c}"
    );
    let (s, _) = h.admin("POST", PATH, Some(good.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT, "same name");
    for used in [
        format!("/api/v1/host-groups/{}", g.as_str().expect("id")),
        format!("/api/v1/maintenance-windows/{}", w.as_str().expect("id")),
    ] {
        let (s, r) = h.admin("DELETE", &used, None).await;
        assert_eq!(s, StatusCode::CONFLICT, "{used}");
        assert!(r.to_string().contains("Weekly"), "{r}");
    }

    let one = format!("{PATH}/{}", c["id"].as_str().expect("id"));
    let (s, _) = h.admin("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);

    // Planning alone is not enough to set a patch policy.
    let auth = user_with(&h, &pool, "planner", &["patches.read", "patches.plan"]).await;
    let auth = Some((auth.0.as_str(), auth.1.as_str()));
    let (s, l) = json_req(&h.app, "GET", PATH, None, auth).await;
    assert_eq!((s, l.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    for (m, uri, b) in [
        ("POST", PATH.to_owned(), Some(good.clone())),
        ("PUT", one.clone(), Some(good.clone())),
        ("POST", format!("{one}/run"), None),
        ("DELETE", one.clone(), None),
    ] {
        let (s, _) = json_req(&h.app, m, &uri, b, auth).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {uri}");
    }
    // Starting on approval needs the right to start.
    let auth = user_with(
        &h,
        &pool,
        "policy",
        &["patches.read", "patches.plan", "maintenance.write"],
    )
    .await;
    let auth = Some((auth.0.as_str(), auth.1.as_str()));
    let (s, _) = json_req(&h.app, "PUT", &one, Some(good.clone()), auth).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let mut manual = good.clone();
    manual["auto_start"] = json!(false);
    manual["enabled"] = json!(false);
    let (s, r) = json_req(&h.app, "PUT", &one, Some(manual), auth).await;
    assert_eq!((s, &r["owner_name"]), (StatusCode::OK, &json!("policy")));
    let (s, _) = h.admin("POST", &format!("{one}/run"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "disabled");

    let (s, _) = h.admin("DELETE", &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE action LIKE 'patch_schedule.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("audit");
    assert_eq!(
        actions,
        ["create", "run", "update", "delete"].map(|a| format!("patch_schedule.{a}"))
    );
}

/// The schedule's owner cannot approve its job; the approval of someone
/// else starts it, unless the owner has lost the right to start jobs.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn approval_starts_a_scheduled_job(pool: PgPool) {
    let h = Harness::new(&pool).await;
    let (g, w) = group_and_window(&h).await;
    let (s, c) = h.admin("POST", PATH, Some(schedule(&g, &w))).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let approver = user_with(&h, &pool, "approver", &["patches.read", "patches.approve"]).await;
    let auth = Some((approver.0.as_str(), approver.1.as_str()));
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, package_manager) \
         VALUES (md5('a'), 'a', '0.4.0', 'dnf') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("agent");
    // As the worker creates it, with the dry-run answered.
    let planned_job = async || -> Uuid {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO patch_jobs (name, selection, status, maintenance_window_id, created_by, \
               schedule_id, auto_start) \
             SELECT name, '{\"kind\": \"security\"}', 'awaiting_approval', maintenance_window_id, \
               owner_id, id, auto_start FROM patch_schedules RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .expect("job");
        sqlx::query(
            "INSERT INTO patch_job_targets (job_id, agent_id, status, plan_digest) \
             VALUES ($1, $2, 'planned', repeat('a', 64))",
        )
        .bind(id)
        .bind(agent)
        .execute(&pool)
        .await
        .expect("target");
        id
    };

    let job = format!("/api/v1/patch-jobs/{}", planned_job().await);
    let (s, r) = h
        .admin("POST", &format!("{job}/approve"), Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "the owner approved: {r}");
    let (s, r) = json_req(
        &h.app,
        "POST",
        &format!("{job}/approve"),
        Some(json!({})),
        auth,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{r}");
    let (_, j) = h.admin("GET", &job, None).await;
    assert_eq!(
        (&j["status"], &j["schedule"], &j["approved_by_name"]),
        (&json!("running"), &json!("Weekly"), &json!("approver"))
    );
    let (s, _) = json_req(&h.app, "POST", &format!("{job}/start"), None, auth).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no right to start by hand");

    for revoke in [
        // Limited to host groups: such a user cannot own a schedule.
        "UPDATE users SET restricted_to_groups = true WHERE id = (SELECT owner_id FROM patch_schedules)",
        "UPDATE users SET restricted_to_groups = false",
        "DELETE FROM role_permissions WHERE permission_code = 'patches.execute'",
    ] {
        sqlx::query(revoke).execute(&pool).await.expect("revoke");
        if revoke.ends_with("= false") {
            continue;
        }
        let id = planned_job().await;
        let uri = format!("/api/v1/patch-jobs/{id}/approve");
        let (s, r) = json_req(&h.app, "POST", &uri, Some(json!({})), auth).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{r}");
        let status: String = sqlx::query_scalar("SELECT status FROM patch_jobs WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("status");
        assert_eq!(status, "approved", "waits for someone who may start it");
    }
}
