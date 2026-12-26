//! Patch rollout against a real database: canary first, batches, failure
//! threshold, maintenance windows, time-outs, verification against the
//! approved plan, reassessment and authorised reboots.

use invoker_agent_protocol::jobs::{
    ChangeAction, JobOutcome, JobResult, Operation, PackageChange, PackageSelection, Plan,
};
use invoker_database::repo::patches::{self, NewJob, NewTarget, WindowInput};
use invoker_worker::patching::tick;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

async fn user(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar("INSERT INTO users (username, password_hash) VALUES ($1, 'x') RETURNING id")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("user")
}

async fn host(pool: &PgPool, name: &str, criticality: &str) -> Uuid {
    let os: i32 = sqlx::query_scalar(
        "INSERT INTO operating_systems (distro_id, version_id, name, family) \
         VALUES ('rocky', '9.4', 'Rocky Linux', 'rpm') \
         ON CONFLICT (tenant_id, distro_id, version_id) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("os");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (machine_id, hostname, agent_version, operating_system_id, package_manager, \
           criticality, last_inventory_at) \
         VALUES (md5($1), $1, '0.1.0', $2, 'dnf', $3, now() - interval '1 hour') RETURNING id",
    )
    .bind(name)
    .bind(os)
    .bind(criticality)
    .fetch_one(pool)
    .await
    .expect("agent");
    set_openssl(pool, id, "24.el9").await;
    id
}

/// Replace the host's openssl build and record a fresh inventory.
async fn set_openssl(pool: &PgPool, agent: Uuid, release: &str) {
    sqlx::query("DELETE FROM package_inventory WHERE agent_id = $1 AND name = 'openssl'")
        .bind(agent)
        .execute(pool)
        .await
        .expect("delete");
    sqlx::query(
        "INSERT INTO package_inventory (agent_id, name, arch, epoch, version, release) \
         VALUES ($1, 'openssl', 'x86_64', 1, '3.0.7', $2)",
    )
    .bind(agent)
    .bind(release)
    .execute(pool)
    .await
    .expect("insert");
    sqlx::query("UPDATE agents SET last_inventory_at = now() WHERE id = $1")
        .bind(agent)
        .execute(pool)
        .await
        .expect("inventory time");
}

fn plan() -> Plan {
    Plan::new(vec![PackageChange {
        action: ChangeAction::Upgrade,
        name: "openssl".into(),
        arch: "x86_64".into(),
        from: Some("1:3.0.7-24.el9".into()),
        to: Some("1:3.0.7-27.el9".into()),
    }])
}

fn result(id: Uuid, outcome: JobOutcome, plan: Option<Plan>, reboot: bool) -> JobResult {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    JobResult {
        job_id: id,
        outcome,
        started_at: now,
        finished_at: now,
        exit_code: Some(if outcome == JobOutcome::Succeeded {
            0
        } else {
            1
        }),
        plan,
        transaction: vec![],
        reboot_required: reboot,
        output: String::new(),
        error: (outcome != JobOutcome::Succeeded).then(|| "transaction failed".into()),
        scan: None,
        restarts: vec![],
        health: vec![],
        steps: vec![],
    }
}

/// What the host would collect next, as the agent channel hands it out.
async fn take(pool: &PgPool, agent: Uuid) -> Option<(Uuid, Operation)> {
    let mut tx = pool.begin().await.expect("tx");
    let job = patches::take_next(&mut tx, agent).await.expect("take");
    tx.commit().await.expect("commit");
    job.map(|(id, op, _)| (id, op))
}

async fn report(pool: &PgPool, agent: Uuid, r: JobResult) {
    let mut tx = pool.begin().await.expect("tx");
    patches::complete(&mut tx, agent, &r)
        .await
        .expect("complete")
        .expect("accepted");
    tx.commit().await.expect("commit");
}

struct Setup {
    job: Uuid,
}

/// A job over `hosts`, planned (every host reports `plan()`), approved by
/// a second user and started.
async fn started_job(
    pool: &PgPool,
    hosts: Vec<Uuid>,
    max_failures: i32,
    window: Option<Uuid>,
    reboot: bool,
) -> Setup {
    let creator = user(pool, "operator").await;
    let approver = user(pool, "approver").await;
    let mut tx = pool.begin().await.expect("tx");
    let targets: Vec<NewTarget> = hosts
        .iter()
        .map(|a| NewTarget {
            agent_id: *a,
            selection: Some(PackageSelection::SecurityOnly),
        })
        .collect();
    let job = patches::create(
        &mut tx,
        &NewJob {
            name: "security",
            description: None,
            selection: serde_json::json!({"kind": "security"}),
            allow_removals: false,
            reboot: if reboot { "if_required" } else { "never" },
            maintenance_window_id: window,
            canary_count: 1,
            batch_size: 10,
            max_parallel: 5,
            max_failures,
            apply_timeout_minutes: 30,
            idempotency_key: None,
            created_by: creator,
        },
        &targets,
        Duration::hours(1),
    )
    .await
    .expect("create");
    tx.commit().await.expect("commit");
    for a in &hosts {
        let (id, op) = take(pool, *a).await.expect("dry-run");
        assert!(matches!(op, Operation::DryRun { .. }));
        report(
            pool,
            *a,
            result(id, JobOutcome::Succeeded, Some(plan()), false),
        )
        .await;
    }
    let mut tx = pool.begin().await.expect("tx");
    patches::record_decision(&mut tx, job, approver, true, None, reboot)
        .await
        .expect("approve");
    let state = patches::lock(&mut tx, job).await.expect("lock");
    assert_eq!(state.status, "approved");
    patches::start(&mut tx, &state, creator)
        .await
        .expect("start");
    tx.commit().await.expect("commit");
    Setup { job }
}

async fn statuses(pool: &PgPool, job: Uuid) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT a.hostname, t.status FROM patch_job_targets t JOIN agents a ON a.id = t.agent_id \
         WHERE t.job_id = $1 ORDER BY a.hostname",
    )
    .bind(job)
    .fetch_all(pool)
    .await
    .expect("statuses")
}

async fn job_status(pool: &PgPool, job: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, status_detail FROM patch_jobs WHERE id = $1")
        .bind(job)
        .fetch_one(pool)
        .await
        .expect("job")
}

fn st(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn canary_then_batch_verified_and_rebooted(pool: PgPool) {
    // The low-criticality host goes first as the canary.
    let web = host(&pool, "web", "high").await;
    let test = host(&pool, "test", "low").await;
    let s = started_job(&pool, vec![web, test], 0, None, true).await;
    let now = OffsetDateTime::now_utc();

    let stats = tick(&pool, now).await.expect("tick");
    assert_eq!(stats.dispatched, 1, "only the canary");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("test", "queued"), ("web", "planned")])
    );
    assert!(take(&pool, web).await.is_none());
    let (id, op) = take(&pool, test).await.expect("apply");
    let Operation::Apply {
        expected_plan,
        allow_removals,
        ..
    } = op
    else {
        panic!("expected apply, got {op:?}");
    };
    assert_eq!(expected_plan, plan().digest, "the approved digest");
    assert!(!allow_removals);
    report(&pool, test, result(id, JobOutcome::Succeeded, None, true)).await;

    // Exit code 0 alone verifies nothing: the host waits for an inventory,
    // the batch after the canary does not start.
    let stats = tick(&pool, now).await.expect("tick");
    assert_eq!((stats.dispatched, stats.verified), (0, 0));
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("test", "verifying"), ("web", "planned")])
    );
    // A few minutes later the server asks for an inventory.
    tick(&pool, now + Duration::minutes(3)).await.expect("tick");
    let (inv, op) = take(&pool, test).await.expect("inventory request");
    assert_eq!(op, Operation::CollectInventory);
    report(&pool, test, result(inv, JobOutcome::Succeeded, None, false)).await;

    sqlx::query("UPDATE agents SET assessment_requested_at = NULL")
        .execute(&pool)
        .await
        .expect("reset");
    set_openssl(&pool, test, "27.el9").await;
    let stats = tick(&pool, now).await.expect("tick");
    assert_eq!(stats.verified, 1);
    assert_eq!(stats.dispatched, 0, "the canary still has to reboot");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("test", "checking"), ("web", "planned")])
    );
    let requested: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT assessment_requested_at FROM agents WHERE id = $1")
            .bind(test)
            .fetch_one(&pool)
            .await
            .expect("assessment");
    assert!(requested.is_some(), "verified host is reassessed");
    // Reboot was authorised and the host needs one.
    let (id, op) = take(&pool, test).await.expect("reboot");
    assert_eq!(op, Operation::Reboot { delay_secs: 60 });
    report(&pool, test, result(id, JobOutcome::Succeeded, None, true)).await;
    // The inventory sent just before the reboot does not count.
    sqlx::query(
        "UPDATE agents SET reboot_required = true, last_inventory_at = now(), \
           facts = '{\"uptime_secs\": 86400}' WHERE id = $1",
    )
    .bind(test)
    .execute(&pool)
    .await
    .expect("before the reboot");
    assert_eq!(tick(&pool, now).await.expect("tick").dispatched, 0);
    sqlx::query(
        "UPDATE agents SET reboot_required = false, last_inventory_at = now() WHERE id = $1",
    )
    .bind(test)
    .execute(&pool)
    .await
    .expect("back");
    let stats = tick(&pool, now).await.expect("tick");
    assert_eq!(stats.dispatched, 1, "canary is back: next batch starts");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("test", "verified"), ("web", "queued")])
    );

    // The second host reports success but its inventory does not show the
    // planned build.
    let (id, _) = take(&pool, web).await.expect("apply");
    report(&pool, web, result(id, JobOutcome::Succeeded, None, false)).await;
    set_openssl(&pool, web, "25.el9").await;
    let stats = tick(&pool, now).await.expect("tick");
    assert_eq!(stats.verification_failed, 1);
    assert!(
        take(&pool, web).await.is_none(),
        "no reboot when not verified"
    );
    let verification: serde_json::Value =
        sqlx::query_scalar("SELECT verification FROM patch_job_targets WHERE agent_id = $1")
            .bind(web)
            .fetch_one(&pool)
            .await
            .expect("verification");
    assert_eq!(verification["mismatches"][0]["name"], "openssl");
    assert_eq!(verification["mismatches"][0]["found"][0], "1:3.0.7-25.el9");

    tick(&pool, now).await.expect("tick");
    let (status, detail) = job_status(&pool, s.job).await;
    assert_eq!(status, "completed_with_failures", "{detail:?}");

    // Alerts were recorded with the changes: the failed verification is an
    // open problem for the host, the outcome a one-off fact.
    let events: Vec<(String, String, String, Option<Uuid>)> =
        sqlx::query_as("SELECT kind, severity, state, agent_id FROM alert_events ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("events");
    assert_eq!(
        events,
        vec![
            (
                "patch.verification_failed".into(),
                "high".into(),
                "open".into(),
                Some(web)
            ),
            (
                "patch.failed".into(),
                "high".into(),
                "resolved".into(),
                None
            ),
        ]
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn failed_canary_halts_the_rollout(pool: PgPool) {
    let a = host(&pool, "a", "low").await;
    let b = host(&pool, "b", "medium").await;
    let c = host(&pool, "c", "high").await;
    let s = started_job(&pool, vec![a, b, c], 0, None, false).await;
    let now = OffsetDateTime::now_utc();
    tick(&pool, now).await.expect("tick");
    let (id, _) = take(&pool, a).await.expect("canary");
    report(&pool, a, result(id, JobOutcome::Failed, None, false)).await;
    tick(&pool, now).await.expect("tick");
    tick(&pool, now).await.expect("tick");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("a", "failed"), ("b", "skipped"), ("c", "skipped")])
    );
    assert!(take(&pool, b).await.is_none());
    let (status, detail) = job_status(&pool, s.job).await;
    assert_eq!(status, "failed");
    assert!(
        detail
            .unwrap_or_default()
            .starts_with("Stopped: the failure limit"),
        "halt reason shown"
    );
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn waits_for_window_and_times_out(pool: PgPool) {
    let creator = user(&pool, "windows").await;
    // Mondays 02:00 UTC for one hour.
    let mut tx = pool.begin().await.expect("tx");
    let win = patches::create_window(
        &mut tx,
        &WindowInput {
            name: "Monday",
            description: None,
            days_of_week: &[1],
            start_time: time::macros::time!(2:00),
            duration_minutes: 60,
            utc_offset_minutes: 0,
            enabled: true,
        },
        creator,
    )
    .await
    .expect("window");
    tx.commit().await.expect("commit");
    let a = host(&pool, "a", "low").await;
    let s = started_job(&pool, vec![a], 0, Some(win), false).await;

    // Sunday: closed.
    let sunday = time::macros::datetime!(2026-12-27 12:00 UTC);
    assert_eq!(tick(&pool, sunday).await.expect("tick").dispatched, 0);
    let (status, detail) = job_status(&pool, s.job).await;
    assert_eq!(status, "running");
    assert!(
        detail.unwrap_or_default().contains("maintenance window"),
        "waiting reason shown"
    );
    // Monday 02:10: open.
    let monday = time::macros::datetime!(2026-12-28 02:10 UTC);
    assert_eq!(tick(&pool, monday).await.expect("tick").dispatched, 1);
    let (id, _) = take(&pool, a).await.expect("apply");

    // The host never answers: after the apply time-out the target fails…
    sqlx::query("UPDATE patch_job_targets SET dispatched_at = now() - interval '31 minutes'")
        .execute(&pool)
        .await
        .expect("age");
    let stats = tick(&pool, monday).await.expect("tick");
    assert_eq!(stats.timed_out, 1);
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "timed_out")]));
    // …but a late result still counts, and is then verified as usual.
    report(&pool, a, result(id, JobOutcome::Succeeded, None, false)).await;
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "verifying")]));
    set_openssl(&pool, a, "27.el9").await;
    tick(&pool, monday).await.expect("tick");
    tick(&pool, monday).await.expect("tick");
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "verified")]));
    assert_eq!(job_status(&pool, s.job).await.0, "completed");
}

async fn group_with_checks(pool: &PgPool, hosts: &[Uuid]) {
    let group: Uuid = sqlx::query_scalar(
        r#"INSERT INTO host_groups (name, health_checks) VALUES ('web',
           '[{"kind": "service", "name": "nginx"}, {"kind": "port", "port": 443}]') RETURNING id"#,
    )
    .fetch_one(pool)
    .await
    .expect("group");
    sqlx::query(
        "INSERT INTO host_group_members (group_id, agent_id) SELECT $1, unnest($2::uuid[])",
    )
    .bind(group)
    .bind(hosts)
    .execute(pool)
    .await
    .expect("members");
    sqlx::query("UPDATE agents SET checks_health = true WHERE id = ANY($1)")
        .bind(hosts)
        .execute(pool)
        .await
        .expect("able");
}

/// The agent's answer: whether nginx and port 443 are fine.
fn healthy(id: Uuid, nginx: bool, port: bool) -> JobResult {
    let mut r = result(id, JobOutcome::Succeeded, None, false);
    r.health = serde_json::from_value(serde_json::json!([
        {"check": {"kind": "service", "name": "nginx"}, "ok": nginx, "detail": "inactive"},
        {"check": {"kind": "port", "port": 443}, "ok": port, "detail": "nothing listens"},
    ]))
    .expect("health");
    r
}

/// Patch one host up to the question for its health.
async fn patched(pool: &PgPool, agent: Uuid, nginx: bool, port: bool) -> Uuid {
    let now = OffsetDateTime::now_utc();
    tick(pool, now).await.expect("tick");
    let (id, op) = take(pool, agent).await.expect("apply");
    let Operation::Apply { health_checks, .. } = op else {
        panic!("{op:?}");
    };
    assert_eq!(health_checks.len(), 2, "asked before the update too");
    report(pool, agent, healthy(id, nginx, port)).await;
    set_openssl(pool, agent, "27.el9").await;
    tick(pool, now).await.expect("tick");
    let (id, op) = take(pool, agent).await.expect("health job");
    assert!(matches!(op, Operation::CheckHealth { checks } if checks.len() == 2));
    id
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_broken_service_stops_the_rollout(pool: PgPool) {
    let a = host(&pool, "a", "low").await;
    let b = host(&pool, "b", "high").await;
    group_with_checks(&pool, &[a, b]).await;
    let s = started_job(&pool, vec![a, b], 0, None, false).await;
    let now = OffsetDateTime::now_utc();
    let id = patched(&pool, a, true, true).await;
    assert_eq!(tick(&pool, now).await.expect("tick").dispatched, 0);
    report(&pool, a, healthy(id, true, false)).await;
    assert_eq!(tick(&pool, now).await.expect("tick").health_failed, 1);
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("a", "health_failed"), ("b", "skipped")])
    );
    assert!(take(&pool, b).await.is_none());
    let error: String =
        sqlx::query_scalar("SELECT error FROM patch_job_targets WHERE agent_id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .expect("error");
    assert_eq!(
        error,
        "Health check failed after patching: port 443 (nothing listens)."
    );
    let told: i64 =
        sqlx::query_scalar("SELECT count(*) FROM alert_events WHERE kind = 'patch.health_failed'")
            .fetch_one(&pool)
            .await
            .expect("alert");
    assert_eq!(told, 1);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn what_failed_before_does_not_stop_the_rollout(pool: PgPool) {
    let a = host(&pool, "a", "low").await;
    let b = host(&pool, "b", "high").await;
    group_with_checks(&pool, &[a, b]).await;
    let s = started_job(&pool, vec![a, b], 0, None, false).await;
    let now = OffsetDateTime::now_utc();
    let id = patched(&pool, a, false, true).await;
    report(&pool, a, healthy(id, false, true)).await;
    assert_eq!(tick(&pool, now).await.expect("tick").dispatched, 1);
    // The second host never answers.
    patched(&pool, b, true, true).await;
    tick(&pool, now + Duration::minutes(14))
        .await
        .expect("tick");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("a", "verified"), ("b", "checking")])
    );
    tick(&pool, now + Duration::minutes(20))
        .await
        .expect("tick");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("a", "verified"), ("b", "health_failed")])
    );
}

/// An agent without checks is patched as before; one that does not return
/// from its reboot fails.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_host_that_stays_down_stops_the_rollout(pool: PgPool) {
    let a = host(&pool, "a", "low").await;
    let b = host(&pool, "b", "high").await;
    group_with_checks(&pool, &[a, b]).await;
    sqlx::query("UPDATE agents SET checks_health = false")
        .execute(&pool)
        .await
        .expect("old agents");
    let s = started_job(&pool, vec![a, b], 0, None, true).await;
    let now = OffsetDateTime::now_utc();
    tick(&pool, now).await.expect("tick");
    let (id, op) = take(&pool, a).await.expect("apply");
    assert!(matches!(op, Operation::Apply { health_checks, .. } if health_checks.is_empty()));
    report(&pool, a, result(id, JobOutcome::Succeeded, None, true)).await;
    set_openssl(&pool, a, "27.el9").await;
    tick(&pool, now).await.expect("tick");
    let (id, _) = take(&pool, a).await.expect("reboot");
    report(&pool, a, result(id, JobOutcome::Succeeded, None, true)).await;
    tick(&pool, now + Duration::minutes(29))
        .await
        .expect("tick");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("a", "checking"), ("b", "planned")])
    );
    tick(&pool, now + Duration::minutes(31))
        .await
        .expect("tick");
    assert_eq!(
        statuses(&pool, s.job).await,
        st(&[("a", "health_failed"), ("b", "skipped")])
    );
}

/// One host whose reboot is queued and that has health checks.
async fn before_reboot(pool: &PgPool) -> (Setup, Uuid) {
    let a = host(pool, "a", "low").await;
    group_with_checks(pool, &[a]).await;
    let s = started_job(pool, vec![a], 0, None, true).await;
    let now = OffsetDateTime::now_utc();
    tick(pool, now).await.expect("tick");
    let (id, _) = take(pool, a).await.expect("apply");
    let mut r = healthy(id, true, true);
    r.reboot_required = true;
    report(pool, a, r).await;
    set_openssl(pool, a, "27.el9").await;
    tick(pool, now).await.expect("tick");
    assert_eq!(statuses(pool, s.job).await, st(&[("a", "checking")]));
    (s, a)
}

/// Cancelling withdraws the reboot; the patched host is still checked and
/// does not count as failed.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn cancelling_before_the_reboot_is_no_failure(pool: PgPool) {
    let (s, a) = before_reboot(&pool).await;
    let now = OffsetDateTime::now_utc();
    let user: Uuid = sqlx::query_scalar("SELECT created_by FROM patch_jobs WHERE id = $1")
        .bind(s.job)
        .fetch_one(&pool)
        .await
        .expect("user");
    for round in 0..2 {
        // Again while the health checks are queued.
        let mut c = pool.acquire().await.expect("conn");
        patches::cancel(&mut c, s.job, user).await.expect("cancel");
        tick(&pool, now).await.expect("tick");
        assert_eq!(
            statuses(&pool, s.job).await,
            st(&[("a", "checking")]),
            "{round}"
        );
    }
    let (id, op) = take(&pool, a).await.expect("health job");
    assert!(matches!(op, Operation::CheckHealth { .. }), "{op:?}");
    report(&pool, a, healthy(id, true, true)).await;
    tick(&pool, now).await.expect("tick");
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "verified")]));
}

/// The reason is shown at once when the host cannot reboot.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_failed_reboot_says_why(pool: PgPool) {
    let (s, a) = before_reboot(&pool).await;
    let (id, _) = take(&pool, a).await.expect("reboot");
    let mut r = result(id, JobOutcome::Failed, None, true);
    r.error = Some("shutdown is masked".into());
    report(&pool, a, r).await;
    tick(&pool, OffsetDateTime::now_utc()).await.expect("tick");
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "health_failed")]));
    let error: String = sqlx::query_scalar("SELECT error FROM patch_job_targets")
        .fetch_one(&pool)
        .await
        .expect("error");
    assert_eq!(error, "The host could not reboot: shutdown is masked.");
}

/// The first inventory after the start can arrive before the result of the
/// reboot job, and a host may be busy or slow to ask for its jobs.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_slow_host_is_not_a_failed_host(pool: PgPool) {
    let (s, a) = before_reboot(&pool).await;
    let now = OffsetDateTime::now_utc();
    // Not collected yet: the 30 minutes have not started.
    tick(&pool, now + Duration::minutes(40))
        .await
        .expect("tick");
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "checking")]));
    let (id, _) = take(&pool, a).await.expect("reboot");
    sqlx::query(
        "UPDATE agents SET reboot_required = false, last_inventory_at = now() WHERE id = $1",
    )
    .bind(a)
    .execute(&pool)
    .await
    .expect("back");
    report(&pool, a, result(id, JobOutcome::Succeeded, None, true)).await;
    tick(&pool, now).await.expect("tick");
    // Another job of the host runs: the checks may wait longer than usual.
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO agent_jobs (agent_id, kind, operation, status, delivered_at, deadline) \
         VALUES ($1, 'benchmark_scan', '{}', 'delivered', now(), now() + interval '1 hour') RETURNING id",
    )
    .bind(a)
    .fetch_one(&pool)
    .await
    .expect("scan");
    sqlx::query(
        "UPDATE agent_jobs SET deadline = now() - interval '1 minute' WHERE kind = 'check_health'",
    )
    .execute(&pool)
    .await
    .expect("late");
    tick(&pool, now).await.expect("tick");
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "checking")]));
    // The scan is over and the host still does not ask.
    sqlx::query("UPDATE agent_jobs SET status = 'completed' WHERE id = $1")
        .bind(scan)
        .execute(&pool)
        .await
        .expect("done");
    tick(&pool, now).await.expect("tick");
    assert_eq!(statuses(&pool, s.job).await, st(&[("a", "health_failed")]));
}
