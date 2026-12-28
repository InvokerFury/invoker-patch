//! Maintenance periods: when they are open, and what they do to uptime.

use invoker_database::repo::availability;
use invoker_database::repo::external_checks::{self, CheckInput, Outcome};
use invoker_patch_engine::Window;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime, Time};
use uuid::Uuid;

/// The database and the scheduler of patch jobs agree on weekly times, also
/// across midnight and the end of the week.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn weekly_periods_open_like_maintenance_windows(pool: PgPool) {
    let mut open = 0;
    for (days, hour, minutes, offset) in [
        (vec![1i16], 0, 15, 0),
        (vec![7], 23, 180, 420),
        (vec![6, 7], 12, 1440, -570),
        (vec![2, 3, 5], 1, 90, 840),
    ] {
        let start = Time::from_hms(hour, 30, 0).expect("time");
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO maintenance_periods (name, days_of_week, start_time, duration_minutes, utc_offset_minutes, \
               everything, created_by_name) VALUES ('x', $1, $2, $3, $4, true, 'x') RETURNING id",
        )
        .bind(&days)
        .bind(start)
        .bind(minutes)
        .bind(offset)
        .fetch_one(&pool)
        .await
        .expect("period");
        let w = Window {
            days: days.iter().map(|d| *d as u8).collect(),
            start,
            duration_minutes: minutes.into(),
            utc_offset_minutes: offset,
        };
        let first = OffsetDateTime::from_unix_timestamp(1_798_329_600).expect("time");
        let at: Vec<OffsetDateTime> = (0..8 * 24 * 4)
            .map(|q| first + Duration::minutes(q * 15))
            .collect();
        let ends: Vec<Option<OffsetDateTime>> = sqlx::query_scalar(
            "SELECT maintenance_until(m, t) FROM maintenance_periods m, unnest($2::timestamptz[]) WITH ORDINALITY x(t, n) \
             WHERE m.id = $1 ORDER BY n",
        )
        .bind(id)
        .bind(&at)
        .fetch_all(&pool)
        .await
        .expect("ends");
        for (t, end) in at.iter().zip(&ends) {
            // Of two that overlap, the later end is the one that counts.
            assert_eq!(end.is_some(), w.is_open(*t), "{days:?} at {t}");
            assert!(*end >= w.open_until(*t), "{days:?} at {t}");
        }
        open += ends.iter().flatten().count();
    }
    assert!(open > 100, "{open}");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn downtime_during_maintenance_is_planned(pool: PgPool) {
    let run = async |sql: &'static str| {
        sqlx::raw_sql(sql).execute(&pool).await.expect(sql);
    };
    // One host by its group, one by its environment, and one not at all.
    run("INSERT INTO agents (machine_id, hostname, agent_version, environment, enrolled_at, last_seen_at) VALUES \
           (md5('a'), 'group', '1', NULL, now() - interval '1 day', now() - interval '9 minutes'), \
           (md5('b'), 'staging', '1', 'staging', now() - interval '1 day', now() - interval '9 minutes'), \
           (md5('c'), 'other', '1', 'production', now() - interval '1 day', now() - interval '9 minutes'); \
         WITH g AS (INSERT INTO host_groups (name) VALUES ('g') RETURNING id), \
           m AS (INSERT INTO host_group_members (group_id, agent_id) SELECT g.id, a.id FROM g, agents a WHERE hostname = 'group') \
         INSERT INTO maintenance_periods (name, starts_at, ends_at, group_ids, environments, created_by_name) \
           SELECT 'x', now() - interval '1 hour', now() + interval '1 hour', ARRAY[id], ARRAY['staging'], 'x' FROM g; \
         INSERT INTO alert_scan_state (name, scanned_until) VALUES ('agents.reachable_since', now() - interval '1 day'), \
           ('agents.reachable_until', now()), ('availability.counted', now()); \
         INSERT INTO host_availability_state SELECT id, now() - interval '10 minutes', false FROM agents").await;
    availability::record(&pool, 180).await.expect("record");
    let rows: Vec<(String, f64, f64, i64)> = sqlx::query_as(
        "SELECT hostname, sum(down_secs), sum(planned_secs), sum(outages) FROM agents \
         JOIN host_availability_daily ON agent_id = id GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("rows");
    let rounded: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.0.as_str(),
                (r.1 / 60.0).round(),
                (r.2 / 60.0).round(),
                r.3,
            )
        })
        .collect();
    assert_eq!(
        rounded,
        [
            ("group", 0.0, 9.0, 0),
            ("other", 9.0, 0.0, 1),
            ("staging", 0.0, 9.0, 0)
        ]
    );

    // A website: down for five minutes in the period, and then after it.
    let mut c = pool.acquire().await.expect("connection");
    let input = CheckInput {
        name: "Shop",
        target: serde_json::json!({"kind": "port", "host": "127.0.0.1", "port": 1}),
        severity: "high",
        interval_secs: 300,
        enabled: true,
    };
    let id = external_checks::save(&mut c, None, &input, "x")
        .await
        .expect("check");
    sqlx::query("UPDATE maintenance_periods SET check_ids = ARRAY[$1]")
        .bind(id)
        .execute(&pool)
        .await
        .expect("cover");
    let mut totals = vec![];
    for sql in [
        // Open all the time, for the last half of it, not any more, and
        // covered only since now.
        "UPDATE maintenance_periods SET covers_since = starts_at",
        "UPDATE maintenance_periods SET starts_at = now() - interval '150 seconds'",
        "UPDATE maintenance_periods SET starts_at = now() - interval '1 hour', ends_at = now() - interval '10 minutes'",
        "UPDATE maintenance_periods SET ends_at = now() + interval '1 hour', covers_since = now()",
    ] {
        run("TRUNCATE external_check_hours").await;
        run(sql).await;
        run("UPDATE external_checks SET state = 'failing', since = now(), checked_at = now() - interval '5 minutes', \
             next_run_at = now(), claimed_at = NULL").await;
        for due in external_checks::claim_due(&pool, 1).await.expect("claim") {
            let o = Outcome {
                state: "failing",
                detail: None,
                expires_at: None,
                response_ms: None,
                counts: true,
            };
            assert!(
                external_checks::finish(&pool, &due, &o)
                    .await
                    .expect("finish")
            );
        }
        let t: (i64, i64) =
            sqlx::query_as("SELECT sum(down_secs), sum(planned_secs) FROM external_check_hours")
                .fetch_one(&pool)
                .await
                .expect("totals");
        totals.push(t);
    }
    assert_eq!(totals, [(0, 300), (150, 150), (300, 0), (300, 0)]);
}

/// Somebody repairs a host that is down, in a period planned for that.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn an_outage_with_maintenance_in_the_middle_is_one(pool: PgPool) {
    let run = async |sql: &'static str| {
        sqlx::raw_sql(sql).execute(&pool).await.expect(sql);
    };
    run("INSERT INTO agents (machine_id, hostname, agent_version, enrolled_at, last_seen_at) \
           VALUES (md5('a'), 'a', '1', now() - interval '1 day', now() - interval '1 hour'); \
         INSERT INTO alert_scan_state (name, scanned_until) VALUES ('agents.reachable_since', now() - interval '1 day'), \
           ('agents.reachable_until', now()), ('availability.counted', now()); \
         INSERT INTO host_availability_state SELECT id, now() - interval '10 minutes', false FROM agents").await;
    let later =
        "UPDATE host_availability_state SET counted_until = counted_until - interval '1 minute'";
    for sql in [
        "",
        "INSERT INTO maintenance_periods (name, starts_at, ends_at, everything, created_by_name) \
           VALUES ('x', now() - interval '1 minute', now() + interval '1 hour', true, 'x')",
        "",
        "DELETE FROM maintenance_periods",
    ] {
        run(sql).await;
        run(later).await;
        availability::record(&pool, 180).await.expect("record");
    }
    let (down, planned, outages): (f64, f64, i64) = sqlx::query_as(
        "SELECT sum(down_secs), sum(planned_secs), sum(outages) FROM host_availability_daily",
    )
    .fetch_one(&pool)
    .await
    .expect("figures");
    assert_eq!(
        ((down / 60.0).round(), (planned / 60.0).round(), outages),
        (12.0, 2.0, 1)
    );
}
