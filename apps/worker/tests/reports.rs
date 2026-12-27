//! Scheduled reports against a real database and a small SMTP server:
//! planning in local time, sending, retries, giving up and claims.

use std::sync::{Arc, Mutex};

use invoker_config::NotificationConfig;
use invoker_database::repo::report_schedules::{self as repo, Definition};
use invoker_secrets::SecretBox;
use invoker_worker::reports::Mailer;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

type Inbox = Arc<Mutex<Vec<(Vec<String>, String)>>>;

/// Accepts mail, except for recipients starting with `busy` (temporary
/// refusal) or `gone` (permanent refusal).
async fn smtp() -> (u16, Inbox) {
    let inbox: Inbox = Arc::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let store = inbox.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let store = store.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut lines = BufReader::new(r).lines();
                let (mut to, mut data) = (vec![], None::<String>);
                w.write_all(b"220 test\r\n").await.ok();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(d) = data.as_mut() {
                        if line != "." {
                            d.push_str(&line);
                            d.push('\n');
                            continue;
                        }
                        let mail = (std::mem::take(&mut to), data.take().unwrap_or_default());
                        store.lock().expect("lock").push(mail);
                        w.write_all(b"250 ok\r\n").await.ok();
                        continue;
                    }
                    let up = line.to_ascii_uppercase();
                    let answer = if up.starts_with("RCPT TO:<BUSY") {
                        "451 try later"
                    } else if up.starts_with("RCPT TO:<GONE") {
                        "550 no such user"
                    } else if up.starts_with("RCPT") {
                        to.push(line);
                        "250 ok"
                    } else if up == "DATA" {
                        data = Some(String::new());
                        "354 go"
                    } else if up == "QUIT" {
                        "221 bye"
                    } else {
                        "250 ok"
                    };
                    w.write_all(format!("{answer}\r\n").as_bytes()).await.ok();
                }
            });
        }
    });
    (port, inbox)
}

fn definition(name: &str, channel_id: Uuid) -> Definition {
    Definition {
        name: name.into(),
        enabled: true,
        kind: "inventory".into(),
        format: "csv".into(),
        group_id: None,
        environment: None,
        severity: None,
        period_days: None,
        target: None,
        frequency: "daily".into(),
        weekday: None,
        month_day: None,
        hour: 7,
        minute: 30,
        timezone: "Asia/Jakarta".into(),
        channel_id,
        recipients: vec![],
    }
}

struct Setup {
    mailer: Mailer,
    inbox: Inbox,
    channel: Uuid,
    user: Uuid,
}

async fn setup(pool: &PgPool) -> Setup {
    let (port, inbox) = smtp().await;
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash) VALUES ('reporter', 'x') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("user");
    let channel: Uuid = sqlx::query_scalar(
        "INSERT INTO notification_channels (name, kind, settings) VALUES ('mail', 'email', $1) RETURNING id",
    )
    .bind(serde_json::json!({"host": "127.0.0.1", "port": port, "tls": "none",
        "from": "patch@example.com", "to": ["ops@example.com"]}))
    .fetch_one(pool)
    .await
    .expect("channel");
    let cfg = NotificationConfig {
        public_url: "https://patch.example.com".into(),
        max_attempts: 2,
        ..NotificationConfig::default()
    };
    let secrets =
        Arc::new(SecretBox::new(Some(&SecretBox::generate_key().expect("key")), &[]).expect("box"));
    Setup {
        mailer: Mailer::new(pool.clone(), &cfg, 3, secrets).expect("mailer"),
        inbox,
        channel,
        user,
    }
}

async fn add(pool: &PgPool, s: &Setup, d: &Definition) -> Uuid {
    let id = Uuid::new_v4();
    let mut c = pool.acquire().await.expect("conn");
    assert!(
        repo::save(&mut c, id, d, Some(s.user))
            .await
            .expect("saved")
    );
    id
}

async fn make_due(pool: &PgPool, id: Uuid) {
    sqlx::query(
        "UPDATE report_schedules SET next_run_at = now() - interval '3 days' WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("due");
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn next_run_uses_local_time(pool: PgPool) {
    type Case = (
        &'static str,
        Option<i32>,
        Option<i32>,
        &'static str,
        &'static str,
        &'static str,
    );
    let cases: [Case; 7] = [
        // 07:30 in Jakarta is 00:30 UTC.
        (
            "daily",
            None,
            None,
            "Asia/Jakarta",
            "2026-12-24 00:00Z",
            "2026-12-24 00:30Z",
        ),
        (
            "daily",
            None,
            None,
            "Asia/Jakarta",
            "2026-12-24 00:30Z",
            "2026-12-25 00:30Z",
        ),
        // Monday.
        (
            "weekly",
            Some(1),
            None,
            "Asia/Jakarta",
            "2026-12-24 00:00Z",
            "2026-12-28 00:30Z",
        ),
        // The last day of a shorter month.
        (
            "monthly",
            None,
            Some(31),
            "UTC",
            "2027-02-01 00:00Z",
            "2027-02-28 07:30Z",
        ),
        (
            "monthly",
            None,
            Some(31),
            "UTC",
            "2027-02-28 08:00Z",
            "2027-03-31 07:30Z",
        ),
        // Daylight saving time starts on 2027-03-28 in Berlin.
        (
            "daily",
            None,
            None,
            "Europe/Berlin",
            "2027-03-27 00:00Z",
            "2027-03-27 06:30Z",
        ),
        (
            "daily",
            None,
            None,
            "Europe/Berlin",
            "2027-03-28 00:00Z",
            "2027-03-28 05:30Z",
        ),
    ];
    for (freq, wd, md, tz, after, want) in cases {
        let ok: bool = sqlx::query_scalar(
            "SELECT schedule_next_run($1, $2, $3, 7, 30, $4, $5::timestamptz) = $6::timestamptz",
        )
        .bind(freq)
        .bind(wd)
        .bind(md)
        .bind(tz)
        .bind(after)
        .bind(want)
        .fetch_one(&pool)
        .await
        .expect("next");
        assert!(ok, "{freq} {tz} after {after} should be {want}");
    }
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn due_reports_are_sent_once(pool: PgPool) {
    let s = setup(&pool).await;
    sqlx::query("INSERT INTO agents (machine_id, hostname, agent_version) VALUES (md5('web01'), 'web01', '0.1.0')")
        .execute(&pool)
        .await
        .expect("host");
    let id = add(&pool, &s, &definition("Morning list", s.channel)).await;
    let mut pdf = definition("Board", s.channel);
    pdf.kind = "vulnerabilities".into();
    pdf.format = "pdf".into();
    pdf.period_days = Some(7);
    pdf.recipients = vec!["ciso@example.com".into(), "audit@example.com".into()];
    let board = add(&pool, &s, &pdf).await;
    let mut off = definition("Off", s.channel);
    off.enabled = false;
    let off = add(&pool, &s, &off).await;

    assert_eq!(
        s.mailer.tick().await.expect("tick"),
        0,
        "nothing is due yet"
    );
    for i in [id, board, off] {
        make_due(&pool, i).await;
    }
    // Three days were missed: one message, not three.
    assert_eq!(s.mailer.tick().await.expect("tick"), 2);
    assert_eq!(s.mailer.tick().await.expect("tick"), 0);

    let inbox = s.inbox.lock().expect("lock").clone();
    let csv = inbox
        .iter()
        .find(|m| m.1.contains("Morning list"))
        .expect("csv mail");
    assert!(
        csv.0.len() == 1 && csv.0[0].contains("ops@example.com"),
        "{:?}",
        csv.0
    );
    assert!(
        csv.1.contains("invoker-inventory-") && csv.1.contains("text/csv"),
        "{}",
        csv.1
    );
    assert!(csv.1.contains("web01"), "{}", csv.1);
    assert!(csv.1.contains("https://patch.example.com/reports"));
    let pdf = inbox
        .iter()
        .find(|m| m.1.contains("Board"))
        .expect("pdf mail");
    assert_eq!(pdf.0.len(), 2);
    assert!(
        pdf.1.contains("application/pdf") && pdf.1.contains("JVBERi0"),
        "{}",
        pdf.1
    );

    let got = repo::get(&pool, id).await.expect("schedule");
    assert_eq!(got.last_status.as_deref(), Some("sent"));
    assert!(got.next_run_at > OffsetDateTime::now_utc());
    let audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'report.send'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(audits, 2);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn failures_are_retried_then_reported(pool: PgPool) {
    let s = setup(&pool).await;
    let mut d = definition("Busy", s.channel);
    d.recipients = vec!["busy@example.com".into()];
    let busy = add(&pool, &s, &d).await;
    make_due(&pool, busy).await;
    let alerts = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT title FROM alert_events WHERE kind = 'report.failed'",
        )
        .fetch_all(&pool)
        .await
        .expect("alerts")
    };
    s.mailer.tick().await.expect("tick");
    let got = repo::get(&pool, busy).await.expect("schedule");
    assert_eq!(
        (got.last_status.as_deref(), got.attempts),
        (Some("retrying"), 1)
    );
    assert!(got.next_run_at > OffsetDateTime::now_utc());
    assert!(alerts().await.is_empty());

    // Second and last attempt.
    make_due(&pool, busy).await;
    s.mailer.tick().await.expect("tick");
    let got = repo::get(&pool, busy).await.expect("schedule");
    assert_eq!(
        (got.last_status.as_deref(), got.attempts),
        (Some("failed"), 0)
    );
    assert!(got.last_error.expect("error").contains("try later"));
    assert_eq!(alerts().await, ["Scheduled report Busy was not sent"]);

    // A permanent refusal is not retried.
    d.name = "Gone".into();
    d.recipients = vec!["gone@example.com".into()];
    let gone = add(&pool, &s, &d).await;
    make_due(&pool, gone).await;
    s.mailer.tick().await.expect("tick");
    let got = repo::get(&pool, gone).await.expect("schedule");
    assert_eq!(got.last_status.as_deref(), Some("failed"));
    assert_eq!(alerts().await.len(), 2);
    assert!(s.inbox.lock().expect("lock").is_empty());
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_claim_belongs_to_one_worker(pool: PgPool) {
    let s = setup(&pool).await;
    let id = add(&pool, &s, &definition("One", s.channel)).await;
    make_due(&pool, id).await;
    assert!(repo::claim_due(&pool, 900).await.expect("claim").is_some());
    assert!(repo::claim_due(&pool, 900).await.expect("claim").is_none());
    // The first worker died: taken over after the lock expired, and given
    // up when that keeps happening.
    sqlx::query(
        "UPDATE report_schedules SET locked_until = now() - interval '1 second', attempts = 2",
    )
    .execute(&pool)
    .await
    .expect("expire");
    assert_eq!(s.mailer.tick().await.expect("tick"), 0);
    let got = repo::get(&pool, id).await.expect("schedule");
    assert_eq!(got.last_status.as_deref(), Some("failed"));
}

/// A report of one customer has only its hosts, and so has its audit record.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn a_report_stays_with_its_customer(pool: PgPool) {
    let mut s = setup(&invoker_database::scope::open_copy(&pool)).await;
    // The mail server of this test is on this machine.
    s.mailer = s.mailer.private_destinations(true);
    let id = add(&pool, &s, &definition("Other list", s.channel)).await;
    make_due(&pool, id).await;
    sqlx::raw_sql(
        "INSERT INTO tenants (id, name) VALUES ('00000000-0000-0000-0000-0000000000b0', 'Other'); \
         INSERT INTO agents (machine_id, hostname, agent_version) \
           VALUES (md5('first01'), 'first01', '0.1.0'), (md5('other01'), 'other01', '0.1.0'); \
         UPDATE agents SET tenant_id = '00000000-0000-0000-0000-0000000000b0' WHERE hostname = 'other01'; \
         UPDATE users SET tenant_id = '00000000-0000-0000-0000-0000000000b0'; \
         UPDATE notification_channels SET tenant_id = '00000000-0000-0000-0000-0000000000b0'; \
         UPDATE report_schedules SET tenant_id = '00000000-0000-0000-0000-0000000000b0'",
    )
    .execute(&pool)
    .await
    .expect("customer");
    assert_eq!(s.mailer.tick().await.expect("tick"), 1);
    let inbox = s.inbox.lock().expect("lock").clone();
    assert!(inbox[0].1.contains("other01"), "{}", inbox[0].1);
    assert!(!inbox[0].1.contains("first01"), "{}", inbox[0].1);
    let audited: Vec<String> =
        sqlx::query_scalar("SELECT t.name FROM audit_logs l JOIN tenants t ON t.id = l.tenant_id WHERE action = 'report.send'")
            .fetch_all(&pool)
            .await
            .expect("audit");
    assert_eq!(audited, ["Other"]);
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn availability_is_sent_with_its_target_and_whole_days(pool: PgPool) {
    let s = setup(&pool).await;
    let mut d = definition("Uptime", s.channel);
    d.kind = "availability".into();
    d.period_days = Some(30);
    d.target = Some(99.95);
    let id = add(&pool, &s, &d).await;
    make_due(&pool, id).await;
    assert_eq!(s.mailer.tick().await.expect("tick"), 1);
    let inbox = s.inbox.lock().expect("lock").clone();
    // Lines of a message may be folded with "=".
    let text = inbox[0].1.replace("=\r\n", "").replace("=\n", "");
    let today = OffsetDateTime::now_utc().date();
    let first = today - time::Duration::days(29);
    assert!(text.contains("Target: 99.95%"), "{text}");
    assert!(text.contains(&format!("{first} to {today}")), "{text}");
}
