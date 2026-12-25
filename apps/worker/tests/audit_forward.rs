//! Audit records reach a syslog server in order, survive an outage and a
//! slow transaction, and the end of forwarding is itself reported.

use invoker_audit::forward::{self, Destination};
use invoker_audit::{Actor, AuditEvent, record};
use invoker_worker::audit_forward::Forwarder;
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

async fn write(pool: &PgPool, target: &str) {
    record(
        pool,
        &Actor::system(),
        &AuditEvent::new("user.update").target("user", target),
    )
    .await
    .expect("record");
}

async fn set(pool: &PgPool, d: &Destination) {
    let mut tx = pool.begin().await.expect("tx");
    let event = AuditEvent::new("audit_forwarding.update").target("setting", "change");
    forward::change(&mut tx, d, &Actor::system(), &event)
        .await
        .expect("change");
    tx.commit().await.expect("commit");
}

fn to(port: u16, enabled: bool) -> Destination {
    Destination {
        enabled,
        host: "127.0.0.1".into(),
        port: port.into(),
        transport: "tcp".into(),
        format: "json".into(),
        framing: "newline".into(),
        ca_pem: None,
    }
}

async fn targets(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::TcpStream>>,
    n: usize,
) -> Vec<String> {
    let mut out = vec![];
    for _ in 0..n {
        let line = lines.next_line().await.expect("read").expect("line");
        assert!(line.starts_with("<110>1 "), "{line}");
        let v: serde_json::Value =
            serde_json::from_str(&line[line.find('{').expect("json")..]).expect("json");
        out.push(v["target_id"].as_str().unwrap_or_default().to_owned());
    }
    out
}

#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn records_are_delayed_but_not_lost(pool: PgPool) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let mut f = Forwarder::new(true);
    write(&pool, "before").await;
    assert_eq!(f.tick(&pool).await.expect("tick").records, 0);
    set(&pool, &to(addr.port(), true)).await;

    // The first record gets its id first but is committed last.
    let mut slow = pool.begin().await.expect("tx");
    record(
        &mut *slow,
        &Actor::system(),
        &AuditEvent::new("user.update").target("user", "slow"),
    )
    .await
    .expect("record");
    write(&pool, "quick").await;
    assert_eq!(f.tick(&pool).await.expect("tick").records, 2);
    let (s, _) = l.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(targets(&mut lines, 2).await, ["change", "quick"]);
    slow.commit().await.expect("commit");
    assert_eq!(f.tick(&pool).await.expect("tick").records, 1);
    assert_eq!(targets(&mut lines, 1).await, ["slow"]);

    // The receiver goes away: records wait, one alert follows.
    drop(lines);
    drop(l);
    write(&pool, "a").await;
    write(&pool, "b").await;
    let alerts = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM alert_events WHERE kind = 'audit.forwarding_failed'",
        )
        .fetch_one(&pool)
        .await
        .expect("alerts")
    };
    assert!(f.tick(&pool).await.expect("tick").failed);
    let st = forward::status(&pool).await.expect("status").expect("row");
    assert_eq!((st.waiting, st.failing_since.is_some()), (2, true));
    assert_eq!(alerts().await, 0, "not for a short interruption");
    sqlx::query("UPDATE audit_forwarding SET failing_since = now() - interval '6 minutes'")
        .execute(&pool)
        .await
        .expect("later");
    for _ in 0..2 {
        assert!(f.tick(&pool).await.expect("tick").failed);
        assert_eq!(alerts().await, 1);
    }

    // It returns, and forwarding is turned off: what waited still arrives.
    let l = TcpListener::bind(addr).await.expect("bind again");
    set(&pool, &to(addr.port(), false)).await;
    write(&pool, "after").await;
    assert_eq!(f.tick(&pool).await.expect("tick").records, 3);
    let (s, _) = l.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(targets(&mut lines, 3).await, ["a", "b", "change"]);
    let st = forward::status(&pool).await.expect("status").expect("row");
    assert_eq!((st.waiting, st.last_error), (0, None));
}

/// Whoever points the log elsewhere cannot do it unseen, also when forwarding
/// is turned off in the same step.
#[sqlx::test(migrator = "invoker_database::MIGRATOR")]
async fn the_old_receiver_hears_that_it_was_replaced(pool: PgPool) {
    let old = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let new = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = |l: &TcpListener| l.local_addr().expect("addr").port();
    let (mut current, mut earlier) = (Forwarder::new(true), Forwarder::new(false));
    set(&pool, &to(port(&old), true)).await;
    write(&pool, "waits").await;
    set(&pool, &to(port(&new), true)).await;
    write(&pool, "later").await;

    assert_eq!(earlier.tick(&pool).await.expect("tick").records, 3);
    let (s, _) = old.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(
        targets(&mut lines, 3).await,
        ["change", "waits", "change"],
        "the old receiver"
    );
    assert_eq!(current.tick(&pool).await.expect("tick").records, 4);
    let (s, _) = new.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(
        targets(&mut lines, 4).await,
        ["change", "waits", "change", "later"]
    );

    // Off and elsewhere at once: only the receiver in use hears of it.
    set(&pool, &to(port(&old), false)).await;
    write(&pool, "unsent").await;
    assert_eq!(current.tick(&pool).await.expect("tick").records, 0);
    assert_eq!(earlier.tick(&pool).await.expect("tick").records, 1);
    let (s, _) = new.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(targets(&mut lines, 1).await, ["change"]);

    let mut conn = pool.acquire().await.expect("conn");
    assert_eq!(forward::give_up(&mut conn).await.expect("tidy"), 0);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_forwarding")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(left, 1, "earlier destinations go once they have everything");
}
