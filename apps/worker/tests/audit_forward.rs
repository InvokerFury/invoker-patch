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
    let mut f = Forwarder::default();
    write(&pool, "before").await;
    assert_eq!(f.tick(&pool).await.expect("tick").records, 0);
    forward::set(&pool, &to(addr.port(), true))
        .await
        .expect("set");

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
    assert_eq!(f.tick(&pool).await.expect("tick").records, 1);
    let (s, _) = l.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(targets(&mut lines, 1).await, ["quick"]);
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
    forward::set(&pool, &to(addr.port(), false))
        .await
        .expect("off");
    write(&pool, "after").await;
    assert_eq!(f.tick(&pool).await.expect("tick").records, 2);
    let (s, _) = l.accept().await.expect("accept");
    let mut lines = BufReader::new(s).lines();
    assert_eq!(targets(&mut lines, 2).await, ["a", "b"]);
    let st = forward::status(&pool).await.expect("status").expect("row");
    assert_eq!((st.waiting, st.last_error), (0, None));
}
