//! Comparing the clock with a time server: an alert while it is wrong, and
//! its end.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use invoker_database::repo::time_settings;
use invoker_worker::clock::{compare, tidy};
use sqlx::PgPool;

/// A time server whose clock is `ahead` seconds ahead of this machine.
async fn server(ahead: Arc<AtomicU64>) -> String {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let at = s.local_addr().expect("addr").to_string();
    tokio::spawn(async move {
        let mut q = [0u8; 48];
        while let Ok((_, from)) = s.recv_from(&mut q).await {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("now");
            let secs = now.as_secs() + 2_208_988_800 + ahead.load(Ordering::Relaxed);
            let stamp = (secs << 32) | ((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000);
            let mut a = [0u8; 48];
            (a[0], a[1]) = (0x24, 2);
            a[24..32].copy_from_slice(&q[40..]);
            a[32..40].copy_from_slice(&stamp.to_be_bytes());
            a[40..].copy_from_slice(&stamp.to_be_bytes());
            s.send_to(&a, from).await.expect("send");
        }
    });
    at
}

async fn open(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT title FROM alert_events WHERE kind = 'server.clock_off' \
         AND resolved_at IS NULL",
    )
    .fetch_all(pool)
    .await
    .expect("alerts")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_clock_raises_an_alert_until_it_is_right(pool: PgPool) {
    let ahead = Arc::new(AtomicU64::new(0));
    let mut s = time_settings::get(&pool).await.expect("settings");
    let root = Path::new("/nonexistent");
    // No server is known: nothing is claimed.
    assert_eq!(
        compare(&pool, &s, "one", root).await.expect("compare"),
        None
    );

    s.ntp_source = "custom".into();
    s.ntp_servers = vec![server(ahead.clone()).await];
    time_settings::set(&pool, &s).await.expect("set");
    let off = compare(&pool, &s, "one", root).await.expect("compare");
    assert!(off.is_some_and(|o| o.abs() < 1000.0), "{off:?}");
    assert!(open(&pool).await.is_empty());

    ahead.store(60, Ordering::Relaxed);
    for _ in 0..2 {
        let off = compare(&pool, &s, "one", root).await.expect("compare");
        assert!(
            off.is_some_and(|o| (o + 60_000.0).abs() < 1000.0),
            "{off:?}"
        );
        assert_eq!(
            open(&pool).await,
            ["The clock of the Invoker server one is wrong"]
        );
    }
    let stored = time_settings::checks(&pool).await.expect("checks");
    assert_eq!(stored.len(), 1);

    ahead.store(0, Ordering::Relaxed);
    compare(&pool, &s, "one", root).await.expect("compare");
    assert!(open(&pool).await.is_empty());

    // Turned off while wrong: the alert does not stay forever.
    ahead.store(60, Ordering::Relaxed);
    compare(&pool, &s, "one", root).await.expect("compare");
    s.ntp_source = "off".into();
    tidy(&pool, &s).await.expect("tidy");
    assert!(open(&pool).await.is_empty());
    assert!(
        time_settings::checks(&pool)
            .await
            .expect("checks")
            .is_empty()
    );
}
