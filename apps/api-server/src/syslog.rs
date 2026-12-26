//! Receives syslog over UDP and TCP for the sources that the operator set up.
//!
//! A message counts for the source whose network its sender is in; others are
//! dropped. Messages wait in a queue of fixed size and are written in
//! batches. When the database is slower than the senders, TCP senders have to
//! wait and UDP messages are dropped and counted, so a flood of events costs
//! events and not the platform.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use invoker_database::repo::security_events::{self as repo, Sender, Stored};
use invoker_database::{DbError, scope};
use invoker_security_events::{SecurityEvent, syslog};
use time::{OffsetDateTime, UtcOffset};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use uuid::Uuid;

use crate::state::AppState;

/// Messages that wait for the database.
const QUEUE: usize = 10_000;
const BATCH: usize = 500;
/// How often the list of senders is read and refused messages are recorded.
const REFRESH: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 200;
/// A connection without a message for this long is closed.
const IDLE: Duration = Duration::from_secs(15 * 60);

struct Message {
    tenant: Uuid,
    source: Uuid,
    event: SecurityEvent,
}

/// By customer and source: how many, and why the last one.
type Refused = HashMap<(Uuid, Uuid), (u64, &'static str)>;

struct Receiver {
    state: AppState,
    senders: RwLock<Vec<Sender>>,
    queue: mpsc::Sender<Message>,
    /// Messages that were not taken since they were last recorded.
    refused: Mutex<Refused>,
    unknown: Mutex<Option<Instant>>,
}

enum Taken {
    Yes,
    /// The queue is full.
    Wait(Box<Message>),
    No,
}

impl Receiver {
    fn sender(&self, ip: IpAddr) -> Option<Sender> {
        find(
            &self.senders.read().unwrap_or_else(PoisonError::into_inner),
            ip,
        )
    }

    fn refuse(&self, tenant: Uuid, source: Uuid, why: &'static str) {
        metrics::counter!("invoker_security_events_total", "result" => "refused").increment(1);
        let mut map = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        let e = map.entry((tenant, source)).or_insert((0, why));
        *e = (e.0 + 1, why);
    }

    /// Somebody has to notice a firewall that sends to a source nobody set
    /// up, but it must not fill the log.
    fn stranger(&self, ip: IpAddr) {
        metrics::counter!("invoker_syslog_unknown_senders_total").increment(1);
        let mut last = self.unknown.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            *last = Some(Instant::now());
            tracing::warn!(%ip, "syslog from an address that no source has; it was dropped");
        }
    }

    fn take(&self, ip: IpAddr, bytes: &[u8]) -> Taken {
        let Some(s) = self.sender(ip) else {
            self.stranger(ip);
            return Taken::No;
        };
        let bytes = &bytes[..bytes.len().min(syslog::MAX_MESSAGE)];
        let offset =
            UtcOffset::from_whole_seconds(s.utc_offset_minutes * 60).unwrap_or(UtcOffset::UTC);
        let now = OffsetDateTime::now_utc();
        let Some(mut event) = syslog::parse(&String::from_utf8_lossy(bytes), offset, now) else {
            return Taken::No;
        };
        if self.state.event_limiter.take(s.source_id, 1).is_err() {
            self.refuse(
                s.tenant_id,
                s.source_id,
                "more events than security_events.max_events_per_minute",
            );
            return Taken::No;
        }
        if event.host.is_none() {
            event.host = Some(ip.to_string());
        }
        let message = Message {
            tenant: s.tenant_id,
            source: s.source_id,
            event,
        };
        match self.queue.try_send(message) {
            Ok(()) => Taken::Yes,
            Err(mpsc::error::TrySendError::Full(m)) => Taken::Wait(Box::new(m)),
            Err(mpsc::error::TrySendError::Closed(_)) => Taken::No,
        }
    }

    async fn refresh(&self) {
        match scope::platform(repo::senders(&self.state.pool)).await {
            Ok(s) => *self.senders.write().unwrap_or_else(PoisonError::into_inner) = s,
            Err(e) => tracing::warn!(error = %e, "reading the syslog sources failed"),
        }
        let refused =
            std::mem::take(&mut *self.refused.lock().unwrap_or_else(PoisonError::into_inner));
        for ((tenant, source), (n, why)) in refused {
            let counts = Stored {
                refused: n,
                ..Stored::default()
            };
            let done = scope::tenant(tenant, async {
                let mut conn = self.state.pool.acquire().await?;
                repo::count(&mut conn, source, counts, Some(why)).await
            })
            .await;
            if let Err(e) = done {
                tracing::warn!(error = %e, %source, refused = n, "recording refused events failed");
            }
        }
    }
}

/// The source with the smallest network that holds the address.
fn find(senders: &[Sender], ip: IpAddr) -> Option<Sender> {
    let ip = ip.to_canonical();
    senders
        .iter()
        .filter(|s| contains(s.network, s.prefix, ip))
        .max_by_key(|s| s.prefix)
        .cloned()
}

fn contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let shift = 32 - u32::from(prefix.min(32));
            u32::from(n).checked_shr(shift).unwrap_or(0)
                == u32::from(i).checked_shr(shift).unwrap_or(0)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let shift = 128 - u32::from(prefix.min(128));
            u128::from(n).checked_shr(shift).unwrap_or(0)
                == u128::from(i).checked_shr(shift).unwrap_or(0)
        }
        _ => false,
    }
}

pub struct Listeners {
    pub udp: Option<UdpSocket>,
    pub tcp: Option<TcpListener>,
}

/// Open what the configuration asks for. `None` when syslog is off.
pub async fn bind(
    udp: Option<SocketAddr>,
    tcp: Option<SocketAddr>,
) -> anyhow::Result<Option<Listeners>> {
    let udp = match udp {
        Some(a) => Some(
            UdpSocket::bind(a)
                .await
                .with_context(|| format!("binding syslog UDP {a}"))?,
        ),
        None => None,
    };
    let tcp = match tcp {
        Some(a) => Some(
            TcpListener::bind(a)
                .await
                .with_context(|| format!("binding syslog TCP {a}"))?,
        ),
        None => None,
    };
    Ok((udp.is_some() || tcp.is_some()).then_some(Listeners { udp, tcp }))
}

/// Runs until `stop`, then writes what is left in the queue.
pub async fn serve(listeners: Listeners, state: AppState, stop: watch::Receiver<bool>) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let r = Arc::new(Receiver {
        state: state.clone(),
        senders: RwLock::default(),
        queue: tx,
        refused: Mutex::default(),
        unknown: Mutex::default(),
    });
    r.refresh().await;
    let writer = tokio::spawn(write(state, rx, stop.clone()));
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(socket) = listeners.udp {
        let (r, socket) = (r.clone(), Arc::new(socket));
        tasks.spawn(keep("UDP", move || udp(r.clone(), socket.clone())));
    }
    if let Some(listener) = listeners.tcp {
        let (r, listener) = (r.clone(), Arc::new(listener));
        tasks.spawn(keep("TCP", move || tcp(r.clone(), listener.clone())));
    }
    let mut stopped = stop.clone();
    loop {
        tokio::select! {
            () = tokio::time::sleep(REFRESH) => r.refresh().await,
            _ = stopped.changed() => break,
        }
    }
    // Ends the connections as well, and with them the queue.
    tasks.shutdown().await;
    r.refresh().await;
    drop(r);
    let _ = writer.await;
}

/// A receiver never ends by itself. If a message makes it fail all the same,
/// that must neither go unnoticed nor cost the messages after it.
async fn keep<F: Future<Output = ()> + Send + 'static>(name: &str, start: impl Fn() -> F) {
    loop {
        // Ends with this task.
        let mut task = tokio::task::JoinSet::new();
        task.spawn(start());
        let end = task.join_next().await;
        tracing::error!(
            ?end,
            "receiving syslog over {name} ended; starting it again"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn udp(r: Arc<Receiver>, socket: Arc<UdpSocket>) {
    let mut buf = vec![0; 65_536];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, from)) => {
                if let Taken::Wait(m) = r.take(from.ip(), &buf[..n]) {
                    r.refuse(
                        m.tenant,
                        m.source,
                        "events arrive faster than the database stores them",
                    );
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "receiving syslog failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn tcp(r: Arc<Receiver>, listener: Arc<TcpListener>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, from)) => {
                    if r.sender(from.ip()).is_none() {
                        r.stranger(from.ip());
                        continue;
                    }
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        tracing::warn!(ip = %from.ip(), "too many syslog connections; one was closed");
                        continue;
                    };
                    let r = r.clone();
                    connections.spawn(async move {
                        let _slot = slot;
                        connection(&r, from.ip(), stream).await;
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accepting a syslog connection failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }
}

async fn connection(r: &Receiver, ip: IpAddr, stream: impl AsyncRead + Unpin) {
    let mut stream = BufReader::new(stream);
    let mut message = Vec::new();
    while let Ok(Ok(true)) = tokio::time::timeout(IDLE, next(&mut stream, &mut message)).await {
        if let Taken::Wait(m) = r.take(ip, &message)
            && r.queue.send(*m).await.is_err()
        {
            return;
        }
        // The source was deleted or turned off.
        if r.sender(ip).is_none() {
            return;
        }
    }
}

/// The next message of RFC 6587: `LENGTH message`, or a line. What is over
/// the longest message is skipped. `false` at the end.
async fn next(s: &mut (impl AsyncBufReadExt + Unpin), out: &mut Vec<u8>) -> std::io::Result<bool> {
    out.clear();
    let most = syslog::MAX_MESSAGE as u64;
    let first = loop {
        match s.fill_buf().await?.first() {
            None => return Ok(false),
            Some(b'\n' | b'\r' | b' ' | 0) => s.consume(1),
            Some(b) => break *b,
        }
    };
    if first.is_ascii_digit() && first != b'0' {
        // A length has at most 7 digits; a line can begin with digits, too.
        let mut length = 0u64;
        for _ in 0..8 {
            let b = s.read_u8().await?;
            out.push(b);
            match b {
                b'0'..=b'9' => length = length * 10 + u64::from(b - b'0'),
                b' ' => {
                    out.clear();
                    (&mut *s).take(length.min(most)).read_to_end(out).await?;
                    skip(s, length.saturating_sub(most)).await?;
                    return Ok(true);
                }
                _ => break,
            }
        }
        if out.last() == Some(&b'\n') {
            return Ok(true);
        }
    }
    (&mut *s).take(most).read_until(b'\n', out).await?;
    if out.last() != Some(&b'\n') && out.len() as u64 >= most {
        loop {
            let buf = s.fill_buf().await?;
            let (n, end) = match buf.iter().position(|b| *b == b'\n') {
                Some(i) => (i + 1, true),
                None => (buf.len(), buf.is_empty()),
            };
            s.consume(n);
            if end {
                break;
            }
        }
    }
    Ok(true)
}

async fn skip(s: &mut (impl AsyncBufReadExt + Unpin), mut left: u64) -> std::io::Result<()> {
    while left > 0 {
        let n = (s.fill_buf().await?.len() as u64).min(left);
        if n == 0 {
            break;
        }
        s.consume(n as usize);
        left -= n;
    }
    Ok(())
}

async fn write(state: AppState, mut queue: mpsc::Receiver<Message>, stop: watch::Receiver<bool>) {
    let mut batch = Vec::with_capacity(BATCH);
    while queue.recv_many(&mut batch, BATCH).await > 0 {
        let mut by_source: HashMap<(Uuid, Uuid), Vec<SecurityEvent>> = HashMap::new();
        for m in batch.drain(..) {
            by_source
                .entry((m.tenant, m.source))
                .or_default()
                .push(m.event);
        }
        for ((tenant, source), events) in by_source {
            store(&state, tenant, source, events, &stop).await;
        }
        // Gather a few when they come one by one.
        if queue.len() < BATCH && !*stop.borrow() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

/// Whether trying the same again can help: the database restarts, is full,
/// read-only or busy. Anything else is about the events.
fn may_pass(e: &DbError) -> bool {
    match e {
        DbError::Sqlx(sqlx::Error::Database(d)) => d.code().is_some_and(|c| {
            ["08", "25", "40", "53", "55", "57", "58"]
                .iter()
                .any(|class| c.starts_with(class))
        }),
        _ => true,
    }
}

/// Store events, however long the database is away. An error is about the
/// events, or the server is stopping.
async fn insist(
    state: &AppState,
    tenant: Uuid,
    source: Uuid,
    events: &[SecurityEvent],
    stop: &watch::Receiver<bool>,
) -> Result<(), DbError> {
    let mut wait = Duration::from_millis(500);
    loop {
        match save(state, tenant, source, events).await {
            Err(e) if may_pass(&e) && !*stop.borrow() => {
                tracing::warn!(error = %e, waiting = events.len(), "storing events failed; trying again");
            }
            done => return done,
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(15));
    }
}

async fn store(
    state: &AppState,
    tenant: Uuid,
    source: Uuid,
    events: Vec<SecurityEvent>,
    stop: &watch::Receiver<bool>,
) {
    let stopping = |e: &DbError, n: usize| {
        tracing::warn!(error = %e, lost = n, "the server stops while events cannot be stored");
    };
    match insist(state, tenant, source, &events, stop).await {
        Ok(()) => return,
        Err(e) if may_pass(&e) => return stopping(&e, events.len()),
        // One event that the database refuses must not cost the others.
        Err(e) => {
            tracing::warn!(error = %e, %source, "storing a batch of events failed; storing them one by one");
        }
    }
    let mut lost = 0;
    for (i, e) in events.iter().enumerate() {
        match insist(state, tenant, source, std::slice::from_ref(e), stop).await {
            Ok(()) => {}
            Err(e) if may_pass(&e) => return stopping(&e, events.len() - i),
            Err(_) => lost += 1,
        }
    }
    if lost > 0 {
        tracing::warn!(lost, %source, "events could not be stored");
        let counts = Stored {
            refused: lost,
            ..Stored::default()
        };
        let _ = scope::tenant(tenant, async {
            let mut conn = state.pool.acquire().await?;
            repo::count(
                &mut conn,
                source,
                counts,
                Some("the database refused events"),
            )
            .await
        })
        .await;
    }
}

async fn save(
    state: &AppState,
    tenant: Uuid,
    source: Uuid,
    events: &[SecurityEvent],
) -> Result<(), DbError> {
    scope::tenant(tenant, async {
        let mut tx = state.pool.begin().await?;
        let n = repo::store(&mut tx, source, events, 0, None).await?;
        tx.commit().await?;
        record(n);
        Ok(())
    })
    .await
}

pub(crate) fn record(n: Stored) {
    for (result, n) in [
        ("stored", n.stored),
        ("duplicate", n.duplicates),
        ("refused", n.refused),
    ] {
        metrics::counter!("invoker_security_events_total", "result" => result).increment(n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smallest_network_wins() {
        let sender = |n: u128, network: &str, prefix| Sender {
            source_id: Uuid::from_u128(n),
            tenant_id: Uuid::nil(),
            utc_offset_minutes: 0,
            network: network.parse().expect("ip"),
            prefix,
        };
        let all = [
            sender(1, "10.0.0.0", 8),
            sender(2, "10.1.0.0", 16),
            sender(3, "10.1.0.7", 32),
            sender(4, "2001:db8::", 32),
        ];
        for (ip, n) in [
            ("10.9.9.9", Some(1)),
            ("10.1.2.3", Some(2)),
            ("10.1.0.7", Some(3)),
            ("::ffff:10.1.0.7", Some(3)),
            ("2001:db8::1", Some(4)),
            ("11.0.0.1", None),
            ("::1", None),
        ] {
            let found = find(&all, ip.parse().expect("ip")).map(|s| s.source_id);
            assert_eq!(found, n.map(Uuid::from_u128), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_receiver_that_fails_starts_again() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(keep("test", move || {
            let tx = tx.clone();
            async move {
                tx.send(()).expect("send");
                panic!("made for this test");
            }
        }));
        for _ in 0..2 {
            rx.recv().await.expect("started");
        }
        task.abort();
    }

    async fn messages(input: &[u8]) -> Vec<String> {
        let mut s = BufReader::with_capacity(16, input);
        let (mut out, mut all) = (Vec::new(), Vec::new());
        while next(&mut s, &mut out).await.unwrap_or(false) {
            all.push(String::from_utf8_lossy(&out).trim_end().to_owned());
        }
        all
    }

    #[tokio::test]
    async fn framing() {
        assert_eq!(
            messages(b"<13>one\n\n<13>two\r\n<13>three").await,
            ["<13>one", "<13>two", "<13>three"]
        );
        // With a length, a message may hold line ends.
        assert_eq!(
            messages(b"7 <13>a\nb8 <13>four<13>five\n").await,
            ["<13>a\nb", "<13>four", "<13>five"]
        );
        assert_eq!(
            messages(b"2026-12-26T00:00:00Z web app: x\n12\n").await,
            ["2026-12-26T00:00:00Z web app: x", "12"]
        );
        // Too long: the rest is skipped and the next message is whole.
        let long = "x".repeat(50_000);
        for input in [
            format!("<13>{long}\n<13>next\n"),
            format!("50004 <13>{long}8 <13>next"),
        ] {
            let got = messages(input.as_bytes()).await;
            assert_eq!(
                (got.len(), got[0].len(), got[1].as_str()),
                (2, syslog::MAX_MESSAGE, "<13>next")
            );
        }
        assert_eq!(messages(b"99 cut").await, ["cut"]);
    }
}
