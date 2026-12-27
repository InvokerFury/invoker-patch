//! Live updates: PostgreSQL notifications (written by triggers, so changes
//! of the API and of the worker both count) fanned out to open dashboards.
//!
//! Only topic names travel here. A dashboard that hears a topic loads the
//! data through the normal API, with its permission checks.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use invoker_rbac::Permission;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};

const CHANNEL: &str = "invoker_live";
/// Changes within this time reach dashboards as one event.
const COLLECT: Duration = Duration::from_millis(500);
const RETRY_MAX: Duration = Duration::from_secs(60);
const MAX_STREAMS: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Topic {
    Hosts,
    Vulnerabilities,
    PatchJobs,
    Alerts,
    Intel,
    Integrations,
    Runbooks,
}

impl Topic {
    pub const ALL: [Topic; 7] = [
        Topic::Hosts,
        Topic::Vulnerabilities,
        Topic::PatchJobs,
        Topic::Alerts,
        Topic::Intel,
        Topic::Integrations,
        Topic::Runbooks,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Topic::Hosts => "hosts",
            Topic::Vulnerabilities => "vulnerabilities",
            Topic::PatchJobs => "patch_jobs",
            Topic::Alerts => "alerts",
            Topic::Intel => "intel",
            Topic::Integrations => "integrations",
            Topic::Runbooks => "runbooks",
        }
    }

    /// Needed to read the data behind the topic, and so to hear about it.
    pub const fn permission(self) -> Permission {
        match self {
            Topic::Hosts => Permission::HostsRead,
            Topic::Vulnerabilities => Permission::VulnerabilitiesRead,
            Topic::PatchJobs => Permission::PatchesRead,
            Topic::Alerts => Permission::NotificationsRead,
            Topic::Intel => Permission::CvesRead,
            Topic::Integrations => Permission::SettingsRead,
            Topic::Runbooks => Permission::RunbooksRead,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == s)
    }
}

pub type Topics = Arc<BTreeSet<Topic>>;

pub struct LiveHub {
    tx: broadcast::Sender<Topics>,
    /// Whether notifications are being received.
    listening: watch::Sender<bool>,
    stopping: watch::Sender<bool>,
    slots: Arc<Semaphore>,
}

impl Default for LiveHub {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(64).0,
            listening: watch::Sender::new(false),
            stopping: watch::Sender::new(false),
            slots: Arc::new(Semaphore::new(MAX_STREAMS)),
        }
    }
}

pub struct Subscription {
    pub changes: broadcast::Receiver<Topics>,
    pub stopping: watch::Receiver<bool>,
    _slot: OwnedSemaphorePermit,
}

impl LiveHub {
    /// `None` when there is nothing to listen to, or too many streams.
    pub fn subscribe(&self) -> Option<Subscription> {
        if !*self.listening.borrow() || *self.stopping.borrow() {
            return None;
        }
        Some(Subscription {
            changes: self.tx.subscribe(),
            stopping: self.stopping.subscribe(),
            _slot: self.slots.clone().try_acquire_owned().ok()?,
        })
    }

    pub fn open_streams(&self) -> usize {
        self.tx.receiver_count()
    }

    pub fn listening(&self) -> watch::Receiver<bool> {
        self.listening.subscribe()
    }

    fn publish(&self, topics: BTreeSet<Topic>) {
        // An error means that no dashboard is open.
        let _ = self.tx.send(Arc::new(topics));
    }

    /// Listen until `stop`; reconnects by itself. Open streams end on return.
    pub async fn run(self: Arc<Self>, pool: PgPool, mut stop: watch::Receiver<bool>) {
        let (seen_tx, seen_rx) = mpsc::channel(1024);
        let collector = tokio::spawn(collect(self.clone(), seen_rx));
        tokio::select! {
            () = listen(&self, &pool, seen_tx) => {}
            _ = stop.wait_for(|s| *s) => {}
        }
        self.listening.send_replace(false);
        self.stopping.send_replace(true);
        collector.abort();
    }
}

async fn listen(hub: &LiveHub, pool: &PgPool, seen: mpsc::Sender<Topic>) {
    let mut delay = Duration::from_secs(1);
    loop {
        match listen_once(hub, pool, &seen).await {
            Ok(()) => delay = Duration::from_secs(1),
            Err(e) => {
                hub.listening.send_replace(false);
                tracing::warn!(error = %e, retry_in_secs = delay.as_secs(),
                    "live updates are off; dashboards refresh on a timer");
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(RETRY_MAX);
    }
}

async fn listen_once(hub: &LiveHub, pool: &PgPool, seen: &mpsc::Sender<Topic>) -> sqlx::Result<()> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(CHANNEL).await?;
    tracing::info!("live updates are on");
    hub.listening.send_replace(true);
    // Anything may have changed while nobody listened.
    hub.publish(Topic::ALL.into());
    while let Some(n) = listener.try_recv().await? {
        if let Some(t) = Topic::parse(n.payload()) {
            let _ = seen.send(t).await;
        }
    }
    // The connection was lost.
    hub.listening.send_replace(false);
    Ok(())
}

async fn collect(hub: Arc<LiveHub>, mut seen: mpsc::Receiver<Topic>) {
    while let Some(first) = seen.recv().await {
        tokio::time::sleep(COLLECT).await;
        let mut topics = BTreeSet::from([first]);
        while let Ok(t) = seen.try_recv() {
            topics.insert(t);
        }
        hub.publish(topics);
    }
}
