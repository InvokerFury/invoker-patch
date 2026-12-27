//! In-memory fixed-window limiter for login attempts.
//!
//! Keys combine the normalised username and client IP so that one attacker
//! cannot lock out a user from other addresses, and a second key per IP caps
//! password spraying across usernames. State is per process; with several API
//! replicas the effective limit is multiplied by the replica count.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use uuid::Uuid;

const MAX_KEYS: usize = 50_000;

#[derive(Clone, Copy)]
struct Entry {
    wrong: u32,
    /// When the first wrong attempt of this window was made.
    start: Instant,
    /// Attempts whose outcome is not known yet.
    open: u32,
}

type Entries = HashMap<String, Entry>;

pub struct RateLimiter {
    max: u32,
    window: Duration,
    entries: Mutex<Entries>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Start an attempt, or say how long to wait. Attempts under way count
    /// like wrong ones: checking first and counting later would let many
    /// guesses at the same time pass. When only those fill the limit, the
    /// wait is short.
    pub fn begin(&self, key: String) -> Result<Attempt<'_>, Duration> {
        let now = Instant::now();
        let mut map = self.entries();
        self.blocked(&map, &key, now)?;
        self.make_room(&mut map, now);
        let e = map.entry(key.clone()).or_insert(Entry {
            wrong: 0,
            start: now,
            open: 0,
        });
        if now.duration_since(e.start) >= self.window {
            e.wrong = 0;
        }
        if e.wrong + e.open >= self.max {
            return Err(Duration::from_secs(1));
        }
        e.open += 1;
        drop(map);
        Ok(Attempt { limiter: self, key })
    }

    /// Returns `Err(retry_after)` if the key is currently blocked. Only for
    /// secrets that cannot be guessed; others use [`Self::begin`].
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        self.blocked(&self.entries(), key, Instant::now())
    }

    fn blocked(&self, map: &Entries, key: &str, now: Instant) -> Result<(), Duration> {
        match map.get(key) {
            Some(e) if now.duration_since(e.start) < self.window && e.wrong >= self.max => {
                Err(self.window - now.duration_since(e.start))
            }
            _ => Ok(()),
        }
    }

    /// Record a failed attempt.
    pub fn fail(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.entries();
        self.make_room(&mut map, now);
        let e = map.entry(key.to_owned()).or_insert(Entry {
            wrong: 0,
            start: now,
            open: 0,
        });
        if e.wrong == 0 || now.duration_since(e.start) >= self.window {
            (e.wrong, e.start) = (0, now);
        }
        e.wrong = e.wrong.saturating_add(1);
    }

    fn make_room(&self, map: &mut Entries, now: Instant) {
        if map.len() >= MAX_KEYS {
            map.retain(|_, e| e.open > 0 || now.duration_since(e.start) < self.window);
        }
    }
}

/// An attempt under way. It counts as a wrong one only with [`Self::wrong`]:
/// when the database fails or the caller goes away, nobody learned whether
/// the guess was right, and people must not be locked out for that.
#[must_use = "dropping it ends the attempt"]
pub struct Attempt<'a> {
    limiter: &'a RateLimiter,
    key: String,
}

impl Attempt<'_> {
    pub fn wrong(self) {
        // Counted before it stops being open, so that no other fits between.
        self.limiter.fail(&self.key);
    }

    /// The secret was right: forget the wrong guesses before it as well.
    pub fn succeed(self) {
        if let Some(e) = self.limiter.entries().get_mut(&self.key) {
            e.wrong = 0;
        }
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut map = self.limiter.entries();
        if let Some(e) = map.get_mut(&self.key) {
            e.open = e.open.saturating_sub(1);
            if e.open == 0 && e.wrong == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// The part of an address that one attacker cannot change at will: whoever
/// has an IPv6 address usually has its whole /64 network.
pub fn address_key(ip: Option<IpAddr>) -> String {
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V6(v6)) => {
            let net = u128::from(v6) >> 64 << 64;
            format!("{}/64", Ipv6Addr::from(net))
        }
        Some(v4) => v4.to_string(),
        None => String::new(),
    }
}

/// How many events each source may send in a minute.
pub struct EventLimiter {
    max: u32,
    entries: Mutex<HashMap<Uuid, (u32, Instant)>>,
}

impl EventLimiter {
    pub fn new(max: u32) -> Self {
        Self {
            max,
            entries: Mutex::default(),
        }
    }

    /// Count `n` events, or say in how many seconds to come back. A request
    /// with more events than the limit is let through in an unused minute.
    pub fn take(&self, source: Uuid, n: usize) -> Result<(), u64> {
        const MINUTE: Duration = Duration::from_secs(60);
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let now = Instant::now();
        // One entry for each source that exists, so the map stays small.
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let e = map.entry(source).or_insert((0, now));
        if now.duration_since(e.1) >= MINUTE {
            *e = (0, now);
        }
        if e.0 > 0 && e.0.saturating_add(n) > self.max {
            return Err((MINUTE - now.duration_since(e.1)).as_secs().max(1));
        }
        e.0 = e.0.saturating_add(n);
        Ok(())
    }

    /// Events that were counted and then not stored: they come again.
    pub fn give_back(&self, source: Uuid, n: usize) {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = map.get_mut(&source) {
            e.0 = e.0.saturating_sub(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_max_failures() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        for _ in 0..3 {
            assert!(rl.check("k").is_ok());
            rl.fail("k");
        }
        assert!(rl.check("k").is_err());
        assert!(rl.check("other").is_ok());
    }

    #[test]
    fn guesses_at_the_same_time_are_counted() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let begin = || rl.begin("k".into());
        let open: Vec<_> = (0..10).filter_map(|_| begin().ok()).collect();
        assert_eq!(open.len(), 3);
        // Nobody guessed wrong yet, so the wait is short.
        assert_eq!(begin().err(), Some(Duration::from_secs(1)));
        open.into_iter().for_each(Attempt::wrong);
        assert!(begin().err().is_some_and(|w| w.as_secs() > 50));
    }

    #[test]
    fn only_wrong_attempts_stay_counted() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let begin = || rl.begin("k".into()).expect("not blocked");
        for _ in 0..10 {
            drop(begin());
        }
        assert!(rl.entries().is_empty(), "nothing is left behind");
        begin().wrong();
        begin().wrong();
        begin().succeed();
        begin().wrong();
        begin().wrong();
        drop(begin());
        begin().wrong();
        assert!(rl.begin("k".into()).is_err());
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let key = |s: &str| address_key(Some(s.parse().expect("address")));
        assert_eq!(key("2001:db8:1:2:aaaa::1"), key("2001:db8:1:2:bbbb::2"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:192.0.2.7"), key("192.0.2.7"));
        assert_ne!(key("192.0.2.7"), key("192.0.2.8"));
    }

    #[test]
    fn events_of_a_minute() {
        let l = EventLimiter::new(10);
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(l.take(a, 8).is_ok());
        assert!(l.take(a, 3).is_err_and(|s| (1..=60).contains(&s)));
        assert!(l.take(a, 2).is_ok());
        l.give_back(a, 4);
        assert!(l.take(a, 4).is_ok());
        assert!(l.take(a, 1).is_err());
        assert!(l.take(b, 50).is_ok());
        assert!(l.take(b, 1).is_err());
    }

    #[test]
    fn window_expires() {
        let rl = RateLimiter::new(1, Duration::from_millis(20));
        rl.fail("k");
        assert!(rl.check("k").is_err());
        std::thread::sleep(Duration::from_millis(30));
        assert!(rl.check("k").is_ok());
    }
}
