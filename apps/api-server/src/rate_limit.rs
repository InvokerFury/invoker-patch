//! Limits of attempts.
//!
//! Guesses of passwords and codes ([`GuessLimiter`]) are counted in the
//! database, for all API processes together. Keys combine the normalised
//! username and client IP so that one attacker cannot lock out a user from
//! other addresses, and a second key per IP caps password spraying across
//! usernames. The other limits only protect a process or keep a log short,
//! so each process has its own.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use invoker_database::repo::login_attempts;
use invoker_database::scope;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

const MAX_KEYS: usize = 50_000;

/// How many, and since when.
type Entry = (u32, Instant);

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

    /// Returns `Err(retry_after)` if the key is currently blocked. Only for
    /// secrets that cannot be guessed; others use [`GuessLimiter`].
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        let now = Instant::now();
        match self.entries().get(key) {
            Some((n, start)) if now.duration_since(*start) < self.window && *n >= self.max => {
                Err(self.window - now.duration_since(*start))
            }
            _ => Ok(()),
        }
    }

    /// Record a failed attempt.
    pub fn fail(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.entries();
        if map.len() >= MAX_KEYS {
            map.retain(|_, (_, start)| now.duration_since(*start) < self.window);
        }
        let e = map.entry(key.to_owned()).or_insert((0, now));
        if now.duration_since(e.1) >= self.window {
            *e = (0, now);
        }
        e.0 = e.0.saturating_add(1);
    }
}

/// Guesses of passwords and codes, limited over all API processes. The counts
/// are in the database; a key that is blocked is also remembered here, so that
/// a flood of refused guesses does not reach it.
pub struct GuessLimiter {
    pool: PgPool,
    max: u32,
    window: Duration,
    blocked: Mutex<HashMap<[u8; 32], Instant>>,
}

impl GuessLimiter {
    pub fn new(pool: PgPool, max: u32, window: Duration) -> Self {
        Self {
            pool,
            max,
            window,
            blocked: Mutex::new(HashMap::new()),
        }
    }

    /// Count a guess before its outcome is known. Checking first and counting
    /// later would let many at the same time pass. One without an outcome,
    /// because the database failed or the caller went away, stops counting
    /// after a minute.
    pub async fn begin(&self, key: &str) -> ApiResult<Guess<'_>> {
        let limited = |wait: Duration| ApiError::RateLimited(wait.as_secs().max(1));
        let key: [u8; 32] = Sha256::digest(key.as_bytes()).into();
        let now = Instant::now();
        let until = self.blocked().get(&key).copied();
        if let Some(wait) = until.and_then(|t| t.checked_duration_since(now)) {
            return Err(limited(wait));
        }
        let window = time::Duration::try_from(self.window).unwrap_or(time::Duration::HOUR);
        let begun = login_attempts::begin(&self.pool, &key, self.max, window);
        match scope::platform(begun).await? {
            Ok(id) => Ok(Guess { limiter: self, id }),
            Err(wait) => {
                let wait = wait.unsigned_abs();
                // A short wait is for guesses under way, which may be right.
                if wait > Duration::from_secs(1) {
                    let mut map = self.blocked();
                    if map.len() >= MAX_KEYS {
                        map.retain(|_, until| *until > now);
                    }
                    if map.len() < MAX_KEYS {
                        map.insert(key, now + wait);
                    }
                }
                Err(limited(wait))
            }
        }
    }

    fn blocked(&self) -> MutexGuard<'_, HashMap<[u8; 32], Instant>> {
        self.blocked.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub async fn purge(&self) -> ApiResult<u64> {
        let window = time::Duration::try_from(self.window).unwrap_or(time::Duration::HOUR);
        Ok(scope::platform(login_attempts::purge(&self.pool, window)).await?)
    }
}

/// A guess under way.
#[must_use = "say how it ended"]
pub struct Guess<'a> {
    limiter: &'a GuessLimiter,
    id: i64,
}

impl Guess<'_> {
    pub async fn wrong(self) -> ApiResult<()> {
        Ok(scope::platform(login_attempts::wrong(&self.limiter.pool, self.id)).await?)
    }

    /// It was right: forget the wrong guesses before it as well. The code is
    /// used up by now, so a failure here must not take the result away.
    pub async fn succeed(self) {
        let done = login_attempts::succeed(&self.limiter.pool, self.id);
        if let Err(error) = scope::platform(done).await {
            tracing::warn!(%error, "wrong guesses before a right one still count");
        }
    }

    /// It ended without a wrong guess.
    pub async fn end(self) -> ApiResult<()> {
        Ok(scope::platform(login_attempts::end(&self.limiter.pool, self.id)).await?)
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
