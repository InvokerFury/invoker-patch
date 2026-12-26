//! In-memory fixed-window limiter for login attempts.
//!
//! Keys combine the normalised username and client IP so that one attacker
//! cannot lock out a user from other addresses, and a second key per IP caps
//! password spraying across usernames. State is per process; with several API
//! replicas the effective limit is multiplied by the replica count.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

const MAX_KEYS: usize = 50_000;

pub struct RateLimiter {
    max: u32,
    window: Duration,
    entries: Mutex<HashMap<String, (u32, Instant)>>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Err(retry_after)` if the key is currently blocked.
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        let now = Instant::now();
        let map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        match map.get(key) {
            Some((count, start))
                if now.duration_since(*start) < self.window && *count >= self.max =>
            {
                Err(self.window - now.duration_since(*start))
            }
            _ => Ok(()),
        }
    }

    /// Record a failed attempt.
    pub fn fail(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_KEYS {
            let window = self.window;
            map.retain(|_, (_, start)| now.duration_since(*start) < window);
        }
        let entry = map.entry(key.to_owned()).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
    }

    pub fn reset(&self, key: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(key);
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
        rl.reset("k");
        assert!(rl.check("k").is_ok());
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
