//! In-memory fixed-window limiter for login attempts.
//!
//! Keys combine the normalised username and client IP so that one attacker
//! cannot lock out a user from other addresses, and a second key per IP caps
//! password spraying across usernames. State is per process; with several API
//! replicas the effective limit is multiplied by the replica count.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
    fn window_expires() {
        let rl = RateLimiter::new(1, Duration::from_millis(20));
        rl.fail("k");
        assert!(rl.check("k").is_err());
        std::thread::sleep(Duration::from_millis(30));
        assert!(rl.check("k").is_ok());
    }
}
