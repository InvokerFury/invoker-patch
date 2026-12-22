//! Replay protection for agent requests: a timestamp within an allowed skew
//! plus a per-agent nonce that may only be used once inside that window.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Maximum accepted clock difference between agent and server.
pub const MAX_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    #[error("missing or malformed timestamp")]
    BadTimestamp,
    #[error("request timestamp outside the allowed clock skew")]
    Stale,
    #[error("missing or malformed nonce")]
    BadNonce,
    #[error("nonce already used")]
    Replayed,
}

pub fn check_timestamp(ts: Option<&str>, now: i64) -> Result<i64, ReplayError> {
    let ts: i64 = ts
        .and_then(|t| t.parse().ok())
        .ok_or(ReplayError::BadTimestamp)?;
    if (ts - now).abs() > MAX_SKEW_SECS {
        return Err(ReplayError::Stale);
    }
    Ok(ts)
}

pub fn check_nonce_format(nonce: Option<&str>) -> Result<&str, ReplayError> {
    match nonce {
        Some(n) if n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(n),
        _ => Err(ReplayError::BadNonce),
    }
}

/// Bounded in-memory cache of recently seen (agent, nonce) pairs.
/// Entries older than twice the skew window are evicted; a nonce outside
/// that window would already fail the timestamp check.
pub struct NonceCache {
    capacity: usize,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    seen: HashMap<String, i64>,
    order: VecDeque<(i64, String)>,
}

impl NonceCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Record a nonce; returns `Err(Replayed)` if it was seen recently.
    pub fn check_and_insert(&self, agent: &str, nonce: &str, now: i64) -> Result<(), ReplayError> {
        let key = format!("{agent}/{nonce}");
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let horizon = now - 2 * MAX_SKEW_SECS;
        while let Some((t, _)) = g.order.front() {
            if *t >= horizon && g.order.len() < self.capacity {
                break;
            }
            if let Some((_, k)) = g.order.pop_front() {
                g.seen.remove(&k);
            }
        }
        if g.seen.contains_key(&key) {
            return Err(ReplayError::Replayed);
        }
        g.seen.insert(key.clone(), now);
        g.order.push_back((now, key));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_window() {
        assert_eq!(check_timestamp(Some("1000"), 1000), Ok(1000));
        assert_eq!(
            check_timestamp(Some("1000"), 1000 + MAX_SKEW_SECS + 1),
            Err(ReplayError::Stale)
        );
        assert_eq!(
            check_timestamp(Some("abc"), 1000),
            Err(ReplayError::BadTimestamp)
        );
        assert_eq!(check_timestamp(None, 1000), Err(ReplayError::BadTimestamp));
    }

    #[test]
    fn nonce_reuse_is_rejected() {
        let c = NonceCache::new(100);
        let n = "0123456789abcdef0123456789abcdef";
        assert!(check_nonce_format(Some(n)).is_ok());
        assert!(check_nonce_format(Some("short")).is_err());
        assert_eq!(c.check_and_insert("a1", n, 1000), Ok(()));
        assert_eq!(
            c.check_and_insert("a1", n, 1001),
            Err(ReplayError::Replayed)
        );
        // Same nonce from another agent is independent.
        assert_eq!(c.check_and_insert("a2", n, 1001), Ok(()));
        // After the window it is evicted (and would fail the timestamp check anyway).
        assert_eq!(
            c.check_and_insert("a1", n, 1000 + 3 * MAX_SKEW_SECS),
            Ok(())
        );
    }

    #[test]
    fn capacity_is_bounded() {
        let c = NonceCache::new(3);
        for i in 0..10 {
            c.check_and_insert("a", &format!("{i:032x}"), 1000)
                .expect("insert");
        }
        let g = c.inner.lock().expect("lock");
        assert!(g.seen.len() <= 3);
    }
}
