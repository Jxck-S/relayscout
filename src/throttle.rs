//! Failure counters for rate limiting, bounded in memory.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::state::now;

/// Most keys tracked at once; the oldest are evicted beyond this.
const CAP: usize = 10_000;

pub struct Throttle {
    max: u32,
    window: u64,
    map: Mutex<HashMap<String, (u32, u64)>>,
}

impl Throttle {
    /// Block a key after `max` failures within `window` seconds.
    pub fn new(max: u32, window: u64) -> Self {
        Self {
            max,
            window,
            map: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, (u32, u64)>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn blocked(&self, key: &str) -> bool {
        self.lock()
            .get(key)
            .is_some_and(|(n, since)| *n >= self.max && now().saturating_sub(*since) < self.window)
    }

    pub fn reserve(&self, key: &str) -> bool {
        let t = now();
        let mut m = self.lock();
        if m.len() >= CAP && !m.contains_key(key) {
            m.retain(|_, (_, since)| t.saturating_sub(*since) < self.window);
            if m.len() >= CAP
                && let Some(oldest) = m
                    .iter()
                    .min_by_key(|(_, (_, s))| *s)
                    .map(|(k, _)| k.clone())
            {
                m.remove(&oldest);
            }
        }
        let e = m.entry(key.to_string()).or_insert((0, t));
        if t.saturating_sub(e.1) >= self.window {
            *e = (0, t);
        }
        if e.0 >= self.max {
            return false;
        }
        e.0 += 1;
        true
    }

    pub fn refund(&self, key: &str) {
        if let Some(e) = self.lock().get_mut(key) {
            e.0 = e.0.saturating_sub(1);
        }
    }

    pub fn fail(&self, key: &str) {
        self.reserve(key);
    }

    pub fn clear(&self, key: &str) {
        self.lock().remove(key);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_max_and_stays_bounded() {
        let t = Throttle::new(3, 900);
        for _ in 0..3 {
            assert!(!t.blocked("a"));
            t.fail("a");
        }
        assert!(t.blocked("a"));
        t.clear("a");
        assert!(!t.blocked("a"));
        for i in 0..(CAP + 50) {
            t.fail(&format!("k{i}"));
        }
        assert!(t.len() <= CAP);
    }
}
