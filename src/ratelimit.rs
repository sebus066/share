//! In-memory limit on failed password attempts (sign-in and share unlock).
//!
//! Each key (an IP address, a username, a share) may fail `max_failures` times
//! per window; after that it is refused until the window ends, without running
//! the slow password check. Counters live in memory and reset on restart.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

pub struct Rule {
    pub max_failures: u32,
    pub window: Duration,
}

const FIFTEEN_MIN: Duration = Duration::from_secs(15 * 60);

/// Sign-in failures from one address.
pub const LOGIN_PER_IP: Rule = Rule { max_failures: 10, window: FIFTEEN_MIN };
/// Sign-in failures on one account, whatever the address (slows spread-out guessing).
pub const LOGIN_PER_USER: Rule = Rule { max_failures: 20, window: FIFTEEN_MIN };
/// Wrong share passwords from one address, per share.
pub const UNLOCK_PER_IP: Rule = Rule { max_failures: 10, window: FIFTEEN_MIN };
/// Wrong passwords on one share, whatever the address.
pub const UNLOCK_PER_SHARE: Rule = Rule { max_failures: 50, window: FIFTEEN_MIN };

struct Entry {
    failures: u32,
    started: Instant,
    window: Duration,
}

#[derive(Default)]
pub struct RateLimiter {
    entries: Mutex<HashMap<String, Entry>>,
}

impl RateLimiter {
    /// `Err(seconds)` while `key` is blocked: how long until it may try again.
    pub fn check(&self, key: &str, rule: &Rule) -> Result<(), u64> {
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(key) {
            Some(e) if e.failures >= rule.max_failures && e.started.elapsed() < rule.window => {
                Err((rule.window - e.started.elapsed()).as_secs().max(1))
            }
            _ => Ok(()),
        }
    }

    pub fn record_failure(&self, key: &str, rule: &Rule) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(key.to_string()).or_insert(Entry {
            failures: 0,
            started: Instant::now(),
            window: rule.window,
        });
        if e.started.elapsed() >= rule.window {
            e.failures = 0;
            e.started = Instant::now();
        }
        e.failures += 1;
    }

    pub fn reset(&self, key: &str) {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }

    /// Forgets finished windows so the map does not grow forever.
    pub fn prune(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, e| e.started.elapsed() < e.window);
    }
}

/// "Trop de tentatives…" message with the wait rounded up to minutes.
pub fn blocked_message(retry_secs: u64) -> String {
    let minutes = retry_secs.div_ceil(60).max(1);
    format!(
        "Trop de tentatives. Réessayez dans {minutes} minute{}.",
        if minutes > 1 { "s" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: Rule = Rule { max_failures: 3, window: Duration::from_secs(60) };

    #[test]
    fn blocks_after_max_failures() {
        let rl = RateLimiter::default();
        for _ in 0..3 {
            assert!(rl.check("ip", &RULE).is_ok());
            rl.record_failure("ip", &RULE);
        }
        let wait = rl.check("ip", &RULE).unwrap_err();
        assert!((1..=60).contains(&wait));
        // Other keys are not affected.
        assert!(rl.check("other", &RULE).is_ok());
    }

    #[test]
    fn reset_clears_failures() {
        let rl = RateLimiter::default();
        for _ in 0..3 {
            rl.record_failure("ip", &RULE);
        }
        rl.reset("ip");
        assert!(rl.check("ip", &RULE).is_ok());
    }

    #[test]
    fn window_expiry_unblocks() {
        let short = Rule { max_failures: 1, window: Duration::from_millis(30) };
        let rl = RateLimiter::default();
        rl.record_failure("ip", &short);
        assert!(rl.check("ip", &short).is_err());
        std::thread::sleep(Duration::from_millis(40));
        assert!(rl.check("ip", &short).is_ok());
        rl.prune();
        assert!(rl.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn message_rounds_up_to_minutes() {
        assert_eq!(blocked_message(30), "Trop de tentatives. Réessayez dans 1 minute.");
        assert_eq!(blocked_message(61), "Trop de tentatives. Réessayez dans 2 minutes.");
    }
}
