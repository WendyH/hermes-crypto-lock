//! Fixed-window rate limiting per client, peer IP and lease.
//!
//! Buckets are pruned by the one-second sweeper, so an attacker cannot grow the
//! map without bound by rotating source addresses.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use dashmap::DashMap;

use hcl_config::LimitsConfig;

const WINDOW: Duration = Duration::from_secs(60);

struct Bucket {
    started: Instant,
    count: u32,
}

pub struct RateLimiter {
    limit: u32,
    buckets: DashMap<String, Mutex<Bucket>>,
}

impl RateLimiter {
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            buckets: DashMap::new(),
        }
    }

    /// `Err(retry_after_seconds)` when the window is exhausted.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let entry = self.buckets.entry(key.to_string()).or_insert_with(|| {
            Mutex::new(Bucket {
                started: now,
                count: 0,
            })
        });
        let mut bucket = match entry.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let elapsed = now.saturating_duration_since(bucket.started);
        if elapsed >= WINDOW {
            bucket.started = now;
            bucket.count = 0;
        }
        if bucket.count >= self.limit {
            let remaining = WINDOW.saturating_sub(elapsed).as_secs().max(1);
            return Err(remaining);
        }
        bucket.count += 1;
        Ok(())
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        self.buckets.retain(|_, bucket| {
            let bucket: &Mutex<Bucket> = bucket;
            let started = match bucket.lock() {
                Ok(guard) => guard.started,
                Err(poisoned) => poisoned.into_inner().started,
            };
            now.saturating_duration_since(started) < WINDOW * 2
        });
    }
}

pub struct Limiters {
    pub init_per_client: RateLimiter,
    pub init_per_ip: RateLimiter,
    pub status_per_client: RateLimiter,
    pub proxy_per_lease: RateLimiter,
    pub enroll_per_ip: RateLimiter,
}

impl Limiters {
    pub fn new(config: &LimitsConfig) -> Self {
        Self {
            init_per_client: RateLimiter::new(config.init_per_minute_per_client),
            init_per_ip: RateLimiter::new(config.init_per_minute_per_ip),
            status_per_client: RateLimiter::new(config.status_per_minute_per_client),
            proxy_per_lease: RateLimiter::new(config.proxy_per_minute_per_lease),
            enroll_per_ip: RateLimiter::new(config.init_per_minute_per_ip),
        }
    }

    pub fn sweep(&self) {
        self.init_per_client.sweep();
        self.init_per_ip.sweep();
        self.status_per_client.sweep();
        self.proxy_per_lease.sweep();
        self.enroll_per_ip.sweep();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_the_limit_then_reports_retry() {
        let limiter = RateLimiter::new(2);
        assert!(limiter.check("a").is_ok());
        assert!(limiter.check("a").is_ok());
        assert!(limiter.check("a").is_err());
        assert!(limiter.check("b").is_ok());
    }
}
