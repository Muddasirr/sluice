//! A lock-free rate limiter using the Generic Cell Rate Algorithm (GCRA).
//!
//! GCRA is a token bucket stored as one number per key: the *theoretical
//! arrival time* (TAT), the moment the key's bucket would be full again.
//! A request at time `now` is allowed when the TAT is no further ahead of
//! `now` than the burst allowance, and moves the TAT forward by one emission
//! interval (`1 / rate`).
//!
//! Each key holds a single `AtomicU64` updated with a compare-and-swap loop,
//! so concurrent requests for one tenant never take a lock. The map of keys
//! is a sharded `DashMap`: tenants on different shards never contend.

use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A source of monotonic time in nanoseconds.
pub trait Clock: Send + Sync + 'static {
    fn now_ns(&self) -> u64;
}

/// Real time, measured from when the clock was created.
#[derive(Debug)]
pub struct MonotonicClock {
    start: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Clock for MonotonicClock {
    fn now_ns(&self) -> u64 {
        // Start at 1s so that a stored TAT of 0 always means "never used".
        1_000_000_000 + self.start.elapsed().as_nanos() as u64
    }
}

/// A clock that only moves when told to, for tests.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    pub fn advance(&self, by: Duration) {
        self.0.fetch_add(by.as_nanos() as u64, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// How fast a key may send requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    emission_ns: u64,
    tolerance_ns: u64,
    burst: u32,
}

impl Quota {
    /// `rate_per_sec` sustained, with up to `burst` requests at once.
    pub fn new(rate_per_sec: f64, burst: u32) -> Quota {
        assert!(
            rate_per_sec > 0.0 && rate_per_sec.is_finite(),
            "rate must be positive"
        );
        assert!(burst >= 1, "burst must be at least 1");
        let emission_ns = ((1e9 / rate_per_sec).round() as u64).max(1);
        Quota {
            emission_ns,
            tolerance_ns: emission_ns.saturating_mul(u64::from(burst) - 1),
            burst,
        }
    }

    pub fn burst(&self) -> u32 {
        self.burst
    }
}

/// The answer for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Allowed; `remaining` more requests would be allowed right now.
    Allowed { remaining: u32 },
    /// Refused; a request after `retry_after` will be allowed.
    Limited { retry_after: Duration },
}

/// Per-key GCRA state.
pub struct Limiter<C: Clock = MonotonicClock> {
    cells: DashMap<Box<str>, AtomicU64>,
    clock: C,
}

impl Default for Limiter<MonotonicClock> {
    fn default() -> Self {
        Self::with_clock(MonotonicClock::default())
    }
}

impl<C: Clock> Limiter<C> {
    pub fn with_clock(clock: C) -> Self {
        Self {
            cells: DashMap::new(),
            clock,
        }
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Spends one request from `key`'s allowance.
    pub fn check(&self, key: &str, quota: Quota) -> Decision {
        let now = self.clock.now_ns();
        // Fast path: a read lock on one shard, shared with other readers.
        if let Some(cell) = self.cells.get(key) {
            return gcra(&cell, now, quota);
        }
        let cell = self
            .cells
            .entry(key.into())
            .or_insert_with(|| AtomicU64::new(0));
        gcra(&cell, now, quota)
    }

    /// Drops keys whose bucket is full again. This is exact, not an
    /// approximation: a key with TAT <= now behaves the same as a new key.
    pub fn evict_idle(&self) -> usize {
        let now = self.clock.now_ns();
        let before = self.cells.len();
        self.cells
            .retain(|_, tat| tat.load(Ordering::Acquire) > now);
        before - self.cells.len()
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }
}

fn gcra(cell: &AtomicU64, now: u64, q: Quota) -> Decision {
    let mut old = cell.load(Ordering::Acquire);
    loop {
        let tat = old.max(now);
        // How far ahead of its sustained rate this key is running.
        let ahead = tat - now;
        if ahead > q.tolerance_ns {
            return Decision::Limited {
                retry_after: Duration::from_nanos(ahead - q.tolerance_ns),
            };
        }
        match cell.compare_exchange_weak(
            old,
            tat + q.emission_ns,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                let remaining = (q.tolerance_ns - ahead) / q.emission_ns;
                return Decision::Allowed {
                    remaining: remaining as u32,
                };
            }
            // Another request for this key won the race; retry with its value.
            Err(actual) => old = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;

    fn limiter() -> Limiter<ManualClock> {
        let l = Limiter::with_clock(ManualClock::default());
        l.clock().advance(Duration::from_secs(1));
        l
    }

    #[test]
    fn allows_burst_then_limits() {
        let l = limiter();
        let q = Quota::new(2.0, 3);
        assert_eq!(l.check("a", q), Decision::Allowed { remaining: 2 });
        assert_eq!(l.check("a", q), Decision::Allowed { remaining: 1 });
        assert_eq!(l.check("a", q), Decision::Allowed { remaining: 0 });
        assert_eq!(
            l.check("a", q),
            Decision::Limited {
                retry_after: Duration::from_millis(500)
            }
        );
    }

    #[test]
    fn refills_at_the_sustained_rate() {
        let l = limiter();
        let q = Quota::new(2.0, 3);
        for _ in 0..3 {
            l.check("a", q);
        }
        l.clock().advance(Duration::from_millis(499));
        assert!(matches!(l.check("a", q), Decision::Limited { .. }));
        l.clock().advance(Duration::from_millis(1));
        assert_eq!(l.check("a", q), Decision::Allowed { remaining: 0 });

        // A long pause refills to the burst, never beyond it.
        l.clock().advance(Duration::from_secs(3600));
        for expected in [2, 1, 0] {
            assert_eq!(
                l.check("a", q),
                Decision::Allowed {
                    remaining: expected
                }
            );
        }
        assert!(matches!(l.check("a", q), Decision::Limited { .. }));
    }

    #[test]
    fn keys_are_independent() {
        let l = limiter();
        let q = Quota::new(1.0, 1);
        assert!(matches!(l.check("a", q), Decision::Allowed { .. }));
        assert!(matches!(l.check("a", q), Decision::Limited { .. }));
        assert!(matches!(l.check("b", q), Decision::Allowed { .. }));
    }

    #[test]
    fn burst_of_one_spaces_requests_evenly() {
        let l = limiter();
        let q = Quota::new(10.0, 1);
        assert!(matches!(
            l.check("a", q),
            Decision::Allowed { remaining: 0 }
        ));
        assert_eq!(
            l.check("a", q),
            Decision::Limited {
                retry_after: Duration::from_millis(100)
            }
        );
        l.clock().advance(Duration::from_millis(100));
        assert!(matches!(l.check("a", q), Decision::Allowed { .. }));
    }

    #[test]
    fn evicting_full_buckets_changes_nothing() {
        let l = limiter();
        let q = Quota::new(1.0, 2);
        l.check("idle", q);
        l.check("busy", q);
        l.clock().advance(Duration::from_secs(5));
        l.check("busy", q);
        l.check("busy", q);
        assert_eq!(l.evict_idle(), 1);
        assert_eq!(l.len(), 1);
        // "idle" starts over with a full bucket, exactly as if it had stayed.
        assert_eq!(l.check("idle", q), Decision::Allowed { remaining: 1 });
    }

    #[test]
    fn concurrent_callers_never_exceed_the_burst() {
        let l = Arc::new(limiter()); // the clock is frozen, so nothing refills
        let q = Quota::new(100.0, 500);
        let allowed = Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (l, allowed) = (l.clone(), allowed.clone());
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        if let Decision::Allowed { .. } = l.check("hot", q) {
                            allowed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(allowed.load(Ordering::Relaxed), 500);
    }
}
