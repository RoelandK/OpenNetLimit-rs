use crate::clock::{monotonic_ms, ClockFn};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;

struct BucketState {
    tokens: f64,
    last_refill_ticks: i64,
}

pub struct TokenBucket {
    clock_ms: ClockFn,
    state: Mutex<BucketState>,
    capacity_bytes: i64,
    refill_bytes_per_second: i64,
}

impl std::fmt::Debug for TokenBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBucket")
            .field("capacity_bytes", &self.capacity_bytes)
            .field("refill_bytes_per_second", &self.refill_bytes_per_second)
            .finish()
    }
}

impl TokenBucket {
    pub fn new(bytes_per_second: i64) -> Self {
        Self::with_clock(bytes_per_second, Arc::new(monotonic_ms))
    }

    /// Milliseconds on a monotonic clock; tests pass their own.
    pub fn with_clock(bytes_per_second: i64, clock_ms: ClockFn) -> Self {
        let capacity_bytes = bytes_per_second.max(65536);
        let last_refill_ticks = clock_ms();
        Self {
            clock_ms,
            state: Mutex::new(BucketState {
                tokens: capacity_bytes as f64,
                last_refill_ticks,
            }),
            capacity_bytes,
            refill_bytes_per_second: bytes_per_second,
        }
    }

    pub fn capacity_bytes(&self) -> i64 {
        self.capacity_bytes
    }

    pub fn refill_bytes_per_second(&self) -> i64 {
        self.refill_bytes_per_second
    }

    /// Charges a packet and says how long it must wait so traffic leaves at the refill rate.
    /// The balance can go below zero: that debt is what the packets after it wait behind, so a
    /// burst is spread out instead of every packet waiting for the same single packet's worth
    /// of tokens. A packet that would wait longer than `max_delay` is not charged and returns
    /// None; the caller drops it and TCP slows down.
    pub fn try_reserve(&self, byte_count: i32, max_delay: Duration) -> Option<Duration> {
        let mut state = self.state.lock();
        self.refill(&mut state);
        let balance = state.tokens - byte_count as f64;
        let delay = if balance >= 0.0 {
            Duration::ZERO
        } else if self.refill_bytes_per_second <= 0 {
            Duration::from_secs(86_400)
        } else {
            Duration::from_secs_f64(-balance / self.refill_bytes_per_second as f64)
        };
        if delay > max_delay {
            return None;
        }
        state.tokens = balance;
        Some(delay)
    }

    /// The same bucket at another rate. Any debt carries over scaled to the new rate so the next
    /// packet waits at least as long as packets already queued behind the old bucket, preventing
    /// TCP reordering right after a limit change. Positive balance carries over capped at capacity.
    pub fn with_rate(&self, bytes_per_second: i64) -> TokenBucket {
        let mut state = self.state.lock();
        self.refill(&mut state);
        let bucket = TokenBucket::with_clock(bytes_per_second, self.clock_ms.clone());
        let mut new_state = bucket.state.lock();
        if state.tokens < 0.0 && self.refill_bytes_per_second > 0 {
            new_state.tokens = state.tokens * (bytes_per_second as f64 / self.refill_bytes_per_second as f64);
        } else {
            new_state.tokens = state.tokens.min(bucket.capacity_bytes as f64);
        }
        drop(new_state);
        bucket
    }

    /// Gives back a reservation for a packet another limit dropped after all.
    pub fn refund(&self, byte_count: i32) {
        let mut state = self.state.lock();
        self.refill(&mut state);
        state.tokens = (state.tokens + byte_count as f64).min(self.capacity_bytes as f64);
    }

    pub fn try_consume(&self, byte_count: i32) -> bool {
        let mut state = self.state.lock();
        self.refill(&mut state);
        if state.tokens >= byte_count as f64 {
            state.tokens -= byte_count as f64;
            true
        } else {
            false
        }
    }

    pub fn get_delay(&self, byte_count: i32) -> Duration {
        let mut state = self.state.lock();
        self.refill(&mut state);
        if state.tokens >= byte_count as f64 {
            return Duration::ZERO;
        }
        let deficit = byte_count as f64 - state.tokens;
        if self.refill_bytes_per_second <= 0 {
            return Duration::from_secs(86_400);
        }
        Duration::from_secs_f64(deficit / self.refill_bytes_per_second as f64)
    }

    pub fn available_tokens(&self) -> f64 {
        let mut state = self.state.lock();
        self.refill(&mut state);
        state.tokens
    }

    fn refill(&self, state: &mut BucketState) {
        let now = (self.clock_ms)();
        let elapsed = now - state.last_refill_ticks;
        if elapsed <= 0 {
            return;
        }
        let tokens_to_add = (elapsed as f64 / 1000.0) * self.refill_bytes_per_second as f64;
        state.tokens = (state.tokens + tokens_to_add).min(self.capacity_bytes as f64);
        state.last_refill_ticks = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn fake_clock(start: i64) -> (ClockFn, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(start));
        let clock_now = now.clone();
        (Arc::new(move || clock_now.load(Ordering::SeqCst)), now)
    }

    #[test]
    fn new_bucket_has_full_capacity_and_consumes() {
        let bucket = TokenBucket::new(1000);
        assert_eq!(bucket.capacity_bytes(), 65_536);
        assert!(bucket.try_consume(1000));
        assert_eq!(bucket.get_delay(100), Duration::ZERO);
        assert!(!bucket.try_consume(65_000));
        assert!(bucket.get_delay(65_000) > Duration::ZERO);
    }

    #[test]
    fn capacity_is_at_least_64kb() {
        assert_eq!(TokenBucket::new(1024).capacity_bytes(), 65_536);
        assert_eq!(TokenBucket::new(1_000_000).capacity_bytes(), 1_000_000);
    }

    #[test]
    fn refills_after_wait() {
        let (clock, now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(100_000, clock);
        // Drain the 100 KB capacity.
        assert!(bucket.try_reserve(100_000, Duration::from_secs(1)).is_some());
        assert!(bucket.available_tokens().abs() < 0.001);
        now.store(500, Ordering::SeqCst);
        assert!((bucket.available_tokens() - 50_000.0).abs() < 0.001);
    }

    #[test]
    fn delayed_packets_are_charged_so_a_burst_leaves_at_the_limit() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(100_000, clock); // capacity = rate = 100 KB
        let d1 = bucket.try_reserve(80_000, Duration::from_secs(2)).unwrap();
        assert_eq!(d1, Duration::ZERO);
        let d2 = bucket.try_reserve(40_000, Duration::from_secs(2)).unwrap();
        // 20 KB of debt at 100 KB/s = 0.2 s.
        assert!((d2.as_secs_f64() - 0.2).abs() < 0.001);
        let d3 = bucket.try_reserve(20_000, Duration::from_secs(2)).unwrap();
        // 40 KB of debt = 0.4 s.
        assert!((d3.as_secs_f64() - 0.4).abs() < 0.001);
    }

    #[test]
    fn packet_that_would_wait_too_long_is_not_charged() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(10_000, clock); // capacity 65_536
        assert!(bucket.try_reserve(65_536, Duration::from_secs(10)).is_some());
        let before = bucket.available_tokens();
        assert!(bucket.try_reserve(5_000, Duration::from_millis(100)).is_none());
        assert_eq!(bucket.available_tokens(), before);
    }

    #[test]
    fn with_rate_carries_debt_scaled() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(100_000, clock);
        assert!(bucket.try_reserve(100_000, Duration::from_secs(2)).is_some());
        assert!(bucket.try_reserve(20_000, Duration::from_secs(2)).is_some()); // 20 KB debt
        let slower = bucket.with_rate(50_000);
        // 20 KB of debt scaled to the new rate is 10 KB at 50 KB/s: still 0.2 s.
        let delay = slower.try_reserve(1, Duration::from_secs(2)).unwrap();
        assert!((delay.as_secs_f64() - 0.20002).abs() < 0.002);
    }

    #[test]
    fn refund_never_fills_past_capacity() {
        let bucket = TokenBucket::new(100_000);
        assert!(bucket.try_reserve(100_000, Duration::from_secs(1)).is_some());
        bucket.refund(500_000);
        assert!((bucket.available_tokens() - 100_000.0).abs() < 0.001);
    }
}
