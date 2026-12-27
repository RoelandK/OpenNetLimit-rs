use crate::clock::{monotonic_ms, ClockFn};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;

/// The least a bucket holds, two full Ethernet frames, so a slow limit still passes whole packets.
pub const MIN_BURST_BYTES: i64 = 2 * 1514;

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
        // What goes out at once after a pause: 50 ms of the limit. A whole second's worth let the
        // sender speed up to the full line first, and then lose packets once the limit took hold.
        let capacity_bytes = (bytes_per_second / 20).max(MIN_BURST_BYTES);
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
    ///
    /// Uploads come in pieces of up to 64 KB, more than a slow limit's bucket ever holds. One
    /// that big goes once the bucket is full, and the packets after it wait for the rest.
    pub fn try_reserve(&self, byte_count: i32, max_delay: Duration) -> Option<Duration> {
        let mut state = self.state.lock();
        self.refill(&mut state);
        let delay = self.wait_for(&state, byte_count);
        if delay > max_delay {
            return None;
        }
        state.tokens -= byte_count as f64;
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
            new_state.tokens =
                state.tokens * (bytes_per_second as f64 / self.refill_bytes_per_second as f64);
        } else {
            new_state.tokens = state.tokens.min(bucket.capacity_bytes as f64);
        }
        drop(new_state);
        bucket
    }

    /// Leaves this bucket as short as the other one is, in time, when that's the shorter. A
    /// process that joins a shared limit brings along what it still had to wait for.
    pub fn wait_like(&self, other: &TokenBucket) {
        if other.refill_bytes_per_second <= 0 {
            return;
        }
        let seconds = other.available_tokens() / other.refill_bytes_per_second as f64;
        let mut state = self.state.lock();
        self.refill(&mut state);
        state.tokens = state.tokens.min(seconds * self.refill_bytes_per_second as f64);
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
        if self.wait_for(&state, byte_count) > Duration::ZERO {
            return false;
        }
        state.tokens -= byte_count as f64;
        true
    }

    pub fn get_delay(&self, byte_count: i32) -> Duration {
        let mut state = self.state.lock();
        self.refill(&mut state);
        self.wait_for(&state, byte_count)
    }

    pub fn available_tokens(&self) -> f64 {
        let mut state = self.state.lock();
        self.refill(&mut state);
        state.tokens
    }

    fn wait_for(&self, state: &BucketState, byte_count: i32) -> Duration {
        let wanted = (byte_count as i64).min(self.capacity_bytes) as f64;
        let missing = wanted - state.tokens;
        if missing <= 0.0 {
            return Duration::ZERO;
        }
        if self.refill_bytes_per_second <= 0 {
            return Duration::from_secs(86_400);
        }
        Duration::from_secs_f64(missing / self.refill_bytes_per_second as f64)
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
    fn new_bucket_holds_fifty_ms_capped_by_minimum_burst() {
        assert_eq!(TokenBucket::new(1000).capacity_bytes(), MIN_BURST_BYTES);
        assert_eq!(TokenBucket::new(1024).capacity_bytes(), MIN_BURST_BYTES);
        assert_eq!(TokenBucket::new(1_000_000).capacity_bytes(), 50_000);
        let bucket = TokenBucket::new(1000);
        assert!(bucket.try_consume(1000));
        assert_eq!(bucket.get_delay(100), Duration::ZERO);
        assert!(!bucket.try_consume(65_000));
        assert!(bucket.get_delay(65_000) > Duration::ZERO);
    }

    #[test]
    fn refills_after_wait() {
        let (clock, now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(100_000, clock); // capacity = 5000
        assert!(bucket.try_reserve(5_000, Duration::from_secs(1)).is_some());
        assert!(bucket.available_tokens().abs() < 0.001);
        now.store(25, Ordering::SeqCst);
        assert!((bucket.available_tokens() - 2_500.0).abs() < 0.001);
    }

    #[test]
    fn delayed_packets_are_charged_so_a_burst_leaves_at_the_limit() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(100_000, clock); // capacity = 5000
        let d1 = bucket.try_reserve(5_000, Duration::from_secs(2)).unwrap();
        assert_eq!(d1, Duration::ZERO);
        let d2 = bucket.try_reserve(2_500, Duration::from_secs(2)).unwrap();
        // 2.5 KB of debt at 100 KB/s = 0.025 s.
        assert!((d2.as_secs_f64() - 0.025).abs() < 0.001);
        let d3 = bucket.try_reserve(2_500, Duration::from_secs(2)).unwrap();
        // 5 KB of debt = 0.05 s.
        assert!((d3.as_secs_f64() - 0.05).abs() < 0.001);
    }

    #[test]
    fn packet_that_would_wait_too_long_is_not_charged() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(10_000, clock); // capacity 3028
        assert!(bucket.try_reserve(3_028, Duration::from_secs(10)).is_some());
        let before = bucket.available_tokens();
        assert!(bucket.try_reserve(1_000, Duration::from_millis(90)).is_none());
        assert_eq!(bucket.available_tokens(), before);
    }

    #[test]
    fn upload_larger_than_bucket_goes_when_full_then_debt_waits() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(10_000, clock); // capacity 3028
        let d = bucket.try_reserve(64_000, Duration::from_millis(400)).unwrap();
        assert_eq!(d, Duration::ZERO);
        let next = bucket.try_reserve(100, Duration::from_secs(10)).unwrap();
        assert!(next > Duration::from_secs(6));
    }

    #[test]
    fn with_rate_carries_debt_scaled() {
        let (clock, _now) = fake_clock(0);
        let bucket = TokenBucket::with_clock(100_000, clock); // capacity 5000
        assert!(bucket.try_reserve(5_000, Duration::from_secs(2)).is_some());
        assert!(bucket.try_reserve(2_000, Duration::from_secs(2)).is_some()); // 2 KB debt
        let slower = bucket.with_rate(50_000);
        // 2 KB of debt scaled to the new rate is 1 KB at 50 KB/s: still 0.02 s.
        let delay = slower.try_reserve(1, Duration::from_secs(2)).unwrap();
        assert!((delay.as_secs_f64() - 0.02002).abs() < 0.002);
    }

    #[test]
    fn wait_like_takes_the_shorter_time_balance() {
        let (clock, _now) = fake_clock(0);
        let ahead = TokenBucket::with_clock(100_000, clock.clone());
        assert!(ahead.try_reserve(5_000, Duration::from_secs(1)).is_some());
        assert!(ahead.try_reserve(2_000, Duration::from_secs(1)).is_some()); // 20 ms behind
        let behind = TokenBucket::with_clock(50_000, clock); // capacity 3028, full ~60 ms? full at 50K = full
        // Joining waits at least what the shared bucket waits: its balance becomes no more than
        // the other's balance in time.
        behind.wait_like(&ahead);
        let delay = behind.try_reserve(1, Duration::from_secs(1)).unwrap();
        assert!(delay >= Duration::from_millis(19), "delay {:?}", delay);
    }

    #[test]
    fn refund_never_fills_past_capacity() {
        let bucket = TokenBucket::new(1_000_000);
        assert_eq!(bucket.capacity_bytes(), 50_000);
        assert!(bucket.try_consume(50_000));
        bucket.refund(500_000);
        assert!((bucket.available_tokens() - 50_000.0).abs() < 0.001);
    }
}
