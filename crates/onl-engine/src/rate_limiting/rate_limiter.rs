use super::fair_share::{FairShare, WeightFn};
use super::token_bucket::TokenBucket;
use crate::clock::{monotonic_ms, ClockFn};
use onl_core::models::{weight_of as priority_weight, TrafficPriority, WholePcLimit};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

struct ProcessBuckets {
    download: Option<Arc<TokenBucket>>,
    upload: Option<Arc<TokenBucket>>,
    blocked: bool,
    priority: TrafficPriority,
}

impl ProcessBuckets {
    fn none(priority: TrafficPriority) -> Self {
        Self {
            download: None,
            upload: None,
            blocked: false,
            priority,
        }
    }

    fn block_all(priority: TrafficPriority) -> Self {
        Self {
            download: None,
            upload: None,
            blocked: true,
            priority,
        }
    }

    fn has(&self, download: i64, upload: i64) -> bool {
        !self.blocked
            && self.download.as_ref().map_or(0, |b| b.refill_bytes_per_second()) == download
            && self.upload.as_ref().map_or(0, |b| b.refill_bytes_per_second()) == upload
    }

    fn has_rate(&self) -> bool {
        self.download.is_some() || self.upload.is_some()
    }
}

struct MachineBuckets {
    limit: WholePcLimit,
    download: Option<Arc<TokenBucket>>,
    upload: Option<Arc<TokenBucket>>,
    download_shares: Option<FairShare>,
    upload_shares: Option<FairShare>,
}

struct Inner {
    buckets: Mutex<HashMap<u32, ProcessBuckets>>,
    machine: RwLock<Option<Arc<MachineBuckets>>>,
    clock_ms: ClockFn,
}

/// Per-process token-bucket rate limiter with an optional whole-PC limit shared between apps
/// by priority.
#[derive(Clone)]
pub struct ProcessRateLimiter {
    inner: Arc<Inner>,
}

impl Default for ProcessRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessRateLimiter {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(monotonic_ms))
    }

    /// Milliseconds on a monotonic clock; tests pass their own.
    pub fn with_clock(clock_ms: ClockFn) -> Self {
        Self {
            inner: Arc::new(Inner {
                buckets: Mutex::new(HashMap::new()),
                machine: RwLock::new(None),
                clock_ms,
            }),
        }
    }

    pub fn pc_limit(&self) -> Option<WholePcLimit> {
        self.inner.machine.read().as_ref().map(|m| m.limit)
    }

    pub fn set_pc_limit(&self, limit: Option<WholePcLimit>) {
        let limit = limit.filter(|l| !l.is_off());
        let Some(limit) = limit else {
            *self.inner.machine.write() = None;
            return;
        };
        // A direction whose rate didn't change keeps its bucket, and with it the debt that
        // queued packets wait behind, so changing the other direction lets no burst out.
        let current = self.inner.machine.read().clone();
        let clock = self.inner.clock_ms.clone();
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let weight_of: WeightFn = Arc::new(move |pid| {
            weak.upgrade()
                .map(|inner| priority_weight(inner.priority_of(pid)))
                .unwrap_or(4)
        });
        let machine = MachineBuckets {
            limit,
            download: keep_bucket(
                current.as_ref().and_then(|m| m.download.as_ref()),
                limit.download_bytes_per_second,
                &clock,
            ),
            upload: keep_bucket(
                current.as_ref().and_then(|m| m.upload.as_ref()),
                limit.upload_bytes_per_second,
                &clock,
            ),
            download_shares: keep_shares(
                current.as_ref().and_then(|m| m.download_shares.as_ref()),
                limit.download_bytes_per_second,
                &clock,
                &weight_of,
            ),
            upload_shares: keep_shares(
                current.as_ref().and_then(|m| m.upload_shares.as_ref()),
                limit.upload_bytes_per_second,
                &clock,
                &weight_of,
            ),
        };
        *self.inner.machine.write() = Some(Arc::new(machine));
    }

    pub fn try_consume(&self, process_id: u32, byte_count: i32, is_upload: bool) -> bool {
        let bucket = {
            let buckets = self.inner.buckets.lock();
            let Some(buckets) = buckets.get(&process_id) else {
                return true;
            };
            if buckets.blocked {
                return false;
            }
            if is_upload {
                buckets.upload.clone()
            } else {
                buckets.download.clone()
            }
        };
        bucket.map_or(true, |b| b.try_consume(byte_count))
    }

    pub fn get_delay(&self, process_id: u32, byte_count: i32, is_upload: bool) -> Duration {
        let bucket = {
            let buckets = self.inner.buckets.lock();
            let Some(buckets) = buckets.get(&process_id) else {
                return Duration::ZERO;
            };
            if is_upload {
                buckets.upload.clone()
            } else {
                buckets.download.clone()
            }
        };
        bucket.map_or(Duration::ZERO, |b| b.get_delay(byte_count))
    }

    /// Charges a packet to the process's limit and gives how long it has to wait before it goes
    /// out. None means it would wait longer than `max_delay`: it was not charged and should be
    /// dropped. A process without a limit always gets Some(zero), a blocked one always None.
    pub fn try_reserve(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        self.try_reserve_with_pc(process_id, byte_count, is_upload, false, max_delay)
    }

    /// Like `try_reserve`, and with `whole_pc` also charges the whole-PC limit. The packet waits
    /// for whichever limit needs longer. When either would make it wait past `max_delay`, neither
    /// is charged.
    pub fn try_reserve_with_pc(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        whole_pc: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        let mut delay = Duration::ZERO;
        let app = {
            let buckets = self.inner.buckets.lock();
            match buckets.get(&process_id) {
                Some(buckets) => {
                    if buckets.blocked {
                        return None;
                    }
                    if is_upload {
                        buckets.upload.clone()
                    } else {
                        buckets.download.clone()
                    }
                }
                None => None,
            }
        };

        if let Some(app) = &app {
            delay = app.try_reserve(byte_count, max_delay)?;
        }
        if !whole_pc {
            return Some(delay);
        }
        let Some(shared_delay) = self.try_reserve_shared(process_id, byte_count, is_upload, max_delay) else {
            // Dropped after all, so the app's limit gets its share back.
            if let Some(app) = &app {
                app.refund(byte_count);
            }
            return None;
        };
        // It leaves once every limit has room for it.
        Some(delay.max(shared_delay))
    }

    /// Charges only the whole-PC limit, for traffic no app limit applies to. `process_id` 0
    /// stands for traffic that belongs to no managed app.
    pub fn try_reserve_whole_pc(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        self.try_reserve_shared(process_id, byte_count, is_upload, max_delay)
    }

    /// Charges the app's share of the whole-PC limit, then the limit itself, which still caps
    /// the total while shares are being worked out again. None leaves both uncharged.
    fn try_reserve_shared(
        &self,
        process_id: u32,
        byte_count: i32,
        is_upload: bool,
        max_delay: Duration,
    ) -> Option<Duration> {
        let Some(machine) = self.inner.machine.read().clone() else {
            return Some(Duration::ZERO);
        };
        let (shared, shares) = if is_upload {
            (&machine.upload, &machine.upload_shares)
        } else {
            (&machine.download, &machine.download_shares)
        };
        let Some(shared) = shared else {
            return Some(Duration::ZERO);
        };
        let share_delay = match shares {
            Some(shares) => shares.try_reserve(process_id, byte_count, max_delay)?,
            None => Duration::ZERO,
        };
        let Some(delay) = shared.try_reserve(byte_count, max_delay) else {
            if let Some(shares) = shares {
                shares.refund(process_id, byte_count);
            }
            return None;
        };
        Some(delay.max(share_delay))
    }

    /// How the process shares the whole-PC limit. It lasts until `remove_limit`, and a block or
    /// a change of rates keeps it.
    pub fn set_priority(&self, process_id: u32, priority: TrafficPriority) {
        let mut buckets = self.inner.buckets.lock();
        match buckets.get_mut(&process_id) {
            Some(current) => current.priority = priority,
            None => {
                buckets.insert(process_id, ProcessBuckets::none(priority));
            }
        }
    }

    pub fn priority_of(&self, process_id: u32) -> TrafficPriority {
        self.inner
            .buckets
            .lock()
            .get(&process_id)
            .map(|b| b.priority)
            .unwrap_or(TrafficPriority::Normal)
    }

    /// The rates a process is limited to, 0 for a direction without a limit. None when the
    /// process has no entry (no limit, block or priority).
    pub fn try_get_limit(&self, process_id: u32) -> Option<(i64, i64)> {
        let buckets = self.inner.buckets.lock();
        let buckets = buckets.get(&process_id)?;
        Some((
            buckets.download.as_ref().map_or(0, |b| b.refill_bytes_per_second()),
            buckets.upload.as_ref().map_or(0, |b| b.refill_bytes_per_second()),
        ))
    }

    pub fn set_limit(&self, process_id: u32, download_bytes_per_second: i64, upload_bytes_per_second: i64) {
        let download = download_bytes_per_second.max(0);
        let upload = upload_bytes_per_second.max(0);
        let clock = &self.inner.clock_ms;
        let mut buckets = self.inner.buckets.lock();
        match buckets.get(&process_id) {
            Some(current) if current.has(download, upload) => {}
            Some(current) => {
                let priority = current.priority;
                let new_download = keep_bucket(current.download.as_ref(), download, clock);
                let new_upload = keep_bucket(current.upload.as_ref(), upload, clock);
                buckets.insert(
                    process_id,
                    ProcessBuckets {
                        download: new_download,
                        upload: new_upload,
                        blocked: false,
                        priority,
                    },
                );
            }
            None => {
                buckets.insert(
                    process_id,
                    ProcessBuckets {
                        download: (download > 0).then(|| Arc::new(TokenBucket::with_clock(download, clock.clone()))),
                        upload: (upload > 0).then(|| Arc::new(TokenBucket::with_clock(upload, clock.clone()))),
                        blocked: false,
                        priority: TrafficPriority::Normal,
                    },
                );
            }
        }
    }

    pub fn block(&self, process_id: u32) {
        let mut buckets = self.inner.buckets.lock();
        let priority = buckets
            .get(&process_id)
            .map(|b| b.priority)
            .unwrap_or(TrafficPriority::Normal);
        buckets.insert(process_id, ProcessBuckets::block_all(priority));
    }

    pub fn is_blocked(&self, process_id: u32) -> bool {
        self.inner
            .buckets
            .lock()
            .get(&process_id)
            .is_some_and(|b| b.blocked)
    }

    pub fn remove_limit(&self, process_id: u32) {
        self.inner.buckets.lock().remove(&process_id);
        if let Some(machine) = self.inner.machine.read().as_ref() {
            if let Some(shares) = &machine.download_shares {
                shares.remove(process_id);
            }
            if let Some(shares) = &machine.upload_shares {
                shares.remove(process_id);
            }
        }
    }

    /// Removes every app's limit. The whole-PC limit stays, and so do the shares of it of apps
    /// that had no entry here: dropping those lost their debt and let their next packets
    /// overtake the ones they had queued.
    pub fn remove_all(&self) {
        let machine = self.inner.machine.read().clone();
        let mut buckets = self.inner.buckets.lock();
        let ids: Vec<u32> = buckets.keys().copied().collect();
        for process_id in ids {
            buckets.remove(&process_id);
            if let Some(machine) = &machine {
                if let Some(shares) = &machine.download_shares {
                    shares.remove(process_id);
                }
                if let Some(shares) = &machine.upload_shares {
                    shares.remove(process_id);
                }
            }
        }
    }

    pub fn has_limit(&self, process_id: u32) -> bool {
        self.inner.buckets.lock().contains_key(&process_id)
    }

    pub fn has_rate_limit(&self, process_id: u32) -> bool {
        self.inner
            .buckets
            .lock()
            .get(&process_id)
            .is_some_and(|b| b.has_rate())
    }
}

impl Inner {
    fn priority_of(&self, process_id: u32) -> TrafficPriority {
        self.buckets
            .lock()
            .get(&process_id)
            .map(|b| b.priority)
            .unwrap_or(TrafficPriority::Normal)
    }
}

fn keep_bucket(bucket: Option<&Arc<TokenBucket>>, bytes_per_second: i64, clock: &ClockFn) -> Option<Arc<TokenBucket>> {
    if bytes_per_second <= 0 {
        return None;
    }
    match bucket {
        None => Some(Arc::new(TokenBucket::with_clock(bytes_per_second, clock.clone()))),
        // `with_rate` refills, carries any debt over (scaled to the new rate when it changed)
        // and keeps the bucket's positive balance capped at the new capacity.
        Some(bucket) => Some(Arc::new(bucket.with_rate(bytes_per_second))),
    }
}

fn keep_shares(
    shares: Option<&FairShare>,
    bytes_per_second: i64,
    clock: &ClockFn,
    weight_of: &WeightFn,
) -> Option<FairShare> {
    if bytes_per_second <= 0 {
        return None;
    }
    match shares {
        None => Some(FairShare::new(bytes_per_second, clock.clone(), weight_of.clone())),
        Some(shares) if shares.rate() == bytes_per_second => Some(shares.with_rate(bytes_per_second)),
        Some(shares) => Some(shares.with_rate(bytes_per_second)),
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
    fn unlimited_process_always_passes() {
        let limiter = ProcessRateLimiter::new();
        assert!(limiter.try_consume(1, 1_000_000, true));
        assert_eq!(limiter.get_delay(1, 1_000_000, true), Duration::ZERO);
        assert!(limiter.try_reserve(1, 1_000_000, true, Duration::ZERO).is_some());
        assert!(!limiter.has_limit(1));
    }

    #[test]
    fn enforces_direction_limits() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(7, 1000, 500);
        assert!(limiter.has_limit(7));
        assert!(limiter.has_rate_limit(7));
        assert_eq!(limiter.try_get_limit(7), Some((1000, 500)));
        // Capacity is max(rate, 65536) each way: a 64 KB burst passes both ways.
        assert!(limiter.try_consume(7, 60_000, false));
        assert!(limiter.try_consume(7, 60_000, true));
        assert!(!limiter.try_consume(7, 10_000, false));
        assert!(!limiter.try_consume(7, 10_000, true));
    }

    #[test]
    fn blocked_process_is_dropped_until_limit_replaces_block() {
        let limiter = ProcessRateLimiter::new();
        limiter.block(9);
        assert!(limiter.is_blocked(9));
        assert!(limiter.try_consume(9, 1, false) == false);
        assert!(limiter.try_reserve(9, 1, true, Duration::from_secs(1)).is_none());
        limiter.set_limit(9, 10_000, 0);
        assert!(!limiter.is_blocked(9));
        assert!(limiter.try_reserve(9, 100, false, Duration::from_secs(1)).is_some());
    }

    #[test]
    fn setting_a_new_rate_carries_debt_scaled_to_new_rate() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 100_000, 0);
        // Burst the full 100 KB bucket, then go 20 KB into debt.
        assert!(limiter.try_reserve(1, 100_000, false, Duration::from_secs(2)).is_some());
        let d = limiter.try_reserve(1, 20_000, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.2).abs() < 1e-6);
        limiter.set_limit(1, 50_000, 0);
        // Debt is scaled to 10 KB at 50 KB/s: the next packet waits ~0.2 s.
        let d = limiter.try_reserve(1, 1, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.20002).abs() < 0.002);
    }

    #[test]
    fn priority_survives_block_and_rate_change_but_goes_with_limit() {
        let limiter = ProcessRateLimiter::new();
        limiter.set_priority(3, TrafficPriority::High);
        assert_eq!(limiter.priority_of(3), TrafficPriority::High);
        assert!(limiter.has_limit(3));
        assert!(!limiter.has_rate_limit(3));
        assert!(limiter.try_consume(3, 10_000_000, false));
        limiter.block(3);
        assert_eq!(limiter.priority_of(3), TrafficPriority::High);
        limiter.set_limit(3, 5000, 6000);
        assert_eq!(limiter.priority_of(3), TrafficPriority::High);
        limiter.remove_limit(3);
        assert_eq!(limiter.priority_of(3), TrafficPriority::Normal);
        assert!(!limiter.has_limit(3));
    }

    #[test]
    fn pc_limit_spreads_everything_over_one_budget() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 1_000_000, 0);
        limiter.set_limit(2, 1_000_000, 0);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 100_000,
            upload_bytes_per_second: 0,
            include_lan: false,
        }));
        let d1 = limiter.try_reserve_with_pc(1, 60_000, false, true, Duration::from_secs(2)).unwrap();
        assert_eq!(d1, Duration::ZERO);
        let d2 = limiter.try_reserve_with_pc(2, 60_000, false, true, Duration::from_secs(2)).unwrap();
        // The shared bucket starts with 100 KB (capacity = rate); after 60 KB it has 40 KB,
        // so 60 KB more is 20 KB of debt at 100 KB/s = 0.2 s.
        assert!((d2.as_secs_f64() - 0.2).abs() < 0.001);
        // Uploads aren't capped.
        let up = limiter.try_reserve_with_pc(1, 60_000, true, true, Duration::from_secs(2)).unwrap();
        assert_eq!(up, Duration::ZERO);
    }

    #[test]
    fn whole_pc_drop_refunds_the_app_bucket() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_limit(1, 500_000, 0);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 50_000,
            upload_bytes_per_second: 0,
            include_lan: false,
        }));
        // Two 60 KB packets fill the PC bucket (capacity = rate = 50 KB) and leave it in debt.
        assert!(limiter.try_reserve_with_pc(1, 60_000, false, true, Duration::from_secs(2)).is_some());
        let d = limiter.try_reserve_with_pc(1, 60_000, false, true, Duration::from_secs(2)).unwrap();
        assert!(d > Duration::from_secs(1));
        // The third is dropped by the whole-PC limit (debt would take ~1.9 s, over the 100 ms cap)
        // after the app bucket took its charge; the app's charge must be given back.
        let dropped = limiter.try_reserve_with_pc(1, 40_000, false, true, Duration::from_millis(100));
        assert!(dropped.is_none());
        // App bucket: 500 KB capacity, 120 KB spent, the 40 KB charge refunded → 379 KB fits at once.
        assert_eq!(
            limiter.try_reserve(1, 379_000, false, Duration::from_secs(2)),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn remove_all_keeps_pc_limit_and_zero_both_ways_turns_it_off() {
        let limiter = ProcessRateLimiter::new();
        limiter.set_limit(1, 1000, 1000);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 1000,
            upload_bytes_per_second: 0,
            include_lan: false,
        }));
        limiter.remove_all();
        assert!(!limiter.has_limit(1));
        assert!(limiter.pc_limit().is_some());
        limiter.set_pc_limit(Some(WholePcLimit::OFF));
        assert!(limiter.pc_limit().is_none());
    }

    #[test]
    fn whole_pc_only_charges_shared_limit() {
        let (clock, _now) = fake_clock(0);
        let limiter = ProcessRateLimiter::with_clock(clock);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: 100_000,
            upload_bytes_per_second: 0,
            include_lan: false,
        }));
        assert_eq!(
            limiter.try_reserve_whole_pc(0, 60_000, false, Duration::from_secs(2)),
            Some(Duration::ZERO)
        );
        // Capacity is max(rate, 64 KB) = 100 KB; 60 KB spent, 60 KB more leaves 20 KB debt = 0.2 s.
        let d = limiter.try_reserve_whole_pc(0, 60_000, false, Duration::from_secs(2)).unwrap();
        assert!((d.as_secs_f64() - 0.2).abs() < 0.001);
        // No limit that way: never waits.
        assert_eq!(
            limiter.try_reserve_whole_pc(0, 100_000, true, Duration::ZERO),
            Some(Duration::ZERO)
        );
    }
}
