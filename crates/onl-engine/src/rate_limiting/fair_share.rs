use super::token_bucket::TokenBucket;
use crate::clock::ClockFn;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// How often the shares are worked out again.
pub const PERIOD_MS: i64 = 250;
/// An app that's had no traffic for this long gives up its share.
pub const IDLE_MS: i64 = 2000;
/// What an app may grow by in one period over what it asked for in the last.
pub const HEADROOM: f64 = 1.25;
/// No share goes below this, so a squeezed app still gets a packet out now and then.
const MINIMUM_RATE: i64 = 1024;

/// An app's weight, read again each period so a priority change takes hold within one.
pub type WeightFn = Arc<dyn Fn(u32) -> i32 + Send + Sync>;

struct Member {
    bucket: TokenBucket,
    /// The process that used the share last, whose priority the app goes by.
    process_id: u32,
    /// Bytes charged in the current period.
    asked: i64,
    /// What it asked for in the last period, with room to grow. Unknown at first, so all of it.
    wants: f64,
    /// Asked for nothing in the last period, so its share is down to the floor.
    quiet: bool,
    weight: i32,
    last_seen_ms: i64,
}

struct FairShareState {
    members: HashMap<u64, Member>,
    period_start_ms: i64,
    /// Bytes in the current period that went without waiting for a share, and how fast they ran in
    /// the last one.
    unheld: i64,
    unheld_rate: i64,
}

/// Splits one direction of the whole-PC limit between the apps that use it. Each app gets a
/// bucket of its own, for all its processes together, and every `PERIOD_MS` the rate is shared
/// out again from what each app asked for in the last one: an app that wants less than its share
/// gets what it wants (and a quarter more, so it can grow), and the rest is split by weight
/// between the apps that want more. Whatever nobody wants goes to everyone by weight, so an app
/// alone gets the whole limit. Bytes that never wait (bare ACKs) use up to three quarters of the
/// limit and the apps split what those leave.
pub struct FairShare {
    rate: i64,
    clock_ms: ClockFn,
    weight_of: WeightFn,
    state: Mutex<FairShareState>,
}

impl FairShare {
    pub fn new(bytes_per_second: i64, clock_ms: ClockFn, weight_of: WeightFn) -> Self {
        let period_start_ms = clock_ms();
        Self {
            rate: bytes_per_second,
            clock_ms,
            weight_of,
            state: Mutex::new(FairShareState {
                members: HashMap::new(),
                period_start_ms,
                unheld: 0,
                unheld_rate: 0,
            }),
        }
    }

    pub fn rate(&self) -> i64 {
        self.rate
    }

    /// Charges a packet to the app's share: it goes now, waits `delay`, or (None) would wait past
    /// `max_delay`, which leaves the share uncharged.
    ///
    /// `share_id` is one number for all the processes of an app; `process_id` is the process the
    /// packet belongs to.
    pub fn try_reserve(
        &self,
        share_id: u64,
        process_id: u32,
        byte_count: i32,
        max_delay: Duration,
    ) -> Option<Duration> {
        let mut state = self.state.lock();
        let now = (self.clock_ms)();
        if now - state.period_start_ms >= PERIOD_MS {
            self.share(&mut state, now, true);
        }
        if !state.members.contains_key(&share_id) {
            let member = Member {
                bucket: TokenBucket::with_clock(self.rate, self.clock_ms.clone()),
                process_id,
                asked: 0,
                wants: f64::INFINITY,
                quiet: false,
                weight: 1,
                last_seen_ms: 0,
            };
            state.members.insert(share_id, member);
            // A newcomer gets its share now, not a period from now.
            self.share(&mut state, now, false);
        } else if state.members.get(&share_id).is_some_and(|m| m.quiet) {
            // Back from a pause shorter than IDLE_MS, during which its share went to the others.
            if let Some(member) = state.members.get_mut(&share_id) {
                member.quiet = false;
                member.wants = f64::INFINITY;
            }
            self.share(&mut state, now, false);
        }
        let member = state.members.get_mut(&share_id).expect("member was just ensured");
        // Counted whether it goes or not: a dropped packet was still wanted.
        member.asked += byte_count as i64;
        member.last_seen_ms = now;
        member.process_id = process_id;
        member.bucket.try_reserve(byte_count, max_delay)
    }

    /// Counts bytes that use the rate and never wait, the ACKs. The apps split what those leave.
    pub fn count_unheld(&self, byte_count: i32) {
        self.state.lock().unheld += byte_count as i64;
    }

    /// Gives back a packet's charge when another limit dropped it after all.
    pub fn refund(&self, share_id: u64, byte_count: i32) {
        let state = self.state.lock();
        if let Some(member) = state.members.get(&share_id) {
            member.bucket.refund(byte_count);
        }
    }

    /// Drops an app's share once it's idle or its processes lost their entries.
    pub fn remove(&self, share_id: u64) {
        self.state.lock().members.remove(&share_id);
    }

    /// The same shares under another rate. Each app's bucket carries over the way
    /// `TokenBucket::with_rate` carries a bucket, debt included, so its next packet can't
    /// overtake the ones it queued before the change.
    pub fn with_rate(&self, bytes_per_second: i64) -> FairShare {
        let state = self.state.lock();
        let next = FairShare::new(bytes_per_second, self.clock_ms.clone(), self.weight_of.clone());
        {
            let mut next_state = next.state.lock();
            next_state.period_start_ms = state.period_start_ms;
            next_state.unheld = state.unheld;
            next_state.unheld_rate = state.unheld_rate;
            for (share_id, member) in &state.members {
                next_state.members.insert(
                    *share_id,
                    Member {
                        bucket: member.bucket.with_rate(bytes_per_second),
                        process_id: member.process_id,
                        asked: member.asked,
                        wants: member.wants,
                        quiet: member.quiet,
                        weight: member.weight,
                        last_seen_ms: member.last_seen_ms,
                    },
                );
            }
        }
        // Moves each bucket to its share of the new rate.
        {
            let mut next_state = next.state.lock();
            let now = (next.clock_ms)();
            next.share(&mut next_state, now, false);
        }
        next
    }

    /// The rate the app's share is set to now, 0 when it has none. For tests.
    pub fn share_of(&self, share_id: u64) -> i64 {
        self.state
            .lock()
            .members
            .get(&share_id)
            .map(|m| m.bucket.refill_bytes_per_second())
            .unwrap_or(0)
    }

    fn share(&self, state: &mut FairShareState, now: i64, measure: bool) {
        if measure {
            let seconds = (now - state.period_start_ms).max(1) as f64 / 1000.0;
            state.period_start_ms = now;
            state.unheld_rate = (state.unheld as f64 / seconds) as i64;
            state.unheld = 0;
            let mut idle = Vec::new();
            for (share_id, member) in state.members.iter_mut() {
                if now - member.last_seen_ms >= IDLE_MS {
                    idle.push(*share_id);
                    continue;
                }
                member.wants = member.asked as f64 / seconds * HEADROOM;
                // Its share goes to the others until it asks again.
                member.quiet = member.asked == 0;
                member.asked = 0;
            }
            for share_id in idle {
                state.members.remove(&share_id);
            }
        }

        let count = state.members.len();
        if count == 0 {
            return;
        }

        // Read each app's weight before taking mutable borrows of the members.
        let entries: Vec<(u64, i32, f64)> = state
            .members
            .iter()
            .map(|(share_id, member)| {
                (*share_id, (self.weight_of)(member.process_id).max(1), member.wants)
            })
            .collect();
        let split_entries: Vec<(i32, f64)> = entries.iter().map(|(_, w, wants)| (*w, *wants)).collect();
        let available = (self.rate - state.unheld_rate).max(self.rate / 4);
        let shares = Self::split(available, &split_entries);

        for (i, (share_id, weight, _)) in entries.iter().enumerate() {
            let member = state.members.get_mut(share_id).expect("member still present");
            member.weight = *weight;
            let rate = (shares[i] as i64).max(MINIMUM_RATE);
            // Small moves aren't worth a new bucket.
            let current = member.bucket.refill_bytes_per_second();
            if (rate - current).abs() * 50 > current {
                member.bucket = member.bucket.with_rate(rate);
            }
        }
    }

    /// Shares `rate` out by weight, giving no one more than they want until everyone has what
    /// they want, then the rest to everyone by weight.
    pub fn split(rate: i64, members: &[(i32, f64)]) -> Vec<f64> {
        let count = members.len();
        let mut shares = vec![0.0f64; count];
        if count == 0 {
            return shares;
        }

        let mut is_closed = vec![false; count];
        let mut open_count = count;
        let mut left = rate as f64;
        let mut closed_sum = 0.0f64;
        loop {
            let mut settled = true;
            let mut weights = 0.0f64;
            for i in 0..count {
                if !is_closed[i] {
                    weights += members[i].0 as f64;
                }
            }
            for i in 0..count {
                if is_closed[i] {
                    continue;
                }
                let fair = left * members[i].0 as f64 / weights;
                if members[i].1 <= fair {
                    shares[i] = members[i].1;
                    closed_sum += shares[i];
                    is_closed[i] = true;
                    open_count -= 1;
                    settled = false;
                }
            }
            if !settled {
                left = rate as f64 - closed_sum;
            }
            if settled || open_count == 0 {
                break;
            }
        }

        if open_count > 0 {
            let mut weights = 0.0f64;
            for i in 0..count {
                if !is_closed[i] {
                    weights += members[i].0 as f64;
                }
            }
            for i in 0..count {
                if !is_closed[i] {
                    shares[i] = left * members[i].0 as f64 / weights;
                }
            }
            return shares;
        }

        // Everyone has what they want. Nobody's held to that: the rest goes round by weight.
        let spare = rate as f64 - closed_sum;
        let mut all = 0.0f64;
        for i in 0..count {
            all += members[i].0 as f64;
        }
        for i in 0..count {
            shares[i] += spare * members[i].0 as f64 / all;
        }
        shares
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

    fn weights() -> WeightFn {
        Arc::new(|pid| match pid {
            3 => 16,
            4 => 1,
            _ => 4,
        })
    }

    #[test]
    fn split_apps_that_want_everything_share_by_weight() {
        let shares = FairShare::split(1600, &[(1, f64::INFINITY), (4, f64::INFINITY)]);
        assert!((shares[0] - 320.0).abs() < 1e-9);
        assert!((shares[1] - 1280.0).abs() < 1e-9);
    }

    #[test]
    fn split_gives_small_app_what_it_wants_and_rest_to_others() {
        let shares = FairShare::split(1000, &[(1, 100.0), (1, f64::INFINITY)]);
        assert!((shares[0] - 100.0).abs() < 1e-9);
        assert!((shares[1] - 900.0).abs() < 1e-9);
    }

    #[test]
    fn split_when_everyone_has_enough_rest_goes_round_by_weight() {
        let shares = FairShare::split(1000, &[(1, 100.0), (3, 200.0)]);
        assert!((shares[0] - 100.0 - 700.0 / 4.0).abs() < 1e-9);
        assert!((shares[1] - 200.0 - 700.0 * 3.0 / 4.0).abs() < 1e-9);
    }

    #[test]
    fn high_against_low_splits_sixteen_to_one() {
        let shares = FairShare::split(1700, &[(16, f64::INFINITY), (1, f64::INFINITY)]);
        assert!((shares[0] - 1600.0).abs() < 1e-9);
        assert!((shares[1] - 100.0).abs() < 1e-9);
    }

    #[test]
    fn newcomer_gets_its_share_right_away() {
        let (clock, _now) = fake_clock(0);
        let share = FairShare::new(4000, clock, weights());
        assert_eq!(share.share_of(2), 0);
        assert!(share.try_reserve(2, 2, 1000, Duration::from_secs(1)).is_some());
        assert_eq!(share.share_of(2), 4000);
        assert!(share.try_reserve(1, 1, 1000, Duration::from_secs(1)).is_some());
        assert_eq!(share.share_of(1), 2000);
        assert_eq!(share.share_of(2), 2000);
    }

    #[test]
    fn processes_of_one_app_share_one_bucket_and_priority_comes_from_last_user() {
        let (clock, now) = fake_clock(0);
        let share = FairShare::new(4000, clock, Arc::new(|pid| if pid == 3 { 16 } else { 4 }));
        assert!(share.try_reserve(100, 1, 1000, Duration::from_secs(1)).is_some());
        // Same share id, different process: same bucket, no new member.
        assert!(share.try_reserve(100, 3, 1000, Duration::from_secs(1)).is_some());
        assert_eq!(share.share_of(100), 4000);
        for _ in 0..8 {
            now.fetch_add(100, Ordering::SeqCst);
            let _ = share.try_reserve(100, 3, 500, Duration::from_secs(1));
        }
        assert_eq!(share.share_of(100), 4000);
        // A second app under the same share gets the other half; process 3's weight goes with
        // the app it last used.
        let _ = share.try_reserve(200, 2, 500, Duration::from_secs(1));
        now.fetch_add(300, Ordering::SeqCst);
        let _ = share.try_reserve(100, 3, 500, Duration::from_secs(1));
        let _ = share.try_reserve(200, 2, 500, Duration::from_secs(1));
        assert!(share.share_of(100) > share.share_of(200));
    }

    #[test]
    fn two_downloads_at_normal_priority_get_half_each() {
        let (clock, now) = fake_clock(0);
        let share = FairShare::new(4000, clock, Arc::new(|_| 4));
        for _ in 0..10 {
            assert!(share.try_reserve(1, 1, 1, Duration::from_secs(1)).is_some());
            assert!(share.try_reserve(2, 2, 1, Duration::from_secs(1)).is_some());
            now.fetch_add(50, Ordering::SeqCst);
        }
        assert_eq!(share.share_of(1), 2000);
        assert_eq!(share.share_of(2), 2000);
    }

    #[test]
    fn unheld_bytes_leave_less_for_the_shares() {
        let (clock, now) = fake_clock(0);
        let share = FairShare::new(4000, clock, Arc::new(|_| 4));
        for _ in 0..6 {
            assert!(share.try_reserve(1, 1, 100, Duration::from_secs(1)).is_some());
            assert!(share.try_reserve(2, 2, 100, Duration::from_secs(1)).is_some());
            now.fetch_add(100, Ordering::SeqCst);
        }
        // Bare ACKs used half the rate this period.
        share.count_unheld(400); // 400 bytes over 0.5 s = 800 B/s
        now.fetch_add(100, Ordering::SeqCst);
        assert!(share.try_reserve(1, 1, 100, Duration::from_secs(1)).is_some());
        let total = share.share_of(1) + share.share_of(2);
        assert!(total <= 3200, "shares only split what ACKs leave: {total}");
        assert!(total >= 3000);
    }

    #[test]
    fn raising_a_priority_takes_hold_within_a_period() {
        let (clock, now) = fake_clock(0);
        let priority = Arc::new(AtomicI64::new(0));
        let p = priority.clone();
        // PID 2's priority is what changes; PID 1 stays Normal.
        let weight_of: WeightFn = Arc::new(move |pid| {
            if pid == 2 {
                match p.load(Ordering::SeqCst) {
                    -1 => 1,
                    1 => 16,
                    _ => 4,
                }
            } else {
                4
            }
        });
        let share = FairShare::new(20_000, clock, weight_of);
        for _ in 0..12 {
            let _ = share.try_reserve(1, 1, 4000, Duration::from_secs(1));
            let _ = share.try_reserve(2, 2, 4000, Duration::from_secs(1));
            now.fetch_add(100, Ordering::SeqCst);
        }
        assert_eq!(share.share_of(1), 10_000);
        priority.store(1, Ordering::SeqCst);
        for _ in 0..6 {
            now.fetch_add(100, Ordering::SeqCst);
            let _ = share.try_reserve(1, 1, 4000, Duration::from_secs(1));
            let _ = share.try_reserve(2, 2, 4000, Duration::from_secs(1));
        }
        assert_eq!(share.share_of(1), 4_000);
        assert_eq!(share.share_of(2), 16_000);
    }

    #[test]
    fn changing_the_limit_carries_share_debt_over() {
        let (clock, _now) = fake_clock(0);
        let share = FairShare::new(100_000, clock, weights());
        assert!(share.try_reserve(1, 1, 5_000, Duration::from_secs(2)).is_some());
        assert!(share.try_reserve(1, 1, 2_000, Duration::from_secs(2)).is_some());
        let slower = share.with_rate(50_000);
        assert_eq!(slower.rate(), 50_000);
        // 2 KB debt scaled to 50 KB/s is 1 KB; the next packet waits ~0.02 s.
        let delay = slower.try_reserve(1, 1, 1, Duration::from_secs(2)).unwrap();
        assert!(delay.as_secs_f64() >= 0.019, "delay {:?}", delay);
    }

    #[test]
    fn removing_member_clears_share() {
        let (clock, _now) = fake_clock(0);
        let share = FairShare::new(1000, clock, weights());
        let _ = share.try_reserve(1, 1, 10, Duration::from_secs(1));
        assert!(share.share_of(1) > 0);
        share.remove(1);
        assert_eq!(share.share_of(1), 0);
    }
}
