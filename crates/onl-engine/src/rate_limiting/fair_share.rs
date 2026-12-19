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
    members: HashMap<u32, Member>,
    period_start_ms: i64,
}

/// Splits one direction of the whole-PC limit between the apps that use it. Each app gets a
/// bucket of its own, and every `PERIOD_MS` the rate is shared out again from what each app
/// asked for in the last one: an app that wants less than its share gets what it wants (and a
/// quarter more, so it can grow), and the rest is split by weight between the apps that want
/// more. Whatever nobody wants goes to everyone by weight, so an app alone gets the whole limit.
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
            }),
        }
    }

    pub fn rate(&self) -> i64 {
        self.rate
    }

    /// Charges a packet to the app's share: it goes now, waits `delay`, or (None) would wait past
    /// `max_delay`, which leaves the share uncharged.
    pub fn try_reserve(&self, process_id: u32, byte_count: i32, max_delay: Duration) -> Option<Duration> {
        let mut state = self.state.lock();
        let now = (self.clock_ms)();
        if now - state.period_start_ms >= PERIOD_MS {
            self.share(&mut state, now, true);
        }
        if !state.members.contains_key(&process_id) {
            let member = Member {
                bucket: TokenBucket::with_clock(self.rate, self.clock_ms.clone()),
                asked: 0,
                wants: f64::INFINITY,
                quiet: false,
                weight: 1,
                last_seen_ms: 0,
            };
            state.members.insert(process_id, member);
            // A newcomer gets its share now, not a period from now.
            self.share(&mut state, now, false);
        } else if state.members.get(&process_id).is_some_and(|m| m.quiet) {
            // Back from a pause shorter than IDLE_MS, during which its share went to the others.
            if let Some(member) = state.members.get_mut(&process_id) {
                member.quiet = false;
                member.wants = f64::INFINITY;
            }
            self.share(&mut state, now, false);
        }
        let member = state.members.get_mut(&process_id).expect("member was just ensured");
        // Counted whether it goes or not: a dropped packet was still wanted.
        member.asked += byte_count as i64;
        member.last_seen_ms = now;
        member.bucket.try_reserve(byte_count, max_delay)
    }

    /// Gives back a packet's charge when another limit dropped it after all.
    pub fn refund(&self, process_id: u32, byte_count: i32) {
        let state = self.state.lock();
        if let Some(member) = state.members.get(&process_id) {
            member.bucket.refund(byte_count);
        }
    }

    /// Drops a process that exited or lost its entry so a reused PID doesn't inherit its share.
    pub fn remove(&self, process_id: u32) {
        self.state.lock().members.remove(&process_id);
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
            for (process_id, member) in &state.members {
                next_state.members.insert(
                    *process_id,
                    Member {
                        bucket: member.bucket.with_rate(bytes_per_second),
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
    pub fn share_of(&self, process_id: u32) -> i64 {
        self.state
            .lock()
            .members
            .get(&process_id)
            .map(|m| m.bucket.refill_bytes_per_second())
            .unwrap_or(0)
    }

    fn share(&self, state: &mut FairShareState, now: i64, measure: bool) {
        if measure {
            let seconds = (now - state.period_start_ms).max(1) as f64 / 1000.0;
            state.period_start_ms = now;
            let mut idle = Vec::new();
            for (process_id, member) in state.members.iter_mut() {
                if now - member.last_seen_ms >= IDLE_MS {
                    idle.push(*process_id);
                    continue;
                }
                member.wants = member.asked as f64 / seconds * HEADROOM;
                // Its share goes to the others until it asks again.
                member.quiet = member.asked == 0;
                member.asked = 0;
            }
            for process_id in idle {
                state.members.remove(&process_id);
            }
        }

        let count = state.members.len();
        if count == 0 {
            return;
        }

        // Read each app's weight before taking mutable borrows of the members.
        let entries: Vec<(u32, i32, f64)> = state
            .members
            .iter()
            .map(|(pid, member)| (*pid, (self.weight_of)(*pid).max(1), member.wants))
            .collect();
        let split_entries: Vec<(i32, f64)> = entries.iter().map(|(_, w, wants)| (*w, *wants)).collect();
        let shares = Self::split(self.rate, &split_entries);

        for (i, (pid, weight, _)) in entries.iter().enumerate() {
            let member = state.members.get_mut(pid).expect("member still present");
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
        assert!(share.try_reserve(2, 1000, Duration::from_secs(1)).is_some());
        assert_eq!(share.share_of(2), 4000);
        assert!(share.try_reserve(1, 1000, Duration::from_secs(1)).is_some());
        assert_eq!(share.share_of(1), 2000);
        assert_eq!(share.share_of(2), 2000);
    }

    #[test]
    fn two_downloads_at_normal_priority_get_half_each() {
        let (clock, now) = fake_clock(0);
        let share = FairShare::new(4000, clock, Arc::new(|_| 4));
        for _ in 0..10 {
            assert!(share.try_reserve(1, 1000, Duration::from_secs(1)).is_some());
            assert!(share.try_reserve(2, 1000, Duration::from_secs(1)).is_some());
            now.fetch_add(50, Ordering::SeqCst);
        }
        assert_eq!(share.share_of(1), 2000);
        assert_eq!(share.share_of(2), 2000);
        _ = now;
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
            let _ = share.try_reserve(1, 4000, Duration::from_secs(1));
            let _ = share.try_reserve(2, 4000, Duration::from_secs(1));
            now.fetch_add(100, Ordering::SeqCst);
        }
        assert_eq!(share.share_of(1), 10_000);
        priority.store(1, Ordering::SeqCst);
        for _ in 0..6 {
            now.fetch_add(100, Ordering::SeqCst);
            let _ = share.try_reserve(1, 4000, Duration::from_secs(1));
            let _ = share.try_reserve(2, 4000, Duration::from_secs(1));
        }
        assert_eq!(share.share_of(1), 4_000);
        assert_eq!(share.share_of(2), 16_000);
    }

    #[test]
    fn changing_the_limit_carries_share_debt_over() {
        let (clock, _now) = fake_clock(0);
        let share = FairShare::new(100_000, clock, weights());
        assert!(share.try_reserve(1, 100_000, Duration::from_secs(2)).is_some());
        assert!(share.try_reserve(1, 20_000, Duration::from_secs(2)).is_some());
        let slower = share.with_rate(50_000);
        assert_eq!(slower.rate(), 50_000);
        // 20 KB debt scaled to 50 KB/s is 10 KB; the next packet waits ~0.2 s, no less than
        // the packets already queued behind the old bucket.
        let delay = slower.try_reserve(1, 1, Duration::from_secs(2)).unwrap();
        assert!(delay.as_secs_f64() >= 0.199, "delay {:?}", delay);
    }

    #[test]
    fn removing_member_clears_share() {
        let (clock, _now) = fake_clock(0);
        let share = FairShare::new(1000, clock, weights());
        let _ = share.try_reserve(1, 10, Duration::from_secs(1));
        assert!(share.share_of(1) > 0);
        share.remove(1);
        assert_eq!(share.share_of(1), 0);
    }
}
