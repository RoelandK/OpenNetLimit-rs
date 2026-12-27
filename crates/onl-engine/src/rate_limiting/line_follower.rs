use super::ProcessRateLimiter;
use crate::monitoring::TrafficMonitor;
use onl_core::models::{LineFollowing, WholePcLimit};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Where the pings go: Cloudflare's public DNS server, which answers from a place near most lines.
pub const PING_SERVER: &str = "1.1.1.1";

/// Puts the whole-PC limit in force. One set to follow the line is lowered while round trips take
/// longer than they do on the quiet line, which means the line is slower than the limit and data
/// waits in front of it, and raised again after, never past what the user set. It pings
/// [`PING_SERVER`] for that, and only for a limit that follows the line.
pub struct LineFollower {
    core: Arc<Core>,
}

struct Core {
    limiter: ProcessRateLimiter,
    monitor: Arc<TrafficMonitor>,
    /// Whether the engine holds traffic now. While it's paused nothing is pinged.
    holding: Box<dyn Fn() -> bool + Send + Sync>,
    /// One round trip in milliseconds, or None when nothing came back.
    ping: Box<dyn Fn() -> Option<i64> + Send + Sync>,
    /// Waits between two looks; false stops the run (tests move their clock instead).
    delay: Box<dyn Fn(Duration) -> bool + Send + Sync>,
    /// Milliseconds on a monotonic clock.
    tick_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    state: Mutex<State>,
}

struct State {
    set: Option<WholePcLimit>,
    running: bool,
    cancel: Option<Arc<AtomicBool>>,
}

impl LineFollower {
    /// The service's follower, pinging [`PING_SERVER`] and waiting between looks in real time.
    pub fn new(
        limiter: ProcessRateLimiter,
        monitor: Arc<TrafficMonitor>,
        holding: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::with_fns(
            limiter,
            monitor,
            holding,
            default_ping,
            default_delay,
            crate::clock::monotonic_ms,
        )
    }

    /// A follower with its ping, wait and clock supplied by the caller (tests).
    pub fn with_fns(
        limiter: ProcessRateLimiter,
        monitor: Arc<TrafficMonitor>,
        holding: impl Fn() -> bool + Send + Sync + 'static,
        ping: impl Fn() -> Option<i64> + Send + Sync + 'static,
        delay: impl Fn(Duration) -> bool + Send + Sync + 'static,
        tick_ms: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            core: Arc::new(Core {
                limiter,
                monitor,
                holding: Box::new(holding),
                ping: Box::new(ping),
                delay: Box::new(delay),
                tick_ms: Box::new(tick_ms),
                state: Mutex::new(State {
                    set: None,
                    running: false,
                    cancel: None,
                }),
            }),
        }
    }

    /// The limit last given to [`follow`](Self::follow), as it was set. While the line is followed,
    /// the one in force can be lower, so compare a new limit with this one before following again.
    pub fn set(&self) -> Option<WholePcLimit> {
        self.core.state.lock().set
    }

    /// What it pings and the limit it has in force now, or None when it isn't following the line.
    pub fn status(&self) -> Option<LineFollowing> {
        let state = self.core.state.lock();
        if !state.running {
            return None;
        }
        let now = self.core.limiter.pc_limit()?;
        Some(LineFollowing {
            ping_server: PING_SERVER.to_string(),
            download_bytes_per_second: now.download_bytes_per_second,
            upload_bytes_per_second: now.upload_bytes_per_second,
        })
    }

    /// Puts `limit` in force in place of the last one, and follows the line if it says to.
    pub fn follow(&self, limit: WholePcLimit) {
        let mut state = self.core.state.lock();
        if let Some(old) = state.cancel.take() {
            old.store(true, Ordering::SeqCst);
        }
        state.set = Some(limit);
        self.core.limiter.set_pc_limit(Some(limit));
        state.running = limit.follow_line && !limit.is_off();
        if !state.running {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        state.cancel = Some(cancel.clone());
        let core = self.core.clone();
        let _ = std::thread::Builder::new()
            .name("OpenNetLimit.LineFollower".to_string())
            .spawn(move || core.run_line(limit, cancel));
    }

    /// Sends no more pings. The limit stays as it is.
    pub fn stop(&self) {
        let mut state = self.core.state.lock();
        if let Some(cancel) = state.cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        state.running = false;
    }

    /// Follows the line for `set` until `cancel` is set, blocking the calling thread.
    pub fn run_line(&self, set: WholePcLimit, cancel: Arc<AtomicBool>) {
        self.core.run_line(set, cancel);
    }
}

impl Core {
    fn apply(&self, limit: WholePcLimit, cancel: &AtomicBool) {
        let _state = self.state.lock();
        if !cancel.load(Ordering::SeqCst) && self.limiter.pc_limit() != Some(limit) {
            self.limiter.set_pc_limit(Some(limit));
        }
    }

    fn run_line(&self, set: WholePcLimit, cancel: Arc<AtomicBool>) {
        let mut down = Direction::new(set.download_bytes_per_second);
        let mut up = Direction::new(set.upload_bytes_per_second);
        let mut quiet_ms: Option<f64> = None;
        let mut before = 0.0f64;
        let mut lost = 0i32;
        let mut pinged = (self.tick_ms)() - BETWEEN_QUIET_PINGS_MS;
        let mut looked = (self.tick_ms)();
        let mut moved = self.monitor.internet_bytes_moved();
        loop {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            if !(self.delay)(BETWEEN_LOOKS) {
                break;
            }
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            let now = (self.tick_ms)();
            let total = self.monitor.internet_bytes_moved();
            let seconds = (now - looked).max(1) as f64 / 1000.0;
            down.speed = (total.0 - moved.0) as f64 / seconds;
            up.speed = (total.1 - moved.1) as f64 / seconds;
            looked = now;
            moved = total;

            let busy = down.is_busy() || up.is_busy();
            if !(self.holding)() || (!busy && now - pinged < BETWEEN_QUIET_PINGS_MS) {
                continue;
            }
            pinged = now;
            let answer = (self.ping)();
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            lost = if answer.is_none() { lost + 1 } else { 0 };
            if let Some(ms) = answer {
                // A busy line's round trips say little about the quiet one, unless the limit is
                // as low as it goes and they still take longer: then that's how the line is now.
                let share = if !busy {
                    1.0 / 8.0
                } else if down.is_lowest() || up.is_lowest() {
                    1.0 / 32.0
                } else {
                    1.0 / 1000.0
                };
                let ms = ms as f64;
                quiet_ms = match quiet_ms {
                    Some(quiet) if ms > quiet => Some(quiet + (ms - quiet) * share),
                    _ => Some(ms),
                };
            }
            let Some(usual) = quiet_ms else { continue };

            let added = match answer {
                Some(ms) => ms as f64,
                None if busy && lost <= MOST_LOST => usual + LOST_MS,
                None => usual,
            } - usual;
            if added <= LATE_MS {
                down.raise(now);
                up.raise(now);
            }
            // One round trip a little late is chance, and data that's draining fast needs no more help.
            else if (before > LATE_MS || added > VERY_LATE_MS)
                && !(before > LATE_MS && added <= before * 0.7)
            {
                let factor = if added > VERY_LATE_MS { 0.7 } else { 0.9 };
                // Both looked at first: lowering one changes how much of its limit it uses.
                let (lower_down, lower_up) = (down.fills(&up), up.fills(&down));
                if lower_down {
                    down.lower(factor, now);
                }
                if lower_up {
                    up.lower(factor, now);
                }
            }
            before = added;
            self.apply(
                WholePcLimit {
                    download_bytes_per_second: down.limit(),
                    upload_bytes_per_second: up.limit(),
                    ..set
                },
                &cancel,
            );
        }
    }
}

/// How much longer than on the quiet line a round trip may take.
pub const LATE_MS: f64 = 30.0;

/// From here on one round trip is enough to act on, and the limit drops further.
const VERY_LATE_MS: f64 = 100.0;

/// What a ping that got no answer on a busy line counts as.
const LOST_MS: f64 = 1000.0;

/// After this many in a row without an answer the server can't be reached, which says nothing
/// about the line, and the limit goes back up.
const MOST_LOST: i32 = 3;

const BETWEEN_LOOKS: Duration = Duration::from_millis(500);
const BETWEEN_QUIET_PINGS_MS: i64 = 5000;

/// One way of the line, in bytes a second. One the user set no limit for is never touched.
struct Direction {
    set: i64,
    lowest: f64,
    limit: f64,
    too_fast: f64,
    too_fast_at: i64,
    speed: f64,
}

impl Direction {
    /// How long a speed that was too much for the line is remembered.
    const TOO_FAST_MS: i64 = 30_000;

    fn new(set: i64) -> Self {
        Self {
            set,
            lowest: set as f64 / 5.0,
            limit: set as f64,
            too_fast: 0.0,
            too_fast_at: 0,
            speed: 0.0,
        }
    }

    fn limit(&self) -> i64 {
        self.limit.ceil() as i64
    }

    fn is_busy(&self) -> bool {
        self.set > 0 && self.speed >= self.limit / 16.0
    }

    /// Whether it was lowered as far as it goes, a fifth of what the user set.
    fn is_lowest(&self) -> bool {
        self.set > 0 && self.limit <= self.lowest
    }

    /// Whether it's busy with more than the replies to what `other` moves.
    fn fills(&self, other: &Direction) -> bool {
        self.is_busy() && (self.speed >= other.speed / 10.0 || self.speed >= self.limit / 2.0)
    }

    /// Lowers it from the speed it really ran at, which on a download is what the line could
    /// carry, however far above that the limit was.
    fn lower(&mut self, factor: f64, now: i64) {
        self.too_fast = self.speed.clamp(self.limit / 2.0, self.limit);
        self.too_fast_at = now;
        self.limit = (self.too_fast * factor).max(self.lowest);
    }

    /// Raises it while it's what holds the traffic back: quickly to just under the speed that
    /// was too much, then after a while slowly past it, to see whether the line got faster.
    fn raise(&mut self, now: i64) {
        if self.limit >= self.set as f64 || self.speed < self.limit * 0.75 {
            return;
        }
        self.limit = if now - self.too_fast_at < Self::TOO_FAST_MS {
            self.limit.max((self.limit * 1.05).min(self.too_fast * 0.95))
        } else {
            self.limit * 1.02
        };
        self.limit = self.limit.min(self.set as f64);
    }
}

fn default_delay(delay: Duration) -> bool {
    std::thread::sleep(delay);
    true
}

fn default_ping() -> Option<i64> {
    ping_server(Duration::from_millis(LOST_MS as u64))
}

#[cfg(windows)]
fn ping_server(timeout: Duration) -> Option<i64> {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
        fn IcmpSendEcho(
            handle: *mut c_void,
            destination: u32,
            request_data: *const c_void,
            request_size: u16,
            request_options: *mut c_void,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }
    // 1.1.1.1 has the same bytes in either order; keep the network-order form.
    let destination = u32::from_be_bytes([1, 1, 1, 1]);
    let payload = [0u8; 32];
    let mut reply = [0u8; 128];
    // SAFETY: buffers live for the call; handle closed before returning.
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle as usize == usize::MAX {
            return None;
        }
        let replied = IcmpSendEcho(
            handle,
            destination,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            std::ptr::null_mut(),
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout.as_millis().min(u32::MAX as u128) as u32,
        );
        IcmpCloseHandle(handle);
        if replied == 0 {
            return None;
        }
        let status = u32::from_ne_bytes(reply[0..4].try_into().ok()?);
        if status != 0 {
            return None;
        }
        let rtt = u32::from_ne_bytes(reply[8..12].try_into().ok()?);
        Some(rtt as i64)
    }
}

#[cfg(not(windows))]
fn ping_server(_timeout: Duration) -> Option<i64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring::TrafficMonitorOptions;
    use onl_core::models::WholePcLimit;
    use std::sync::atomic::AtomicI64;

    const SET: i64 = 12_500_000;
    const QUIET_MS: f64 = 20.0;

    struct Sim {
        limiter: ProcessRateLimiter,
        monitor: Arc<TrafficMonitor>,
        upload: bool,
        transferring: bool,
        line_speed: f64,
        queued: f64,
        now_ms: f64,
        pings: i32,
    }

    impl Sim {
        fn in_force(&self) -> i64 {
            let limit = self.limiter.pc_limit().expect("a PC limit is in force");
            if self.upload {
                limit.upload_bytes_per_second
            } else {
                limit.download_bytes_per_second
            }
        }

        fn added_ms(&self) -> f64 {
            self.queued / self.line_speed * 1000.0
        }

        fn pass(&mut self, ms: f64) {
            const STEP: f64 = 10.0;
            let mut passed = 0.0;
            while passed < ms {
                let sent = if self.transferring { self.in_force() as f64 * STEP / 1000.0 } else { 0.0 };
                let arrived = (self.queued + sent).min(self.line_speed * STEP / 1000.0);
                // No more than a second's worth fits in the queue.
                self.queued = (self.queued + sent - arrived).min(self.line_speed);
                // An upload counts as it leaves for the queue, and a download once it's through.
                let counted = if self.upload { sent } else { arrived };
                self.monitor.record_internet_bytes(counted as i32, self.upload);
                self.now_ms += STEP;
                passed += STEP;
            }
        }
    }

    #[test]
    fn the_limit_as_set_stays_known_while_a_lower_one_is_in_force() {
        let limiter = ProcessRateLimiter::new();
        let monitor = TrafficMonitor::new(TrafficMonitorOptions {
            snapshot_interval: Duration::from_secs(1),
            sample_on_timer: false,
            ..Default::default()
        });
        let set = WholePcLimit {
            download_bytes_per_second: SET,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: true,
        };
        let follower = LineFollower::with_fns(
            limiter.clone(),
            monitor,
            || false,
            || None,
            |_| {
                std::thread::sleep(Duration::from_millis(20));
                true
            },
            || 0,
        );
        follower.follow(set);
        limiter.set_pc_limit(Some(WholePcLimit {
            download_bytes_per_second: SET / 2,
            ..set
        }));
        assert_eq!(follower.set(), Some(set));
        assert_ne!(limiter.pc_limit(), Some(set));
        assert!(follower.status().is_some());
        follower.stop();
        assert!(follower.status().is_none());
    }

    #[test]
    fn a_limit_that_doesnt_follow_the_line_has_no_status_and_sets_the_limit() {
        let limiter = ProcessRateLimiter::new();
        let monitor = TrafficMonitor::new(TrafficMonitorOptions {
            snapshot_interval: Duration::from_secs(1),
            sample_on_timer: false,
            ..Default::default()
        });
        let off = WholePcLimit {
            download_bytes_per_second: SET,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: false,
        };
        let follower = LineFollower::with_fns(
            limiter.clone(),
            monitor,
            || true,
            || panic!("it's off, so nothing is pinged"),
            |_| panic!("it's off, so no look is taken"),
            || 0,
        );
        follower.follow(off);
        assert_eq!(follower.status(), None);
        assert_eq!(limiter.pc_limit(), Some(off));
    }

    #[test]
    fn pings_only_while_it_is_on_and_the_engine_runs() {
        let limiter = ProcessRateLimiter::new();
        let monitor = TrafficMonitor::new(TrafficMonitorOptions {
            snapshot_interval: Duration::from_secs(1),
            sample_on_timer: false,
            ..Default::default()
        });
        let set = WholePcLimit {
            download_bytes_per_second: SET,
            upload_bytes_per_second: 0,
            include_lan: false,
            follow_line: true,
        };
        let holding = Arc::new(AtomicBool::new(false));
        let h = holding.clone();
        let tick = Arc::new(AtomicI64::new(0));
        let t = tick.clone();
        let t_tick = tick.clone();
        let pings = Arc::new(AtomicI64::new(0));
        let p = pings.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let follower = LineFollower::with_fns(
            limiter.clone(),
            monitor,
            move || h.load(Ordering::SeqCst),
            move || {
                p.fetch_add(1, Ordering::SeqCst);
                Some(20)
            },
            move |_| {
                let now = t.load(Ordering::SeqCst);
                if now >= 120_000 {
                    c.store(true, Ordering::SeqCst);
                    return false;
                }
                t.store(now + 500, Ordering::SeqCst);
                true
            },
            move || t_tick.load(Ordering::SeqCst),
        );
        limiter.set_pc_limit(Some(set));
        follower.run_line(set, cancel.clone());
        assert_eq!(pings.load(Ordering::SeqCst), 0, "nothing is pinged while paused");

        let holding2 = Arc::new(AtomicBool::new(true));
        let h2 = holding2.clone();
        let tick2 = Arc::new(AtomicI64::new(0));
        let t2 = tick2.clone();
        let t2_tick = tick2.clone();
        let pings2 = Arc::new(AtomicI64::new(0));
        let p2 = pings2.clone();
        let cancel2 = Arc::new(AtomicBool::new(false));
        let c2 = cancel2.clone();
        let follower2 = LineFollower::with_fns(
            limiter,
            TrafficMonitor::new(TrafficMonitorOptions {
                snapshot_interval: Duration::from_secs(1),
                sample_on_timer: false,
                ..Default::default()
            }),
            move || h2.load(Ordering::SeqCst),
            move || {
                p2.fetch_add(1, Ordering::SeqCst);
                Some(20)
            },
            move |_| {
                let now = t2.load(Ordering::SeqCst);
                if now >= 60_000 {
                    c2.store(true, Ordering::SeqCst);
                    return false;
                }
                t2.store(now + 500, Ordering::SeqCst);
                true
            },
            move || t2_tick.load(Ordering::SeqCst),
        );
        follower2.run_line(set, cancel2);
        // Quiet line: the first look pings, then one every 5 seconds.
        assert!(pings2.load(Ordering::SeqCst) >= 10 && pings2.load(Ordering::SeqCst) <= 14, "{}", pings2.load(Ordering::SeqCst));
    }

    #[test]
    fn a_line_cut_in_half_lowers_the_limit_within_10_seconds_and_it_comes_back_with_the_line() {
        for upload in [false, true] {
            let limiter = ProcessRateLimiter::new();
            let monitor = TrafficMonitor::new(TrafficMonitorOptions {
                snapshot_interval: Duration::from_secs(1),
                rate_limiter: Some(limiter.clone()),
                sample_on_timer: false,
                ..Default::default()
            });
            let sim = Arc::new(Mutex::new(Sim {
                limiter: limiter.clone(),
                monitor: monitor.clone(),
                upload,
                transferring: true,
                line_speed: SET as f64 * 1.1,
                queued: 0.0,
                now_ms: 0.0,
                pings: 0,
            }));
            let set = WholePcLimit {
                download_bytes_per_second: if upload { 0 } else { SET },
                upload_bytes_per_second: if upload { SET } else { 0 },
                include_lan: false,
                follow_line: true,
            };
            limiter.set_pc_limit(Some(set));
            let stats = Arc::new(Mutex::new((SET as f64, 0.0f64, 0i32, 0i32)));
            let stats_each = stats.clone();
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_each = cancel.clone();
            let sim_delay = sim.clone();
            let sim_ping = sim.clone();
            let sim_tick = sim.clone();
            let follower = LineFollower::with_fns(
                limiter.clone(),
                monitor,
                || true,
                move || {
                    let mut sim = sim_ping.lock();
                    sim.pings += 1;
                    let ms = QUIET_MS + sim.added_ms();
                    sim.pass(ms);
                    Some(ms.round() as i64)
                },
                move |wait| {
                    let mut sim = sim_delay.lock();
                    sim.pass(wait.as_millis() as f64);
                    let seconds = sim.now_ms / 1000.0;
                    let in_force = sim.in_force() as f64;
                    let added = sim.added_ms();
                    let mut st = stats_each.lock();
                    const CUT: f64 = 60.0;
                    const BACK: f64 = 240.0;
                    const END: f64 = 330.0;
                    if seconds < CUT {
                        st.0 = st.0.min(in_force);
                    } else if seconds < BACK {
                        sim.line_speed = SET as f64 * 0.55;
                        if seconds > CUT + 10.0 {
                            st.3 += 1;
                            if added >= LATE_MS {
                                st.2 += 1;
                            }
                            // It stays put for half a minute before it tries whether the line got faster.
                            if seconds < CUT + 30.0 {
                                st.1 = st.1.max(added);
                            }
                        }
                    } else {
                        sim.line_speed = SET as f64 * 1.1;
                    }
                    if seconds >= END {
                        cancel_each.store(true, Ordering::SeqCst);
                        return false;
                    }
                    true
                },
                move || sim_tick.lock().now_ms as i64,
            );
            follower.run_line(set, cancel);
            let (lowest_before, latest, late, looks) = *stats.lock();
            assert_eq!(lowest_before, SET as f64);
            assert!(latest >= 0.0 && latest <= LATE_MS, "latest {latest}");
            // It has to go a little over now and then to find out, but not for long.
            assert!(late <= looks / 10 + 1, "late {late} of {looks}");
            assert_eq!(sim.lock().in_force(), SET);
        }
    }
}
