use chrono::{DateTime, Duration, Utc};
use onl_core::models::{ConnectionInfo, FlowKey};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

/// How far the system clock and the tick count may disagree before it counts as the clock
/// having been set. Windows time sync can step it a few seconds either way.
pub const CLOCK_SLACK_SECS: i64 = 5;

fn clock_slack() -> Duration {
    Duration::seconds(CLOCK_SLACK_SECS)
}

/// A cutoff is kept for a minute by the tick count. Names on their way in are microseconds old.
const FORGOTTEN_KEPT_MS: i64 = 60_000;

/// A forget's cutoff by the clock, and by the tick count when that's known, and when it was
/// made by both. `void_by_clock` is set once the clock is found to have gone back since: the
/// cutoff turns no name away by the clock from then on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ForgetMark {
    before: DateTime<Utc>,
    before_ms: Option<i64>,
    made_at: DateTime<Utc>,
    made_at_ms: i64,
    void_by_clock: bool,
}

/// A moment by the clock and by the tick count, read together.
#[derive(Debug, Clone, Copy)]
struct Instant {
    utc: DateTime<Utc>,
    tick_ms: i64,
}

/// A flow, with the tick count its name was read at when that's known.
#[derive(Debug, Clone)]
struct Tracked {
    conn: ConnectionInfo,
    identified_at_ms: Option<i64>,
    serial: u64,
}

impl Tracked {
    fn new(flow_key: FlowKey, process_id: u32, process_name: String, process_path: Option<String>) -> Self {
        Self {
            conn: ConnectionInfo {
                flow_key,
                process_id,
                process_name,
                process_path,
                established_at: Utc::now(),
                identified_at: Utc::now(),
                closed_at: None,
                bytes_sent: 0,
                bytes_received: 0,
            },
            identified_at_ms: None,
            serial: 0,
        }
    }
}

pub type FlowRegisteredHandler = Arc<dyn Fn(u32, &str, Option<&str>) + Send + Sync>;
pub type ForgettingProcessHandler = Arc<dyn Fn(u32, Option<DateTime<Utc>>, Option<i64>) + Send + Sync>;

pub struct FlowTracker {
    flows: Mutex<HashMap<FlowKey, Tracked>>,
    forgotten_before: Mutex<HashMap<u32, ForgetMark>>,
    utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    tick_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    flow_registered: Mutex<Vec<FlowRegisteredHandler>>,
    forgetting_process: Mutex<Vec<ForgettingProcessHandler>>,
    /// Runs between a name's first check against the forgotten processes and its flow going in.
    /// Tests forget the process there, where the forget's sweep can't see the flow.
    pub after_name_checked: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    serial: Mutex<u64>,
}

impl Default for FlowTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTracker {
    pub fn new() -> Self {
        Self::with_clock(Box::new(Utc::now), Box::new(crate::clock::monotonic_ms))
    }

    pub fn with_clock(
        utc_now: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
        tick_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            flows: Mutex::new(HashMap::new()),
            forgotten_before: Mutex::new(HashMap::new()),
            utc_now,
            tick_ms,
            flow_registered: Mutex::new(Vec::new()),
            forgetting_process: Mutex::new(Vec::new()),
            after_name_checked: Mutex::new(None),
            serial: Mutex::new(0),
        }
    }

    pub fn on_flow_registered(&self, handler: FlowRegisteredHandler) {
        self.flow_registered.lock().push(handler);
    }

    pub fn on_forgetting_process(&self, handler: ForgettingProcessHandler) {
        self.forgetting_process.lock().push(handler);
    }

    /// The tick count, then the clock, for a check. A thread held up between the two reads makes
    /// the clock look ahead, which no check minds.
    fn now(&self) -> Instant {
        let tick_ms = (self.tick_ms)();
        Instant {
            utc: (self.utc_now)(),
            tick_ms,
        }
    }

    pub fn register_flow(
        &self,
        flow_key: FlowKey,
        process_id: u32,
        process_name: &str,
        process_path: Option<&str>,
        identified_at: Option<DateTime<Utc>>,
        identified_at_tick_ms: Option<i64>,
    ) {
        let now = self.now();
        let registered_at = now.utc;
        let named_at = identified_at.unwrap_or(registered_at);
        // Named now, it's named by both. A name from before now has a tick count only if the caller had one.
        let named_at_ms = if identified_at.is_none() {
            Some(now.tick_ms)
        } else {
            identified_at_tick_ms
        };
        if self.forgotten(process_id, named_at, named_at_ms, now) {
            return;
        }
        if let Some(hook) = self.after_name_checked.lock().as_ref() {
            hook();
        }
        let serial = {
            let mut next = self.serial.lock();
            *next += 1;
            *next
        };
        let stored = {
            let mut flows = self.flows.lock();
            let (established_at, bytes_sent, bytes_received, closed_at) = match flows.get(&flow_key) {
                Some(existing) => {
                    // Not closed, even when the one it replaces was: the flow layer reports a
                    // flow established again on the same ports and every report is followed by
                    // a deleted event of its own.
                    (
                        if existing.conn.process_id == process_id {
                            existing.conn.established_at
                        } else {
                            registered_at
                        },
                        existing.conn.bytes_sent,
                        existing.conn.bytes_received,
                        None,
                    )
                }
                None => (registered_at, 0, 0, None),
            };
            let tracked = Tracked {
                conn: ConnectionInfo {
                    flow_key,
                    process_id,
                    process_name: process_name.to_string(),
                    process_path: process_path.map(str::to_string),
                    established_at,
                    identified_at: named_at,
                    closed_at,
                    bytes_sent,
                    bytes_received,
                },
                identified_at_ms: named_at_ms,
                serial,
            };
            flows.insert(flow_key, tracked.clone());
            tracked
        };
        // Forgotten while this went in, and missed by the forget's sweep of the flows. The clock
        // is read again, since a forget made while this thread was held up is newer than the
        // first read.
        if self.forgotten(process_id, named_at, named_at_ms, self.now()) {
            let mut flows = self.flows.lock();
            if flows.get(&flow_key).is_some_and(|current| current.serial == stored.serial) {
                flows.remove(&flow_key);
            }
            return;
        }
        let handlers = self.flow_registered.lock().clone();
        for handler in handlers {
            handler(process_id, process_name, process_path);
        }
    }

    fn forgotten(&self, process_id: u32, named_at: DateTime<Utc>, named_at_ms: Option<i64>, now: Instant) -> bool {
        let mut marks = self.forgotten_before.lock();
        let Some(mark) = marks.get(&process_id).cloned() else {
            return false;
        };
        if expired(&mark, now) {
            if marks.get(&process_id) == Some(&mark) {
                marks.remove(&process_id);
            }
            return false;
        }
        if let (Some(named_ms), Some(before_ms)) = (named_at_ms, mark.before_ms) {
            return named_ms < before_ms;
        }
        if mark.void_by_clock || !clock_held(&mark, now) {
            // One with a tick count still turns away the names that have one.
            if mark.before_ms.is_none() {
                if marks.get(&process_id) == Some(&mark) {
                    marks.remove(&process_id);
                }
            } else if !mark.void_by_clock {
                if marks.get(&process_id) == Some(&mark) {
                    let mut updated = mark.clone();
                    updated.void_by_clock = true;
                    marks.insert(process_id, updated);
                }
            }
            return false;
        }
        named_at < mark.before || named_at - now.utc > clock_slack()
    }

    pub fn unregister_flow(&self, flow_key: FlowKey) {
        // A flow that isn't here (never registered, or its process exited) stays gone: adding
        // it with no process would credit its last packets to process 0.
        let mut flows = self.flows.lock();
        if let Some(existing) = flows.get_mut(&flow_key) {
            existing.conn.closed_at = Some((self.utc_now)());
            // What it moved stays with it.
        }
    }

    /// Drops the process's flows named before `identified_before`, or all of them when it's None,
    /// and turns away names from before it that come in late. With
    /// `identified_before_tick_ms`, names that have a tick count go by that instead.
    pub fn forget_process(
        &self,
        process_id: u32,
        identified_before: Option<DateTime<Utc>>,
        identified_before_tick_ms: Option<i64>,
    ) {
        if let Some(cutoff) = identified_before {
            self.mark_forgotten(process_id, Some(cutoff), identified_before_tick_ms);
        }
        let handlers = self.forgetting_process.lock().clone();
        for handler in handlers {
            handler(process_id, identified_before, identified_before_tick_ms);
        }
        self.sweep(process_id, identified_before, identified_before_tick_ms);
    }

    /// Drops the flows of a process that exited while it was held, so no other process can have
    /// had its ID yet. Every flow of the ID goes, and one named before now that's registered
    /// afterwards is turned away.
    pub fn forget_held_process(&self, process_id: u32) {
        self.mark_forgotten(process_id, None, None);
        let handlers = self.forgetting_process.lock().clone();
        for handler in handlers {
            handler(process_id, None, None);
        }
        self.sweep(process_id, None, None);
    }

    /// Turns away names for `process_id` from before `before`, or from before now when it's None,
    /// for the next minute.
    fn mark_forgotten(&self, process_id: u32, before: Option<DateTime<Utc>>, before_ms: Option<i64>) {
        // The clock, then the tick count.
        let made_at = (self.utc_now)();
        let made_at_ms = (self.tick_ms)();
        let mut cutoff = before.unwrap_or(made_at);
        let cutoff_ms = if before.is_none() { Some(made_at_ms) } else { before_ms };
        // A cutoff well past the clock was taken before the clock went back. Held to it,
        // whatever gets the ID next would be turned away for the minute.
        if cutoff - made_at > clock_slack() {
            cutoff = made_at;
        }
        let mark = ForgetMark {
            before: cutoff,
            before_ms: cutoff_ms,
            made_at,
            made_at_ms,
            void_by_clock: false,
        };
        let now = self.now();
        let mut marks = self.forgotten_before.lock();
        marks.retain(|_, other| !(expired(other, now) || (other.before_ms.is_none() && !clock_held(other, now))));
        // Forgotten again, the later cutoff stays, kept for a minute from this forget.
        let merged = match marks.get(&process_id) {
            Some(earlier) => merged(earlier, mark, now),
            None => mark,
        };
        marks.insert(process_id, merged);
    }

    fn sweep(&self, process_id: u32, identified_before: Option<DateTime<Utc>>, identified_before_ms: Option<i64>) {
        let mut flows = self.flows.lock();
        flows.retain(|_, tracked| {
            if tracked.conn.process_id != process_id {
                return true;
            }
            match identified_before {
                None => false,
                Some(before) => !named_before(tracked, before, identified_before_ms),
            }
        });
    }

    pub fn lookup_process_id(&self, flow_key: FlowKey) -> Option<u32> {
        self.lookup_connection(flow_key).map(|c| c.process_id)
    }

    pub fn lookup_connection(&self, flow_key: FlowKey) -> Option<ConnectionInfo> {
        let flows = self.flows.lock();
        if let Some(connection) = flows.get(&flow_key) {
            return Some(connection.conn.clone());
        }
        let reversed = FlowKey {
            protocol: flow_key.protocol,
            local_address: flow_key.remote_address,
            local_port: flow_key.remote_port,
            remote_address: flow_key.local_address,
            remote_port: flow_key.local_port,
        };
        flows.get(&reversed).map(|c| c.conn.clone())
    }

    /// Adds traffic to the stored connection matching `flow_key` or its reverse. Adding to the
    /// copy returned by `lookup_connection` would not reach the tracker.
    pub fn add_connection_bytes(&self, flow_key: FlowKey, sent: i64, received: i64) {
        let mut flows = self.flows.lock();
        let key = if flows.contains_key(&flow_key) {
            flow_key
        } else {
            FlowKey {
                protocol: flow_key.protocol,
                local_address: flow_key.remote_address,
                local_port: flow_key.remote_port,
                remote_address: flow_key.local_address,
                remote_port: flow_key.local_port,
            }
        };
        if let Some(tracked) = flows.get_mut(&key) {
            tracked.conn.add_bytes_sent(sent);
            tracked.conn.add_bytes_received(received);
        }
    }

    /// The tick count the connection's process name was read at, for the traffic monitor.
    pub fn identified_at_tick_ms(&self, flow_key: FlowKey) -> Option<i64> {
        let flows = self.flows.lock();
        if let Some(tracked) = flows.get(&flow_key) {
            return tracked.identified_at_ms;
        }
        let reversed = FlowKey {
            protocol: flow_key.protocol,
            local_address: flow_key.remote_address,
            local_port: flow_key.remote_port,
            remote_address: flow_key.local_address,
            remote_port: flow_key.local_port,
        };
        flows.get(&reversed).and_then(|tracked| tracked.identified_at_ms)
    }

    pub fn get_active_connections(&self) -> Vec<ConnectionInfo> {
        self.flows
            .lock()
            .values()
            .filter(|c| c.conn.is_active())
            .map(|c| c.conn.clone())
            .collect()
    }

    pub fn get_connections_by_process(&self, process_id: u32) -> Vec<ConnectionInfo> {
        self.flows
            .lock()
            .values()
            .filter(|c| c.conn.process_id == process_id)
            .map(|c| c.conn.clone())
            .collect()
    }

    pub fn purge_stale(&self, max_age: Duration) {
        let cutoff = (self.utc_now)() - max_age;
        self.flows
            .lock()
            .retain(|_, tracked| !tracked.conn.closed_at.is_some_and(|closed| closed < cutoff));
    }
}

/// A cutoff is kept for a minute by the tick count.
fn expired(mark: &ForgetMark, now: Instant) -> bool {
    now.tick_ms - mark.made_at_ms >= FORGOTTEN_KEPT_MS
}

/// Whether the clock hasn't fallen back more than `CLOCK_SLACK` against the tick count since the
/// cutoff was made.
fn clock_held(mark: &ForgetMark, now: Instant) -> bool {
    let age = Duration::milliseconds(now.tick_ms - mark.made_at_ms);
    now.utc - mark.made_at >= age - clock_slack()
}

fn merged(earlier: &ForgetMark, mut mark: ForgetMark, now: Instant) -> ForgetMark {
    if expired(earlier, now) {
        return mark;
    }
    if !earlier.void_by_clock && clock_held(earlier, now) && earlier.before > mark.before {
        mark.before = earlier.before;
    }
    if let Some(earlier_ms) = earlier.before_ms {
        if mark.before_ms.is_none_or(|mark_ms| earlier_ms > mark_ms) {
            mark.before_ms = Some(earlier_ms);
        }
    }
    mark
}

/// By the tick count when the flow's name and the cutoff both have one, else by the clock.
fn named_before(tracked: &Tracked, before: DateTime<Utc>, before_ms: Option<i64>) -> bool {
    if let (Some(named_ms), Some(cutoff_ms)) = (tracked.identified_at_ms, before_ms) {
        named_ms < cutoff_ms
    } else {
        tracked.conn.identified_at < before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onl_core::models::TransportProtocol;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicI64, Ordering};

    fn key(local_port: u16, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            local_port,
            remote_address: IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)),
            remote_port,
        }
    }

    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_700_000_000 + secs, 0).unwrap()
    }

    struct Clock {
        utc: AtomicI64,
        tick: AtomicI64,
    }

    impl Clock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                utc: AtomicI64::new(1_700_000_000),
                tick: AtomicI64::new(100_000),
            })
        }

        fn tracker(self: &Arc<Self>) -> FlowTracker {
            let utc = self.clone();
            let tick = self.clone();
            FlowTracker::with_clock(
                Box::new(move || DateTime::<Utc>::from_timestamp(utc.utc.load(Ordering::SeqCst), 0).unwrap()),
                Box::new(move || tick.tick.load(Ordering::SeqCst)),
            )
        }

        fn utc(&self, secs: i64) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(secs, 0).unwrap()
        }

        fn now(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(self.utc.load(Ordering::SeqCst), 0).unwrap()
        }

        fn set_utc(&self, t: DateTime<Utc>) {
            self.utc.store(t.timestamp(), Ordering::SeqCst);
        }

        fn advance_ms(&self, ms: i64) {
            self.tick.fetch_add(ms, Ordering::SeqCst);
            self.utc.fetch_add(ms / 1000, Ordering::SeqCst);
        }
    }

    #[test]
    fn register_lookup_and_reverse() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(50000, 443), 7, "steam", Some(r"C:\steam.exe"), None, None);
        assert_eq!(flows.lookup_process_id(key(50000, 443)), Some(7));
        let reversed = FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: key(0, 0).remote_address,
            local_port: 443,
            remote_address: key(0, 0).local_address,
            remote_port: 50000,
        };
        assert_eq!(flows.lookup_process_id(reversed), Some(7));
        assert_eq!(flows.lookup_process_id(key(1, 2)), None);
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert_eq!(conn.process_name, "steam");
        assert_eq!(conn.established_at, ts(0));
        assert!(conn.is_active());
        assert_eq!(flows.get_active_connections().len(), 1);
        assert_eq!(flows.get_connections_by_process(7).len(), 1);
    }

    #[test]
    fn unregister_marks_closed_and_purges() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.unregister_flow(key(1, 2)); // never registered: adds nothing
        assert!(flows.get_active_connections().is_empty());
        flows.register_flow(key(50000, 443), 7, "steam", None, None, None);
        flows.unregister_flow(key(50000, 443));
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert!(!conn.is_active());
        assert!(flows.get_active_connections().is_empty());
        assert_eq!(flows.get_connections_by_process(7).len(), 1);
        clock.advance_ms(10_000);
        flows.purge_stale(Duration::seconds(5));
        assert!(flows.lookup_connection(key(50000, 443)).is_none());
    }

    #[test]
    fn flow_opened_again_on_same_ports_is_open_and_keeps_bytes_and_established() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(1, 443), 7, "steam", None, None, None);
        let established = flows.lookup_connection(key(1, 443)).unwrap().established_at;
        clock.advance_ms(5000);
        flows.unregister_flow(key(1, 443));
        clock.advance_ms(5000);
        flows.register_flow(key(1, 443), 7, "steam", None, None, None);
        let conn = flows.lookup_connection(key(1, 443)).unwrap();
        assert!(conn.is_active());
        assert_eq!(conn.established_at, established);
        clock.advance_ms(60_000);
        flows.purge_stale(Duration::seconds(5));
        assert!(flows.lookup_connection(key(1, 443)).is_some());
    }

    #[test]
    fn forget_drops_only_that_process() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(1, 443), 7, "steam", None, None, None);
        flows.register_flow(key(2, 443), 8, "zoom", None, None, None);
        let told = Arc::new(Mutex::new(Vec::new()));
        let told_clone = told.clone();
        flows.on_forgetting_process(Arc::new(move |pid, _, _| told_clone.lock().push(pid)));
        flows.forget_process(7, None, None);
        assert_eq!(*told.lock(), vec![7]);
        assert!(flows.lookup_process_id(key(1, 443)).is_none());
        assert_eq!(flows.lookup_process_id(key(2, 443)), Some(8));
    }

    #[test]
    fn late_name_before_cutoff_is_turned_away() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(1, 443), 7, "steam", None, None, None);
        // Process 7 exits; its ID goes to another process.
        flows.forget_process(7, Some(ts(0)), Some(100_000));
        // A name read before the forget arrives late and is turned away.
        flows.register_flow(key(2, 443), 7, "old", None, Some(ts(-1)), Some(99_000));
        assert!(flows.lookup_process_id(key(2, 443)).is_none());
        // A name read after the forget goes in.
        clock.advance_ms(1000);
        flows.register_flow(key(3, 443), 7, "new", None, Some(ts(1)), Some(101_000));
        assert_eq!(flows.lookup_process_id(key(3, 443)), Some(7));
    }

    #[test]
    fn forget_between_name_check_and_insert_is_honoured() {
        let clock = Clock::new();
        let flows = Arc::new(clock.tracker());
        let weak = Arc::downgrade(&flows);
        *flows.after_name_checked.lock() = Some(Box::new(move || {
            if let Some(flows) = weak.upgrade() {
                flows.forget_held_process(42);
            }
        }));
        // The name was read a moment before the process was let go, while the flow is inserted
        // only after the forget's sweep has already run.
        let named = clock.now();
        let named_tick = clock.tick.load(Ordering::SeqCst);
        clock.advance_ms(1000);
        flows.register_flow(key(1, 443), 42, "app", None, Some(named), Some(named_tick));
        assert!(flows.lookup_process_id(key(1, 443)).is_none());
    }

    #[test]
    fn forget_held_process_drops_everything_and_turns_away_late_names() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(1, 443), 7, "a", None, Some(ts(-100)), Some(0));
        flows.forget_held_process(7);
        assert!(flows.lookup_process_id(key(1, 443)).is_none());
        flows.register_flow(key(2, 443), 7, "a", None, Some(ts(-100)), Some(0));
        assert!(flows.lookup_process_id(key(2, 443)).is_none());
    }

    #[test]
    fn cutoff_is_kept_for_a_minute() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.forget_process(7, Some(ts(0)), Some(100_000));
        clock.advance_ms(59_000);
        flows.register_flow(key(1, 443), 7, "late", None, Some(ts(-1)), Some(99_000));
        assert!(flows.lookup_process_id(key(1, 443)).is_none());
        clock.advance_ms(2_000);
        flows.register_flow(key(2, 443), 7, "ok", None, Some(ts(-1)), Some(99_000));
        assert_eq!(flows.lookup_process_id(key(2, 443)), Some(7));
    }

    #[test]
    fn cutoff_taken_before_clock_went_back_turns_no_new_process_away() {
        let clock = Clock::new();
        let flows = clock.tracker();
        clock.set_utc(ts(1000)); // clock runs ahead of tick
        flows.forget_process(7, Some(ts(1000)), Some(100_000));
        clock.set_utc(ts(0)); // clock set back; tick steady
        // Clock-only name before cutoff would look old, but the cutoff is void by clock.
        flows.register_flow(key(1, 443), 7, "new", None, Some(ts(-100)), None);
        assert_eq!(flows.lookup_process_id(key(1, 443)), Some(7));
        // Putting the clock right again doesn't revive the cutoff.
        clock.set_utc(ts(2000));
        flows.register_flow(key(2, 443), 7, "new2", None, Some(ts(1500)), None);
        assert_eq!(flows.lookup_process_id(key(2, 443)), Some(7));
    }

    #[test]
    fn registering_flow_calls_listeners() {
        let clock = Clock::new();
        let flows = clock.tracker();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        flows.on_flow_registered(Arc::new(move |pid, name, path| {
            s.lock().push((pid, name.to_string(), path.map(str::to_string)));
        }));
        flows.register_flow(key(1, 443), 7, "steam", Some(r"C:\steam.exe"), None, None);
        assert_eq!(seen.lock().len(), 1);
        assert_eq!(seen.lock()[0], (7, "steam".to_string(), Some(r"C:\steam.exe".to_string())));
    }
}
