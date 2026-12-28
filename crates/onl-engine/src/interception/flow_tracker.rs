use crate::monitoring::{DnsDomainCache, TlsHello, TlsHelloStep, TlsSegment};
use chrono::{DateTime, Duration, Utc};
use onl_core::models::{ConnectionInfo, FlowKey, TransportProtocol};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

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

/// How long after a flow starts a lookup can still be the one it was opened for. Windows'
/// report of a lookup can come in after the first packets.
pub const NAMES_SETTLE_AFTER_MS: i64 = 5_000;
/// How long after a pause a flow can still take back the names it had before it.
pub const KEPT_FOR_MS: i64 = 15 * 60_000;

/// A flow, with the tick count its name was read at when that's known.
#[derive(Debug, Clone)]
struct Tracked {
    conn: ConnectionInfo,
    identified_at_ms: Option<i64>,
    serial: u64,
    /// The names the far end was looked up by when the flow was new.
    remote_names: Option<Vec<String>>,
    /// By the tick count, until when a newer lookup can still say what those names are.
    names_settle_at_ms: i64,
    /// The host name the app's TLS hello asked for, when no lookup had given the address one.
    hello_names: Option<Vec<String>>,
    /// Reads the first data the app sends for the TLS ClientHello host name. Null once done.
    tls_hello: Option<TlsHello>,
    /// The rule the connection was last counted for, so a rule counts connections not packets.
    counted_for: Option<Uuid>,
    /// The engine saw the connection open (a SYN), so with no name once names settle it's
    /// counted against the domain rules it fits apart from the name.
    name_unchecked: bool,
    /// The tick count and byte counts at the last live-rate sample.
    rate_sample_ms: i64,
    rate_sample_sent: i64,
    rate_sample_received: i64,
}

impl Tracked {
    fn is_tcp(&self) -> bool {
        self.conn.flow_key.protocol == TransportProtocol::Tcp
    }
}

/// What a flow had before a pause, for the flows open when the engine stopped.
#[derive(Debug, Clone)]
struct KeptFlow {
    process_id: u32,
    remote_names: Option<Vec<String>>,
    names_settle_at_ms: i64,
    hello_names: Option<Vec<String>>,
    counted_for: Option<Uuid>,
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
    kept: Mutex<HashMap<FlowKey, KeptFlow>>,
    kept_until_ms: Mutex<Option<i64>>,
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
            kept: Mutex::new(HashMap::new()),
            kept_until_ms: Mutex::new(None),
        }
    }

    fn take_kept(&self, flow_key: &FlowKey, process_id: u32, tick_ms: i64) -> Option<KeptFlow> {
        {
            let mut until_guard = self.kept_until_ms.lock();
            let Some(until) = *until_guard else { return None };
            if until == i64::MAX {
                *until_guard = Some(tick_ms + KEPT_FOR_MS);
            } else if tick_ms >= until {
                *until_guard = None;
                drop(until_guard);
                self.kept.lock().clear();
                return None;
            }
        }
        let mut kept = self.kept.lock();
        if kept.get(flow_key).is_some_and(|k| k.process_id == process_id) {
            kept.remove(flow_key)
        } else {
            None
        }
    }

    fn find_tracked<'a>(flows: &'a mut HashMap<FlowKey, Tracked>, flow_key: &FlowKey) -> Option<&'a mut Tracked> {
        let key = if flows.contains_key(flow_key) {
            *flow_key
        } else {
            FlowKey {
                protocol: flow_key.protocol,
                local_address: flow_key.remote_address,
                local_port: flow_key.remote_port,
                remote_address: flow_key.local_address,
                remote_port: flow_key.local_port,
            }
        };
        flows.get_mut(&key)
    }

    /// The names a flow's far end was looked up by when the flow was opened. A lookup's answer is
    /// only good for a minute or so, while a download can last for hours, and by then the address
    /// can have been looked up again under another name. So once the flow has names and is past
    /// `NAMES_SETTLE_AFTER_MS`, it keeps them. One still without a name by then goes by what the
    /// address is known as now and keeps none of it. A connection that said the name itself (TLS
    /// ClientHello) goes by that, and by a lookup only when it was for the same name.
    pub fn names_of(&self, flow_key: &FlowKey, cache: &DnsDomainCache, remote: IpAddr) -> Option<Vec<String>> {
        let tick = (self.tick_ms)();
        let mut flows = self.flows.lock();
        let Some(tracked) = Self::find_tracked(&mut flows, flow_key) else {
            return cache.lookup_domains(remote);
        };
        if tick >= tracked.names_settle_at_ms {
            return tracked
                .remote_names
                .clone()
                .or_else(|| tracked.hello_names.clone())
                .or_else(|| cache.lookup_domains(remote));
        }
        let mut looked = cache.lookup_domains(remote);
        if let Some(said) = &tracked.hello_names {
            if !looked
                .as_ref()
                .is_some_and(|names| names.iter().any(|n| n.eq_ignore_ascii_case(&said[0])))
            {
                looked = Some(said.clone());
            }
        }
        if looked.is_some() {
            tracked.remote_names = looked.clone();
        }
        tracked.remote_names.clone().or_else(|| looked)
    }

    /// Whether the flow is past `NAMES_SETTLE_AFTER_MS`, so one without a name had no lookup anyone saw.
    pub fn names_settled(&self, flow_key: &FlowKey) -> bool {
        let tick = (self.tick_ms)();
        let flows = self.flows.lock();
        match flows.get(flow_key) {
            Some(tracked) => tick >= tracked.names_settle_at_ms,
            None => true,
        }
    }

    /// Attaches a name the connection said itself (TLS SNI), used when no DNS lookup names it.
    pub fn set_hello_names(&self, flow_key: &FlowKey, names: Vec<String>) {
        let mut flows = self.flows.lock();
        if let Some(tracked) = Self::find_tracked(&mut flows, flow_key) {
            if !names.is_empty() {
                tracked.hello_names = Some(names);
                tracked.tls_hello = None;
            }
        }
    }

    /// Takes the next packet of a TCP connection's first data for the TLS ClientHello host name.
    /// Returns the name when this packet completed the hello and one was found. Only TCP flows
    /// look at data.
    pub fn read_tls_hello(&self, flow_key: &FlowKey, sequence: u32, data: &[u8]) -> Option<String> {
        if data.is_empty() {
            return None;
        }
        let mut flows = self.flows.lock();
        let tracked = Self::find_tracked(&mut flows, flow_key)?;
        if !tracked.is_tcp() {
            return None;
        }
        let hello = tracked.tls_hello.as_mut()?;
        let step = hello.read(
            &TlsSegment {
                sequence,
                payload_length: data.len(),
            },
            data,
        );
        match step {
            TlsHelloStep::NeedsMore => None,
            TlsHelloStep::Done(name) => {
                tracked.tls_hello = None;
                if let Some(name) = name {
                    tracked.hello_names = Some(vec![name.clone()]);
                    Some(name)
                } else {
                    None
                }
            }
        }
    }

    /// Whether this is the first packet of the connection that falls under `rule_id`, so a rule
    /// counts its connections and not their packets.
    pub fn is_first_under(&self, flow_key: &FlowKey, rule_id: Uuid) -> bool {
        let mut flows = self.flows.lock();
        let Some(tracked) = Self::find_tracked(&mut flows, flow_key) else {
            return false;
        };
        if tracked.counted_for == Some(rule_id) {
            return false;
        }
        let first = tracked.counted_for != Some(rule_id);
        tracked.counted_for = Some(rule_id);
        first
    }

    /// Marks a flow whose opening the engine saw (a SYN), so when its names settle without a
    /// name it can be counted against the domain rules it fits apart from the name.
    pub fn mark_name_unchecked(&self, flow_key: &FlowKey) {
        let mut flows = self.flows.lock();
        if let Some(tracked) = Self::find_tracked(&mut flows, flow_key) {
            tracked.name_unchecked = true;
        }
    }

    /// Whether this flow was marked unchecked and its names have settled; clears the mark so it
    /// is counted once.
    pub fn take_name_unchecked_settled(&self, flow_key: &FlowKey) -> bool {
        let tick = (self.tick_ms)();
        let mut flows = self.flows.lock();
        match Self::find_tracked(&mut flows, flow_key) {
            Some(tracked) if tracked.name_unchecked && tick >= tracked.names_settle_at_ms => {
                tracked.name_unchecked = false;
                true
            }
            _ => false,
        }
    }

    /// Drops every flow (engine pause), keeping what open flows were named so one still open
    /// afterwards keeps its rule. A flow that comes back within `KEPT_FOR_MS` takes back its names.
    pub fn clear(&self) {
        let mut flows = self.flows.lock();
        let mut kept = self.kept.lock();
        kept.clear();
        for (key, tracked) in flows.iter() {
            if tracked.conn.is_active() {
                kept.insert(
                    *key,
                    KeptFlow {
                        process_id: tracked.conn.process_id,
                        remote_names: tracked.remote_names.clone().or_else(|| tracked.hello_names.clone()),
                        names_settle_at_ms: tracked.names_settle_at_ms,
                        hello_names: tracked.hello_names.clone(),
                        counted_for: tracked.counted_for,
                    },
                );
            }
        }
        *self.kept_until_ms.lock() = if kept.is_empty() { None } else { Some(i64::MAX) };
        flows.clear();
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
        let kept = self.take_kept(&flow_key, process_id, now.tick_ms);
        let settle_at_ms = kept
            .as_ref()
            .map(|k| k.names_settle_at_ms)
            .unwrap_or(now.tick_ms + NAMES_SETTLE_AFTER_MS);
        let serial = {
            let mut next = self.serial.lock();
            *next += 1;
            *next
        };
        let stored = {
            let mut flows = self.flows.lock();
            let existing = flows.get(&flow_key).cloned();
            let (established_at, bytes_sent, bytes_received, closed_at) = match &existing {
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
            // Still open (or same process): it's the connection it was, whose names had their
            // time to settle. Closed and opened again, it can be for another name.
            let same_connection = kept.is_none()
                && existing.as_ref().is_some_and(|existing| {
                    existing.conn.is_active()
                        && (existing.conn.process_id == process_id
                            || matches!(existing.conn.process_id, 0 | 4))
                });
            let (remote_names, names_settle_at_ms, hello_names, tls_hello, counted_for, name_unchecked) =
                if same_connection {
                    let earlier = existing.as_ref().unwrap();
                    (
                        earlier.remote_names.clone(),
                        earlier.names_settle_at_ms,
                        earlier.hello_names.clone(),
                        earlier.tls_hello.clone(),
                        earlier.counted_for,
                        earlier.name_unchecked,
                    )
                } else {
                    let kept_names = kept.as_ref().and_then(|k| k.remote_names.clone());
                    let kept_hello = kept.as_ref().and_then(|k| k.hello_names.clone());
                    let kept_counted = kept.as_ref().and_then(|k| k.counted_for);
                    (
                        kept_names,
                        settle_at_ms,
                        kept_hello,
                        (flow_key.protocol == TransportProtocol::Tcp).then(TlsHello::new),
                        kept_counted,
                        false,
                    )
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
                    current_download_bytes_per_second: 0,
                    current_upload_bytes_per_second: 0,
                },
                identified_at_ms: named_at_ms,
                serial,
                remote_names,
                names_settle_at_ms,
                hello_names,
                tls_hello,
                counted_for,
                name_unchecked,
                rate_sample_ms: now.tick_ms,
                rate_sample_sent: bytes_sent,
                rate_sample_received: bytes_received,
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
            existing.conn.current_download_bytes_per_second = 0;
            existing.conn.current_upload_bytes_per_second = 0;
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

    /// Updates each tracked connection's live download and upload rate from the bytes it moved
    /// since the last sample. Meant to be called about once a second.
    pub fn sample_connection_rates(&self) {
        let now_ms = (self.tick_ms)();
        let mut flows = self.flows.lock();
        for tracked in flows.values_mut() {
            let elapsed_ms = now_ms.saturating_sub(tracked.rate_sample_ms);
            if elapsed_ms < 1_000 {
                continue;
            }
            let received = tracked.conn.bytes_received.saturating_sub(tracked.rate_sample_received).max(0);
            let sent = tracked.conn.bytes_sent.saturating_sub(tracked.rate_sample_sent).max(0);
            tracked.conn.current_download_bytes_per_second = received.saturating_mul(1_000) / elapsed_ms;
            tracked.conn.current_upload_bytes_per_second = sent.saturating_mul(1_000) / elapsed_ms;
            tracked.rate_sample_ms = now_ms;
            tracked.rate_sample_received = tracked.conn.bytes_received;
            tracked.rate_sample_sent = tracked.conn.bytes_sent;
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
    fn flow_names_settle_and_hold_for_the_life_of_the_connection() {
        let clock = Clock::new();
        let flows = clock.tracker();
        let cache = DnsDomainCache::new();
        let remote: IpAddr = "93.184.216.34".parse().unwrap();
        cache.record_mapping(remote, "first.example.com", Some(std::time::Duration::from_secs(60)));
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        // Within settle time the lookup is picked up and remembered.
        assert_eq!(
            flows.names_of(&key(1, 443), &cache, remote).as_deref(),
            Some(&["first.example.com".to_string()][..])
        );
        clock.advance_ms(NAMES_SETTLE_AFTER_MS + 1);
        assert!(flows.names_settled(&key(1, 443)));
        // Cache later learns another name for the same address; the connection keeps its own.
        cache.record_mapping(remote, "second.example.com", Some(std::time::Duration::from_secs(60)));
        assert_eq!(
            flows.names_of(&key(1, 443), &cache, remote).as_deref(),
            Some(&["first.example.com".to_string()][..])
        );
        // A new connection on other ports settles on the new name.
        flows.register_flow(key(2, 443), 7, "browser", None, None, None);
        clock.advance_ms(NAMES_SETTLE_AFTER_MS + 1);
        assert_eq!(
            flows.names_of(&key(2, 443), &cache, remote).as_deref(),
            Some(&["second.example.com".to_string()][..])
        );
    }

    #[test]
    fn tls_hello_name_is_used_when_no_lookup_was_seen() {
        let clock = Clock::new();
        let flows = clock.tracker();
        let cache = DnsDomainCache::new();
        let remote: IpAddr = "93.184.216.34".parse().unwrap();
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        // A minimal TLS ClientHello with SNI "site.example.com".
        let host = b"site.example.com";
        let mut ext_data = Vec::new();
        ext_data.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
        ext_data.push(0);
        ext_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext_data.extend_from_slice(host);
        let mut ext = vec![0u8, 0];
        ext.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ext_data);
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]);
        hello.extend_from_slice(&[1, 0]);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        let mut handshake = vec![1];
        handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        assert_eq!(flows.read_tls_hello(&key(1, 443), 100, &record).as_deref(), Some("site.example.com"));
        // No DNS lookup: the name the connection said itself is used.
        assert_eq!(
            flows.names_of(&key(1, 443), &cache, remote).as_deref(),
            Some(&["site.example.com".to_string()][..])
        );
        // UDP never reads TLS data.
        let mut udp = key(3, 443);
        udp.protocol = TransportProtocol::Udp;
        flows.register_flow(udp, 7, "browser", None, None, None);
        assert!(flows.read_tls_hello(&udp, 1, &record).is_none());
    }

    #[test]
    fn clearing_keeps_names_for_flows_that_go_on_after_a_pause() {
        let clock = Clock::new();
        let flows = clock.tracker();
        let cache = DnsDomainCache::new();
        let remote: IpAddr = "93.184.216.34".parse().unwrap();
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        flows.set_hello_names(&key(1, 443), vec!["long.example.com".to_string()]);
        flows.clear();
        assert!(flows.lookup_connection(key(1, 443)).is_none());
        clock.advance_ms(60_000);
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        // The names come back even without any DNS lookup.
        assert_eq!(
            flows.names_of(&key(1, 443), &cache, remote).as_deref(),
            Some(&["long.example.com".to_string()][..])
        );
        // After the kept window they're gone (the window runs from the first flow after the pause).
        flows.clear();
        flows.register_flow(key(2, 443), 7, "browser", None, None, None);
        clock.advance_ms(KEPT_FOR_MS + 1);
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        assert!(flows.names_of(&key(1, 443), &cache, remote).is_none());
    }

    #[test]
    fn is_first_under_counts_once_per_rule() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        let rule = uuid::Uuid::new_v4();
        assert!(flows.is_first_under(&key(1, 443), rule));
        assert!(!flows.is_first_under(&key(1, 443), rule));
        assert!(flows.is_first_under(&key(1, 443), uuid::Uuid::new_v4()));
    }

    #[test]
    fn name_unchecked_is_taken_once_names_settle() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(1, 443), 7, "browser", None, None, None);
        flows.mark_name_unchecked(&key(1, 443));
        assert!(!flows.take_name_unchecked_settled(&key(1, 443)));
        clock.advance_ms(NAMES_SETTLE_AFTER_MS + 1);
        assert!(flows.take_name_unchecked_settled(&key(1, 443)));
        assert!(!flows.take_name_unchecked_settled(&key(1, 443)));
        // A flow whose opening wasn't seen is never counted this way.
        flows.register_flow(key(2, 443), 7, "browser", None, None, None);
        clock.advance_ms(NAMES_SETTLE_AFTER_MS + 1);
        assert!(!flows.take_name_unchecked_settled(&key(2, 443)));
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

    #[test]
    fn connection_rates_come_from_bytes_between_samples() {
        let clock = Clock::new();
        let flows = clock.tracker();
        flows.register_flow(key(50000, 443), 7, "steam", None, None, None);
        flows.add_connection_bytes(key(50000, 443), 300, 700);
        clock.advance_ms(500);
        flows.sample_connection_rates();
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert_eq!(
            (conn.current_download_bytes_per_second, conn.current_upload_bytes_per_second),
            (0, 0),
            "less than a full sample window leaves the last rate"
        );
        clock.advance_ms(500);
        flows.sample_connection_rates();
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert_eq!(conn.current_download_bytes_per_second, 700);
        assert_eq!(conn.current_upload_bytes_per_second, 300);

        // No new bytes in the next window: the rate drops back to zero.
        clock.advance_ms(1_000);
        flows.sample_connection_rates();
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert_eq!(conn.current_download_bytes_per_second, 0);
        assert_eq!(conn.current_upload_bytes_per_second, 0);

        // A longer gap averages over the whole gap.
        flows.add_connection_bytes(key(50000, 443), 0, 500);
        clock.advance_ms(2_000);
        flows.sample_connection_rates();
        assert_eq!(
            flows.lookup_connection(key(50000, 443)).unwrap().current_download_bytes_per_second,
            250
        );

        // Re-registering the same flow resets the sample baseline, and closing clears the rates.
        flows.add_connection_bytes(key(50000, 443), 0, 900);
        clock.advance_ms(1_000);
        flows.register_flow(key(50000, 443), 7, "steam", None, None, None);
        flows.sample_connection_rates();
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert_eq!(conn.current_download_bytes_per_second, 0);
        flows.add_connection_bytes(key(50000, 443), 0, 600);
        clock.advance_ms(1_000);
        flows.sample_connection_rates();
        flows.unregister_flow(key(50000, 443));
        let conn = flows.lookup_connection(key(50000, 443)).unwrap();
        assert_eq!(conn.current_download_bytes_per_second, 0);
    }
}
