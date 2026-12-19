//! WinDivert's flow layer only reports flows established after the handle opens. Traffic on
//! connections an app already had open (a download in progress, a browser's kept-alive
//! connections, QUIC sockets) matched no flow, so the app never showed up and its limit never
//! applied. This keeps the owners of open sockets from the OS tables and adopts a flow for the
//! owner the first time a packet on an unknown flow passes through one of its sockets.

use super::flow_tracker::CLOCK_SLACK_SECS;
use super::os_socket_table::OpenSocket;
use super::packet_endpoints::PacketEndpoints;
use super::FlowTracker;
use crate::monitoring::held_process::START_STAMP_LAG_MS;
use crate::sys;
use chrono::{DateTime, Duration, Utc};
use onl_core::models::{FlowKey, TransportProtocol};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Weak};

pub const SYSTEM_PROCESS_ID: u32 = 4;
/// How often a process whose start can't be read is named again.
pub const UNREADABLE_NAMED_EVERY_MS: i64 = 60_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub name: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SocketKey {
    protocol: TransportProtocol,
    address: IpAddr,
    port: u16,
}

#[derive(Debug, Clone)]
struct Owner {
    process_id: u32,
    identity: ProcessIdentity,
    started_at: Option<i64>,
    identified_at: DateTime<Utc>,
    identified_at_ms: i64,
}

#[derive(Debug, Clone, Copy)]
struct Stamp {
    utc: DateTime<Utc>,
    tick_ms: i64,
}

pub type ReadSocketsFn = Arc<dyn Fn() -> Vec<OpenSocket> + Send + Sync>;
pub type IdentifyFn = Arc<dyn Fn(u32) -> ProcessIdentity + Send + Sync>;
pub type StartedAtFn = Arc<dyn Fn(u32) -> Option<i64> + Send + Sync>;
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;
pub type UtcNowFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;
pub type TickMsFn = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct SocketOwners {
    flow_tracker: Arc<FlowTracker>,
    read_sockets: ReadSocketsFn,
    identify: IdentifyFn,
    started_at: StartedAtFn,
    clock: ClockFn,
    utc_now: UtcNowFn,
    tick_ms: TickMsFn,
    adopted: Mutex<HashMap<FlowKey, (SocketKey, u32)>>,
    refresh_lock: Mutex<()>,
    owners: RwLock<Arc<HashMap<SocketKey, Owner>>>,
    last_read_started: AtomicI64,
}

pub struct RegisterEstablished {
    pub registered: bool,
    pub process_id: u32,
    pub identity: ProcessIdentity,
}

impl SocketOwners {
    pub fn new(
        flow_tracker: &Arc<FlowTracker>,
        read_sockets: ReadSocketsFn,
        identify: IdentifyFn,
        started_at: StartedAtFn,
        clock: Option<ClockFn>,
        utc_now: Option<UtcNowFn>,
        tick_ms: Option<TickMsFn>,
    ) -> Arc<Self> {
        let owners = Arc::new(Self {
            flow_tracker: flow_tracker.clone(),
            read_sockets,
            identify,
            started_at,
            clock: clock.unwrap_or_else(|| Arc::new(qpc_ticks)),
            utc_now: utc_now.unwrap_or_else(|| Arc::new(Utc::now)),
            tick_ms: tick_ms.unwrap_or_else(|| Arc::new(crate::clock::monotonic_ms)),
            adopted: Mutex::new(HashMap::new()),
            refresh_lock: Mutex::new(()),
            owners: RwLock::new(Arc::new(HashMap::new())),
            last_read_started: AtomicI64::new(i64::MIN),
        });
        let weak: Weak<SocketOwners> = Arc::downgrade(&owners);
        flow_tracker.on_forgetting_process(Arc::new(move |pid, before, before_ms| {
            if let Some(this) = weak.upgrade() {
                this.forget(pid, before, before_ms);
            }
        }));
        owners
    }

    fn now(&self) -> Stamp {
        let tick_ms = (self.tick_ms)();
        Stamp {
            utc: (self.utc_now)(),
            tick_ms,
        }
    }

    pub fn adopted_flow_count(&self) -> usize {
        self.adopted.lock().len()
    }

    /// Reads the socket tables again and ends adopted flows whose socket closed or changed hands.
    pub fn refresh(&self) {
        let _guard = self.refresh_lock.lock();
        self.refresh_locked();
    }

    fn refresh_if_older_than(&self, timestamp: i64) {
        if self.last_read_started.load(Ordering::SeqCst) > timestamp {
            return;
        }
        let _guard = self.refresh_lock.lock();
        if self.last_read_started.load(Ordering::SeqCst) <= timestamp {
            self.refresh_locked();
        }
    }

    fn refresh_locked(&self) {
        self.last_read_started.store((self.clock)(), Ordering::SeqCst);
        let read_at = self.now();
        let known: HashMap<u32, Owner> = {
            let owners = self.owners.read();
            let mut known = HashMap::new();
            for owner in owners.values() {
                known.entry(owner.process_id).or_insert_with(|| owner.clone());
            }
            known
        };

        let mut named: HashMap<u32, Owner> = HashMap::new();
        let mut owners: HashMap<SocketKey, Owner> = HashMap::new();
        for socket in (self.read_sockets)() {
            let key = SocketKey {
                protocol: socket.protocol,
                address: normalize(socket.local_address),
                port: socket.local_port,
            };
            if owners.contains_key(&key) {
                continue;
            }
            let owner = named
                .entry(socket.process_id)
                .or_insert_with(|| self.name(socket.process_id, &known, read_at))
                .clone();
            owners.insert(key, owner);
        }
        *self.owners.write() = Arc::new(owners);
        let snapshot = self.owners.read().clone();

        let adopted: Vec<(FlowKey, (SocketKey, u32))> = self
            .adopted
            .lock()
            .iter()
            .map(|(key, value)| (*key, *value))
            .collect();
        for (flow_key, (socket, process_id)) in adopted {
            if snapshot.get(&socket).is_some_and(|owner| owner.process_id == process_id) {
                continue;
            }
            self.flow_tracker.unregister_flow(flow_key);
            self.adopted.lock().remove(&flow_key);
        }
    }

    /// The name the last read gave the ID, while the process that has it started when that one did.
    fn name(&self, process_id: u32, known: &HashMap<u32, Owner>, read_at: Stamp) -> Owner {
        // Read before the name, so a process that takes the ID in between is named again next time.
        let started_at = (self.started_at)(process_id);
        let now = self.now();
        if let Some(last) = known.get(&process_id) {
            if started_at.is_some() && last.started_at == started_at {
                let stamp = no_later_than(read_at, now);
                let mut updated = last.clone();
                updated.identified_at = stamp.utc;
                updated.identified_at_ms = stamp.tick_ms;
                return updated;
            }
            if started_at.is_none()
                && last.started_at.is_none()
                && Duration::milliseconds(now.tick_ms - last.identified_at_ms) < Duration::milliseconds(UNREADABLE_NAMED_EVERY_MS)
            {
                return last.clone();
            }
        }
        let named = named_at(read_at, started_at, now);
        Owner {
            process_id,
            identity: (self.identify)(process_id),
            started_at,
            identified_at: named.utc,
            identified_at_ms: named.tick_ms,
        }
    }

    /// Drops the sockets of a process that exited. Sockets a read found after `identified_before`
    /// are the next process's, and stay.
    pub fn forget(&self, process_id: u32, identified_before: Option<DateTime<Utc>>, identified_before_tick_ms: Option<i64>) {
        let _guard = self.refresh_lock.lock();
        let current = self.owners.read().clone();
        if current
            .values()
            .any(|owner| stale(owner, process_id, identified_before, identified_before_tick_ms))
        {
            let kept: HashMap<SocketKey, Owner> = current
                .iter()
                .filter(|(_, owner)| !stale(owner, process_id, identified_before, identified_before_tick_ms))
                .map(|(key, owner)| (*key, owner.clone()))
                .collect();
            *self.owners.write() = Arc::new(kept);
        }
    }

    /// Registers a flow the flow layer reported as established and says who it went to. A System
    /// (PID 4) report is checked against the socket tables, read again when they are older than
    /// the event.
    pub fn register_established(&self, flow_key: &FlowKey, reported_process_id: u32, event_timestamp: i64) -> RegisterEstablished {
        let mut process_id = reported_process_id;
        if reported_process_id == SYSTEM_PROCESS_ID {
            if let Some(owner) = self.try_find_real_owner(flow_key, event_timestamp) {
                process_id = owner.process_id;
                let identity = owner.identity.clone();
                self.flow_tracker.register_flow(
                    *flow_key,
                    process_id,
                    &identity.name,
                    identity.path.as_deref(),
                    Some(owner.identified_at),
                    Some(owner.identified_at_ms),
                );
                return RegisterEstablished {
                    registered: true,
                    process_id,
                    identity,
                };
            }
            if let Some(known) = self.flow_tracker.lookup_connection(*flow_key) {
                if known.is_active()
                    && known.flow_key == *flow_key
                    && known.process_id != 0
                    && known.process_id != SYSTEM_PROCESS_ID
                {
                    return RegisterEstablished {
                        registered: false,
                        process_id,
                        identity: ProcessIdentity::default(),
                    };
                }
            }
        }
        // Named as of the event: the flow layer saw the process own the flow then.
        let identified_at = self.event_time(event_timestamp);
        let identity = (self.identify)(process_id);
        self.flow_tracker.register_flow(
            *flow_key,
            process_id,
            &identity.name,
            identity.path.as_deref(),
            Some(identified_at.utc),
            Some(identified_at.tick_ms),
        );
        RegisterEstablished {
            registered: true,
            process_id,
            identity,
        }
    }

    /// When an event stamped `event_timestamp` on the flow layer's clock happened, by the clock
    /// and the tick count, counted back from now. Now when the stamp isn't in the past.
    fn event_time(&self, event_timestamp: i64) -> Stamp {
        let clock = (self.clock)();
        let now = self.now();
        if clock <= event_timestamp {
            return now;
        }
        let waited = ticks_to_duration(clock - event_timestamp);
        Stamp {
            utc: now.utc - waited,
            tick_ms: now.tick_ms - waited.num_milliseconds(),
        }
    }

    fn try_find_real_owner(&self, flow_key: &FlowKey, event_timestamp: i64) -> Option<Owner> {
        let found = self
            .try_find_owner(flow_key.protocol, flow_key.local_address, flow_key.local_port)
            .map(|(_, owner)| owner);
        let owner = match found {
            Some(owner) => owner,
            None => {
                self.refresh_if_older_than(event_timestamp);
                self.try_find_owner(flow_key.protocol, flow_key.local_address, flow_key.local_port)
                    .map(|(_, owner)| owner)?
            }
        };
        (owner.process_id != SYSTEM_PROCESS_ID).then_some(owner)
    }

    /// Registers a flow for a packet the tracker doesn't know when its local socket has a known
    /// owner. Returns false when no open socket matches.
    pub fn try_adopt(&self, packet_key: &FlowKey, is_outbound: bool) -> bool {
        let ends = PacketEndpoints::from(packet_key, is_outbound);
        let Some((socket, owner)) = self.try_find_owner(packet_key.protocol, ends.local_address, ends.local_port) else {
            return false;
        };
        let flow_key = FlowKey {
            protocol: packet_key.protocol,
            local_address: ends.local_address,
            local_port: ends.local_port,
            remote_address: ends.remote_address,
            remote_port: ends.remote_port,
        };
        // Named as of the read, which can be 30 seconds old.
        self.flow_tracker.register_flow(
            flow_key,
            owner.process_id,
            &owner.identity.name,
            owner.identity.path.as_deref(),
            Some(owner.identified_at),
            Some(owner.identified_at_ms),
        );
        self.adopted.lock().insert(flow_key, (socket, owner.process_id));
        true
    }

    /// Tries the exact address first, then the wildcard a socket bound to every address reports,
    /// then the IPv6 wildcard of a dual-stack socket that also carries IPv4.
    fn try_find_owner(&self, protocol: TransportProtocol, address: IpAddr, port: u16) -> Option<(SocketKey, Owner)> {
        let owners = self.owners.read().clone();
        let mut socket = SocketKey { protocol, address, port };
        if let Some(owner) = owners.get(&socket) {
            return Some((socket, owner.clone()));
        }
        if address.is_ipv4() {
            socket = SocketKey {
                protocol,
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port,
            };
            if let Some(owner) = owners.get(&socket) {
                return Some((socket, owner.clone()));
            }
        }
        socket = SocketKey {
            protocol,
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port,
        };
        owners.get(&socket).map(|owner| (socket, owner.clone()))
    }
}

/// Dual-stack sockets list IPv4 peers as IPv4-mapped IPv6; packets carry plain IPv4.
fn normalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn no_later_than(named: Stamp, now: Stamp) -> Stamp {
    if named.utc - now.utc > Duration::seconds(CLOCK_SLACK_SECS) {
        now
    } else {
        named
    }
}

/// When a new owner counts as named. The read's start, unless the process started after it (while
/// the tables were being read): a name is never older than its process.
fn named_at(read_at: Stamp, started_at: Option<i64>, now: Stamp) -> Stamp {
    let mut named = read_at;
    if let Some(started) = started_at.filter(|s| *s > 0) {
        let started_utc = DateTime::<Utc>::from_timestamp_millis(sys::filetime_to_unix_ms(started))
            .unwrap_or(now.utc)
            + Duration::milliseconds(START_STAMP_LAG_MS);
        if started_utc > named.utc {
            // By the tick count, as far past the read as by the clock, and no later than now.
            let started_ms = read_at.tick_ms + (started_utc - read_at.utc).num_milliseconds();
            named = Stamp {
                utc: started_utc,
                tick_ms: started_ms.min(now.tick_ms),
            };
        }
        let _ = started;
    }
    no_later_than(named, now)
}

fn stale(owner: &Owner, process_id: u32, identified_before: Option<DateTime<Utc>>, identified_before_tick_ms: Option<i64>) -> bool {
    if owner.process_id != process_id {
        return false;
    }
    match identified_before {
        None => true,
        Some(before) => match identified_before_tick_ms {
            Some(cutoff_ms) => owner.identified_at_ms < cutoff_ms,
            None => owner.identified_at < before,
        },
    }
}

pub fn qpc_ticks() -> i64 {
    let mut value = 0i64;
    unsafe {
        sys::QueryPerformanceCounter(&mut value);
    }
    value
}

pub fn qpc_frequency() -> i64 {
    static FREQ: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *FREQ.get_or_init(|| {
        let mut value = 0i64;
        unsafe {
            sys::QueryPerformanceFrequency(&mut value);
        }
        if value <= 0 {
            1
        } else {
            value
        }
    })
}

fn ticks_to_duration(ticks: i64) -> Duration {
    let freq = qpc_frequency().max(1);
    let nanos = (ticks as i128 * 1_000_000_000i128 / freq as i128) as i64;
    Duration::nanoseconds(nanos.max(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(pid_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            local_port: pid_port,
            remote_address: IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)),
            remote_port: 443,
        }
    }

    struct Fix {
        tracker: Arc<FlowTracker>,
        owners: Arc<SocketOwners>,
        sockets: Arc<Mutex<Vec<OpenSocket>>>,
        clock: Arc<AtomicI64>,
        tick: Arc<AtomicI64>,
        utc: Arc<AtomicI64>,
    }

    fn fixture() -> Fix {
        let tracker = Arc::new(FlowTracker::new());
        let sockets = Arc::new(Mutex::new(Vec::new()));
        let clock = Arc::new(AtomicI64::new(1_000_000));
        let tick = Arc::new(AtomicI64::new(50_000));
        let utc = Arc::new(AtomicI64::new(1_700_000_000));
        let s = sockets.clone();
        let c = clock.clone();
        let t = tick.clone();
        let u = utc.clone();
        let owners = SocketOwners::new(
            &tracker,
            Arc::new(move || s.lock().clone()),
            Arc::new(|pid| ProcessIdentity { name: format!("app{pid}"), path: Some(format!(r"C:\Apps\app{pid}.exe")) }),
            Arc::new(|pid| (pid != 4).then_some(pid as i64 * 1000)),
            Some(Arc::new(move || c.load(Ordering::SeqCst))),
            Some(Arc::new(move || DateTime::<Utc>::from_timestamp(u.load(Ordering::SeqCst), 0).unwrap())),
            Some(Arc::new(move || t.load(Ordering::SeqCst))),
        );
        Fix { tracker, owners, sockets, clock, tick, utc }
    }

    fn tcp(port: u16, pid: u32) -> OpenSocket {
        OpenSocket {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            local_port: port,
            process_id: pid,
        }
    }

    #[test]
    fn adopts_flow_from_open_socket_and_closes_it_when_socket_goes() {
        let f = fixture();
        f.sockets.lock().push(tcp(50000, 7));
        f.owners.refresh();
        assert!(f.owners.try_adopt(&key(50000), true));
        let conn = f.tracker.lookup_connection(key(50000)).unwrap();
        assert_eq!(conn.process_id, 7);
        assert_eq!(conn.process_name, "app7");
        assert_eq!(f.owners.adopted_flow_count(), 1);

        // Socket table still lists it: flow stays.
        f.owners.refresh();
        assert!(f.tracker.lookup_connection(key(50000)).unwrap().is_active());

        // Socket gone: adopted flow is unregistered (closed).
        f.sockets.lock().clear();
        f.owners.refresh();
        assert!(!f.tracker.lookup_connection(key(50000)).unwrap().is_active());
        assert_eq!(f.owners.adopted_flow_count(), 0);
    }

    #[test]
    fn system_report_is_resolved_to_the_real_socket_owner() {
        let f = fixture();
        f.sockets.lock().push(tcp(50000, 9));
        f.owners.refresh();
        let result = f.owners.register_established(&key(50000), SYSTEM_PROCESS_ID, 999_000);
        assert!(result.registered);
        assert_eq!(result.process_id, 9);
        assert_eq!(result.identity.name, "app9");
        assert_eq!(f.tracker.lookup_process_id(key(50000)), Some(9));
    }

    #[test]
    fn wildcard_and_dual_stack_sockets_match() {
        let f = fixture();
        f.sockets.lock().push(OpenSocket {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 8080,
            process_id: 3,
        });
        f.sockets.lock().push(OpenSocket {
            protocol: TransportProtocol::Tcp,
            local_address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            local_port: 9090,
            process_id: 4,
        });
        f.owners.refresh();
        assert!(f.owners.try_adopt(&key(8080), true));
        assert!(f.owners.try_adopt(&key(9090), true));
        assert_eq!(f.tracker.lookup_process_id(key(8080)), Some(3));
        assert_eq!(f.tracker.lookup_process_id(key(9090)), Some(4));
    }

    #[test]
    fn forgetting_process_drops_its_sockets_for_late_packets() {
        let f = fixture();
        f.sockets.lock().push(tcp(50000, 7));
        f.owners.refresh();
        f.owners.forget(7, None, None);
        assert!(!f.owners.try_adopt(&key(50000), true));
        // Others stay.
        f.sockets.lock().push(tcp(50001, 8));
        f.owners.refresh();
        f.owners.forget(7, None, None);
        assert!(f.owners.try_adopt(&key(50001), true));
    }

    #[test]
    fn packet_endpoints_swap_sides_for_inbound() {
        let k = key(50000);
        let out = PacketEndpoints::from(&k, true);
        assert_eq!(out.local_port, 50000);
        assert_eq!(out.remote_port, 443);
        let inbound = PacketEndpoints::from(&k, false);
        assert_eq!(inbound.local_port, 443);
        assert_eq!(inbound.remote_port, 50000);
    }
}
