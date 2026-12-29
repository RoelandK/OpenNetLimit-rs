//! The WinDivert packet interceptor: diverts TCP/UDP packets on the network (and forward)
//! layers, attributes each to its owning process through the flow layer and OS socket tables,
//! applies rules and rate limits, and reinjects or drops them.

use super::cancel_token::{CancelToken, CancelledError};
use super::driver_preflight::{DriverPreflight, PreflightError, sleep_interruptible};
use super::driver_unloader::DriverUnloader;
use super::flow_tracker::FlowTracker;
use super::lookup_port_tunnels::LookupPortTunnels;
use super::packet_endpoints::PacketEndpoints;
use super::packet_scheduler::{PacketLine, PacketScheduler, PacketTraffic, MAX_DELAY_MS};
use super::socket_owners::{SocketOwners, SYSTEM_PROCESS_ID};
use super::transition_servers;
use super::tunnel_adapters::{Side, TunnelAdapters};
use super::udp_fragments::UdpFragments;
use super::windivert::{
    default_driver_folder, driver_folder, WinDivertCallError, WinDivertHandle, MTU_MAX, QUEUE_LENGTH_MAX, QUEUE_SIZE_MAX,
    WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE,
};
use super::windivert_address::{
    flow_key_of_address, WinDivertAddress, WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED,
};
use super::windivert_driver_service::DriverService;
use super::windivert_open_exception::{
    WinDivertLayer, WinDivertOpenException, WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF,
};
use super::windows_vpn_servers::WindowsVpnServers;
use crate::monitoring::connection_logger::{ConnectionLogEntry, ConnectionLogger};
use crate::monitoring::dns_domain_cache::DnsDomainCache;
use crate::monitoring::process_token;
use crate::monitoring::protected_processes::{ProcessProtection, ProtectedProcesses, TokenCheck};
use crate::monitoring::{ServiceHostsSource, TrafficMonitor, UrlCapture};
use crate::rate_limiting::pc_limit_scope::PcLimitScope;
use crate::rate_limiting::{HostPrograms, ProcessRateLimiter};
use crate::rules::{AskGate, RuleEngine, Verdict};
use chrono::Utc;
use onl_core::models::{
    BandwidthRule, ConnectionInfo, FamilyHead, FlowKey, OpenConnection, RuleAction, RuleDirection, TrafficScope,
    TransportProtocol,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// The Flow layer only reports events, so WinDivert requires it to be opened as a passive
/// observer with both Sniff and RecvOnly. Any other combination makes WinDivertOpen fail with
/// ERROR_INVALID_PARAMETER (87).
pub const FLOW_LAYER_FLAGS: u64 = WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY;
/// The Network layer diverts packets so they can be delayed or dropped, then reinjected.
pub const NETWORK_LAYER_FLAGS: u64 = 0;
/// The forward layer diverts what the PC routes for others, so it can be held to the whole-PC limit.
pub const FORWARD_LAYER_FLAGS: u64 = 0;

/// What the network and forward handles take: everything but DHCP (UDP between 68 and 67, or
/// 67 at both ends for a relay) and DHCPv6 (between 546 and 547). Taken and put back, even
/// unchanged, those can fail to arrive, and then the PC can't get or renew its address
/// (basil00/WinDivert#320). Anything else on one of those ports, such as a VPN server on UDP
/// 67, is taken like the rest. A test on a port fails for a packet that isn't UDP, so those
/// are let in by name first. WinDivert reads "not" only in front of a single test, so each
/// pair is spelled out as either port being another one.
pub const PACKET_FILTER: &str = "not udp or ((udp.SrcPort != 68 or udp.DstPort != 67) and (udp.SrcPort != 67 or (udp.DstPort != 68 and udp.DstPort != 67)) and (udp.SrcPort != 546 or udp.DstPort != 547) and (udp.SrcPort != 547 or udp.DstPort != 546))";

/// What packets no process owns are charged as. No process has this ID, since Windows hands out
/// multiples of four.
pub const UNOWNED_TRAFFIC_ID: u32 = u32::MAX;

/// The wait of a packet that takes the place of one dropped from its queue.
const IN_A_DROPPED_PLACE: Duration = Duration::MAX;

/// Largest queue the driver allows.
pub const NETWORK_QUEUE_LENGTH: u64 = QUEUE_LENGTH_MAX;
pub const NETWORK_QUEUE_BYTES: u64 = QUEUE_SIZE_MAX;

/// Number of packets/events received or injected in one WinDivert RecvEx/SendEx batch.
pub const NETWORK_BATCH_SIZE: usize = 64;
pub const FLOW_BATCH_SIZE: usize = 64;
pub const NETWORK_BUFFER_BYTES: usize = NETWORK_BATCH_SIZE * MTU_MAX;

const SOCKET_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const DNS_PORT: u16 = 53;
const DNS_PORT_I32: i32 = 53;
const ICMP: i32 = 1;
const ICMP_V6: i32 = 58;
/// The biggest DNS answer sent over UDP without fragmenting.
pub const LOOKUP_PAYLOAD_MAX: i32 = 1232;

pub type CountryLookupFn = Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

/// Which limits a packet waits for: the whole-PC limit, its app's own, both or neither.
/// `uses_whole_pc` is one that waits for neither and still counts toward the whole-PC limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketLimits {
    pub whole_pc: bool,
    pub app: bool,
    pub uses_whole_pc: bool,
}

impl PacketLimits {
    pub fn any(&self) -> bool {
        self.whole_pc || self.app
    }
}

/// What happens to a packet once it's charged to its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketFate {
    Send,
    Delay,
    Drop,
}

/// The packet's flow, its payload, and whether it's a TCP FIN or RST, which has to keep its
/// place behind the data sent before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub flow_key: FlowKey,
    pub payload_length: i32,
    pub payload_start: usize,
    pub payload_end: usize,
    pub closes_flow: bool,
    /// The TCP sequence number, for reading a TLS ClientHello across segments; None for UDP.
    pub tcp_sequence: Option<u32>,
    /// TCP SYN (the connection's opening packet).
    pub tcp_syn: bool,
}

impl ParsedPacket {
    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.payload_start..self.payload_end]
    }
}

/// What a batch reinjects: `count` cleanly split packets in its first `bytes` bytes, then a
/// remainder the slicer couldn't split, which goes untouched in a send of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeptPackets {
    pub bytes: usize,
    pub count: usize,
    pub remainder_bytes: usize,
    pub remainder_count: usize,
}

/// Errors from starting the interceptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    Cancelled,
    Preflight(String),
    Open(WinDivertOpenException),
    Call(WinDivertCallError),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Cancelled => f.write_str("The operation was cancelled."),
            StartError::Preflight(message) => f.write_str(message),
            StartError::Open(error) => write!(f, "{error}"),
            StartError::Call(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Snapshot of the interceptor's live counters and pause state, for the service/IPC layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterceptorStatus {
    pub running: bool,
    pub opened: bool,
    pub paused: bool,
    pub packets_blocked: i64,
    pub packets_delayed: i64,
    pub packets_dropped: i64,
    pub packets_sent: i64,
    pub connection_log_entries: usize,
    pub dns_cache_entries: usize,
}

struct OpenHandles {
    flow: WinDivertHandle,
    network: WinDivertHandle,
    forward: Option<WinDivertHandle>,
}

struct ThreadHandles {
    flow: Option<JoinHandle<()>>,
    network: Option<JoinHandle<()>>,
    forward: Option<JoinHandle<()>>,
    refresh: Option<JoinHandle<()>>,
}

struct Inner {
    flows: Arc<FlowTracker>,
    rate_limiter: ProcessRateLimiter,
    rule_engine: Arc<RuleEngine>,
    traffic_monitor: Arc<TrafficMonitor>,
    service_hosts: Arc<dyn ServiceHostsSource>,
    ask_gate: Option<Arc<AskGate>>,
    country_lookup: Option<CountryLookupFn>,
    socket_owners: Arc<SocketOwners>,
    tunnel_adapters: Arc<TunnelAdapters>,
    lookup_port_tunnels: LookupPortTunnels,
    udp_fragments: Mutex<UdpFragments>,
    dns_cache: Arc<DnsDomainCache>,
    connection_log: ConnectionLogger,
    url_capture: UrlCapture,
    scheduler: Arc<PacketScheduler>,
    forward_scheduler: Arc<PacketScheduler>,
    driver_service: Arc<dyn DriverService>,
    preflight: DriverPreflight,
    lifecycle: Mutex<()>,
    opened: AtomicBool,
    is_running: AtomicBool,
    total_blocked: AtomicI64,
    /// When each blocked TCP flow last had its connection closed, so it is done once, not per packet.
    closed_blocked: Mutex<HashMap<FlowKey, Instant>>,
    cancel: Mutex<Option<CancelToken>>,
    handles: Mutex<Option<OpenHandles>>,
    threads: Mutex<Option<ThreadHandles>>,
}

/// A small interface for the service layer to control and query the packet interceptor.
pub trait PacketInterceptor: Send + Sync {
    fn start(&self) -> Result<(), StartError>;
    fn stop(&self);
    fn is_running(&self) -> bool;
    fn is_open(&self) -> bool;
    fn is_paused(&self) -> bool;
    fn total_blocked(&self) -> i64;
    fn total_delayed(&self) -> i64;
    fn total_dropped(&self) -> i64;
    fn total_sent(&self) -> i64;
    fn status(&self) -> InterceptorStatus;
    fn get_recent_connection_log(&self, max_count: usize) -> Vec<ConnectionLogEntry>;
    fn get_open_connections(&self, process_id: Option<u32>) -> Vec<OpenConnection>;
    /// Closes one open TCP connection now. False when the interceptor can't (not running, or the
    /// connection isn't open under that process).
    fn close_connection(&self, _connection: &OpenConnection) -> bool {
        false
    }
}

/// The WinDivert packet interceptor. Cheap to clone (`Arc` inside); all clones share state.
#[derive(Clone)]
pub struct WinDivertInterceptor {
    inner: Arc<Inner>,
}

impl PacketInterceptor for WinDivertInterceptor {
    fn start(&self) -> Result<(), StartError> {
        WinDivertInterceptor::start(self)
    }
    fn stop(&self) {
        WinDivertInterceptor::stop(self)
    }
    fn is_running(&self) -> bool {
        WinDivertInterceptor::is_running(self)
    }
    fn is_open(&self) -> bool {
        WinDivertInterceptor::is_open(self)
    }
    fn is_paused(&self) -> bool {
        WinDivertInterceptor::is_paused(self)
    }
    fn total_blocked(&self) -> i64 {
        WinDivertInterceptor::total_blocked(self)
    }
    fn total_delayed(&self) -> i64 {
        WinDivertInterceptor::total_delayed(self)
    }
    fn total_dropped(&self) -> i64 {
        WinDivertInterceptor::total_dropped(self)
    }
    fn total_sent(&self) -> i64 {
        WinDivertInterceptor::total_sent(self)
    }
    fn status(&self) -> InterceptorStatus {
        WinDivertInterceptor::status(self)
    }
    fn get_recent_connection_log(&self, max_count: usize) -> Vec<ConnectionLogEntry> {
        WinDivertInterceptor::get_recent_connection_log(self, max_count)
    }
    fn get_open_connections(&self, process_id: Option<u32>) -> Vec<OpenConnection> {
        WinDivertInterceptor::get_open_connections(self, process_id)
    }
    fn close_connection(&self, connection: &OpenConnection) -> bool {
        WinDivertInterceptor::close_connection(self, connection)
    }
}

impl WinDivertInterceptor {
    /// Creates an interceptor using the default `TunnelAdapters::new()` and a `SocketOwners`
    /// backed by the real OS socket tables and process image lookups.
    ///
    /// `driver_service` is what `DriverPreflight` uses to inspect/repair the shared WinDivert
    /// driver service; pass `Arc::new(WindowsDriverService::new())` in the service.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        flows: Arc<FlowTracker>,
        rate_limiter: ProcessRateLimiter,
        rule_engine: Arc<RuleEngine>,
        traffic_monitor: Arc<TrafficMonitor>,
        driver_service: Arc<dyn DriverService>,
        service_hosts: Arc<dyn ServiceHostsSource>,
        ask_gate: Option<Arc<AskGate>>,
        country_lookup: Option<CountryLookupFn>,
    ) -> Self {
        Self::with_tunnel_adapters(
            flows,
            rate_limiter,
            rule_engine,
            traffic_monitor,
            driver_service,
            service_hosts,
            Arc::new(TunnelAdapters::new()),
            ask_gate,
            country_lookup,
        )
    }

    /// Convenience constructor for the service: uses `WindowsDriverService::new()` for the
    /// driver preflight. Pass the engine's shared components; `ask_gate` and `country_lookup`
    /// are optional.
    pub fn for_service(
        flows: Arc<FlowTracker>,
        rate_limiter: ProcessRateLimiter,
        rule_engine: Arc<RuleEngine>,
        traffic_monitor: Arc<TrafficMonitor>,
        service_hosts: Arc<dyn ServiceHostsSource>,
        ask_gate: Option<Arc<AskGate>>,
        country_lookup: Option<CountryLookupFn>,
    ) -> Self {
        Self::new(
            flows,
            rate_limiter,
            rule_engine,
            traffic_monitor,
            Arc::new(super::windivert_driver_service::WindowsDriverService::new()),
            service_hosts,
            ask_gate,
            country_lookup,
        )
    }

    /// Full constructor allowing injected `TunnelAdapters` (used by tests).
    #[allow(clippy::too_many_arguments)]
    pub fn with_tunnel_adapters(
        flows: Arc<FlowTracker>,
        rate_limiter: ProcessRateLimiter,
        rule_engine: Arc<RuleEngine>,
        traffic_monitor: Arc<TrafficMonitor>,
        driver_service: Arc<dyn DriverService>,
        service_hosts: Arc<dyn ServiceHostsSource>,
        tunnel_adapters: Arc<TunnelAdapters>,
        ask_gate: Option<Arc<AskGate>>,
        country_lookup: Option<CountryLookupFn>,
    ) -> Self {
        let socket_owners = SocketOwners::new(
            &flows,
            Arc::new(|| match crate::interception::os_socket_table::read() {
                Ok(sockets) => sockets,
                Err(error) => {
                    eprintln!("Reading the socket tables failed: {error}");
                    Vec::new()
                }
            }),
            Arc::new(|process_id| {
                let (name, path) = crate::monitoring::process_image::identify(process_id);
                let name = if name.is_empty() {
                    format!("PID-{process_id}")
                } else {
                    name
                };
                crate::interception::socket_owners::ProcessIdentity { name, path }
            }),
            Arc::new(crate::monitoring::held_process::started_at),
            None,
            None,
            None,
        );
        let inner = Arc::new(Inner {
            flows,
            rate_limiter,
            rule_engine,
            traffic_monitor,
            service_hosts,
            ask_gate,
            country_lookup,
            socket_owners,
            tunnel_adapters,
            lookup_port_tunnels: LookupPortTunnels::new(),
            udp_fragments: Mutex::new(UdpFragments::new()),
            dns_cache: Arc::new(DnsDomainCache::new()),
            connection_log: ConnectionLogger::new(),
            url_capture: UrlCapture::new(),
            scheduler: PacketScheduler::new(),
            forward_scheduler: PacketScheduler::new(),
            driver_service: driver_service.clone(),
            preflight: DriverPreflight::new(driver_service),
            lifecycle: Mutex::new(()),
            opened: AtomicBool::new(false),
            is_running: AtomicBool::new(false),
            total_blocked: AtomicI64::new(0),
            closed_blocked: Mutex::new(HashMap::new()),
            cancel: Mutex::new(None),
            handles: Mutex::new(None),
            threads: Mutex::new(None),
        });
        // A process that has gone gives up the packets still waiting in a queue of its own.
        {
            let weak = Arc::downgrade(&inner);
            inner.flows.on_forgetting_process(Arc::new(
                move |process_id, identified_before, _| {
                    if let Some(inner) = weak.upgrade() {
                        inner.rate_limiter.clear_app(process_id);
                        if identified_before.is_none() {
                            inner.scheduler.remove_process(process_id);
                        }
                    }
                },
            ));
        }
        // Packets that waited for a limit are counted as they leave the queue, not when they
        // start waiting, so one that is dropped on the way is never counted.
        for scheduler in [&inner.scheduler, &inner.forward_scheduler] {
            let flows = inner.flows.clone();
            let monitor = inner.traffic_monitor.clone();
            scheduler.set_leaving(Arc::new(move |traffic: &PacketTraffic, is_outbound: bool| {
                let Some(snapshot) = traffic.connection.as_ref() else {
                    return;
                };
                let flow_key = snapshot.flow_key;
                let connection = flows.lookup_connection(flow_key).unwrap_or_else(|| snapshot.clone());
                if is_outbound {
                    flows.add_connection_bytes(flow_key, traffic.bytes as i64, 0);
                } else {
                    flows.add_connection_bytes(flow_key, 0, traffic.bytes as i64);
                }
                let named_at_ms = flows.identified_at_tick_ms(flow_key);
                monitor.record_bytes(
                    connection.process_id,
                    &connection.process_name,
                    traffic.bytes,
                    is_outbound,
                    connection.process_path.as_deref(),
                    Some(connection.identified_at),
                    named_at_ms,
                    traffic.scope,
                    traffic.repeated,
                );
                if traffic.is_internet {
                    monitor.record_internet_bytes(traffic.wire_bytes, is_outbound);
                }
            }));
        }
        Self { inner }
    }

    /// Starts the three WinDivert loops (flow, network, forward) and the socket-table refresh
    /// timer. Blocking only for opening the handles; the loops run on background threads.
    pub fn start(&self) -> Result<(), StartError> {
        Inner::start(&self.inner)
    }

    /// Stops the loops, shuts down receives, joins the threads, flushes the schedulers and
    /// closes the WinDivert handles. Safe to call when not running.
    pub fn stop(&self) {
        Inner::stop(&self.inner)
    }

    pub fn is_running(&self) -> bool {
        self.inner.is_running.load(Ordering::SeqCst)
    }

    /// Whether the handles are open (from a successful start until stop closes them). The packet
    /// loops clear `is_running` when they give up after repeated errors, while the handles stay
    /// open until `stop`.
    pub fn is_open(&self) -> bool {
        self.inner.opened.load(Ordering::SeqCst)
    }

    /// True when the interceptor is stopped and not holding any handles (the pause state the
    /// service reports after stopping and unloading the driver).
    pub fn is_paused(&self) -> bool {
        !self.is_running() && !self.is_open()
    }

    pub fn total_blocked(&self) -> i64 {
        self.inner.total_blocked.load(Ordering::SeqCst)
    }

    pub fn total_delayed(&self) -> i64 {
        self.inner.scheduler.total_delayed() + self.inner.forward_scheduler.total_delayed()
    }

    pub fn total_dropped(&self) -> i64 {
        self.inner.scheduler.total_dropped() + self.inner.forward_scheduler.total_dropped()
    }

    pub fn total_sent(&self) -> i64 {
        self.inner.scheduler.total_sent() + self.inner.forward_scheduler.total_sent()
    }

    pub fn packets_blocked(&self) -> i64 {
        self.total_blocked()
    }

    pub fn packets_delayed(&self) -> i64 {
        self.total_delayed()
    }

    pub fn packets_dropped(&self) -> i64 {
        self.total_dropped()
    }

    pub fn packets_sent(&self) -> i64 {
        self.total_sent()
    }

    pub fn status(&self) -> InterceptorStatus {
        InterceptorStatus {
            running: self.is_running(),
            opened: self.is_open(),
            paused: self.is_paused(),
            packets_blocked: self.total_blocked(),
            packets_delayed: self.total_delayed(),
            packets_dropped: self.total_dropped(),
            packets_sent: self.total_sent(),
            connection_log_entries: self.inner.connection_log.count(),
            dns_cache_entries: self.inner.dns_cache.count(),
        }
    }

    pub fn scheduler(&self) -> &Arc<PacketScheduler> {
        &self.inner.scheduler
    }

    pub fn forward_scheduler(&self) -> &Arc<PacketScheduler> {
        &self.inner.forward_scheduler
    }

    pub fn connection_log(&self) -> &ConnectionLogger {
        &self.inner.connection_log
    }

    pub fn url_capture(&self) -> &UrlCapture {
        &self.inner.url_capture
    }

    pub fn dns_cache(&self) -> &DnsDomainCache {
        &self.inner.dns_cache
    }

    /// The DNS cache shared with out-of-band name sources such as the ETW DNS watcher.
    pub fn shared_dns_cache(&self) -> Arc<DnsDomainCache> {
        self.inner.dns_cache.clone()
    }

    pub fn preflight(&self) -> &DriverPreflight {
        &self.inner.preflight
    }

    /// Builds a `DriverUnloader` using the interceptor's driver service for pause/unload flows.
    pub fn driver_unloader(&self) -> DriverUnloader {
        DriverUnloader::new(self.inner.driver_service.clone())
    }

    pub fn source_address(&self) -> Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync> {
        match &self.inner.country_lookup {
            Some(lookup) => lookup.clone(),
            None => Arc::new(|_| None),
        }
    }

    pub fn get_recent_connection_log(&self, max_count: usize) -> Vec<ConnectionLogEntry> {
        self.inner.connection_log.get_recent(max_count)
    }

    /// Open connections, newest first, with the name each remote end was looked up by.
    pub fn get_open_connections(&self, process_id: Option<u32>) -> Vec<OpenConnection> {
        let own_pid = std::process::id();
        let mut connections = match process_id {
            Some(id) => self.inner.flows.get_connections_by_process(id),
            None => self.inner.flows.get_active_connections(),
        };
        connections.retain(|connection| connection.process_id != own_pid);
        open_connections(connections, &self.inner.dns_cache)
    }

    /// Closes one open TCP connection now (1.3.1): Windows closes its TCB so both the app and the
    /// far end hear it is over, and the flow is forgotten so the open list drops it at once.
    pub fn close_connection(&self, connection: &OpenConnection) -> bool {
        if !self.is_running() {
            return false;
        }
        let (Ok(local), Ok(remote)) = (
            connection.local_address.parse::<IpAddr>(),
            connection.remote_address.parse::<IpAddr>(),
        ) else {
            return false;
        };
        if !connection.protocol.eq_ignore_ascii_case("Tcp") {
            return false;
        }
        let flow = FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: local,
            local_port: connection.local_port as u16,
            remote_address: remote,
            remote_port: connection.remote_port as u16,
        };
        let Some(open) = self.inner.flows.lookup_connection(flow) else {
            return false;
        };
        if !open.is_active() || open.process_id != connection.process_id {
            return false;
        }
        close_in_windows(&open.flow_key);
        self.inner.flows.unregister_flow(open.flow_key);
        true
    }



    /// Processes one captured network packet. Returns true if the packet should be reinjected
    /// immediately in the current SendEx batch, or false if it was dropped or queued for delay.
    pub fn process_network_packet(&self, packet: &[u8], addr: &WinDivertAddress) -> bool {
        self.inner.process_network_packet(packet, addr)
    }

    /// Processes one packet the PC routes for someone else (forward layer).
    pub fn process_forward_packet(&self, packet: &[u8], addr: &WinDivertAddress) -> bool {
        self.inner.process_forward_packet(packet, addr)
    }
}

/// The open ones, newest first, with the name each remote end was looked up by.
pub fn open_connections<I>(connections: I, dns_cache: &DnsDomainCache) -> Vec<OpenConnection>
where
    I: IntoIterator<Item = ConnectionInfo>,
{
    let mut active: Vec<ConnectionInfo> = connections.into_iter().filter(|c| c.is_active()).collect();
    active.sort_by(|a, b| b.established_at.cmp(&a.established_at));
    active
        .into_iter()
        .map(|c| OpenConnection {
            process_id: c.process_id,
            protocol: protocol_enum_name(c.flow_key.protocol).to_string(),
            local_address: c.flow_key.local_address.to_string(),
            local_port: c.flow_key.local_port as i32,
            remote_address: c.flow_key.remote_address.to_string(),
            remote_port: c.flow_key.remote_port as i32,
            remote_host: dns_cache.lookup_domain(c.flow_key.remote_address),
            remote_ip_name: None,
            bytes_received: c.bytes_received,
            bytes_sent: c.bytes_sent,
            current_download_bytes_per_second: c.current_download_bytes_per_second,
            current_upload_bytes_per_second: c.current_upload_bytes_per_second,
            established_at: c.established_at,
        })
        .collect()
}

fn protocol_enum_name(protocol: TransportProtocol) -> &'static str {
    match protocol {
        TransportProtocol::Tcp => "Tcp",
        TransportProtocol::Udp => "Udp",
        TransportProtocol::Other => "Other",
    }
}

fn protocol_name(protocol: TransportProtocol) -> &'static str {
    protocol_enum_name(protocol)
}

impl Inner {
    fn start(self: &Arc<Self>) -> Result<(), StartError> {
        let _lifecycle = self.lifecycle.lock();
        if self.opened.load(Ordering::SeqCst) {
            return Ok(());
        }
        // Set before launching tasks to prevent a racing stop from returning early while tasks
        // are starting.
        self.opened.store(true, Ordering::SeqCst);
        self.is_running.store(true, Ordering::SeqCst);
        let cancel = CancelToken::new();
        *self.cancel.lock() = Some(cancel.clone());

        let result = self.try_start(&cancel);
        if let Err(error) = result {
            cancel.cancel();
            if let Some(cancel_token) = self.cancel.lock().take() {
                cancel_token.cancel();
            }
            self.scheduler.detach();
            self.forward_scheduler.detach();
            self.handles.lock().take();
            self.threads.lock().take();
            self.is_running.store(false, Ordering::SeqCst);
            self.opened.store(false, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }

    fn try_start(self: &Arc<Self>, cancel: &CancelToken) -> Result<(), StartError> {
        if let Some(waited) = self
            .preflight
            .wait_while_driver_is_changing(cancel)
            .map_err(|error| match error {
                PreflightError::Cancelled => StartError::Cancelled,
                PreflightError::StillStarting(message) => StartError::Preflight(message),
            })?
        {
            eprintln!("{waited}");
        }

        let flow_handle = self
            .preflight
            .open_loading_driver(
                || WinDivertHandle::open("true", WinDivertLayer::Flow, 0, FLOW_LAYER_FLAGS),
                || {
                    let folder = driver_folder();
                    let folder = if folder.as_os_str().is_empty() {
                        default_driver_folder()
                    } else {
                        folder
                    };
                    folder.to_string_lossy().into_owned()
                },
            )
            .map_err(StartError::Open)?;

        let network_handle = WinDivertHandle::open(PACKET_FILTER, WinDivertLayer::Network, 0, NETWORK_LAYER_FLAGS)
            .map_err(StartError::Open)?;
        network_handle
            .set_param(WINDIVERT_PARAM_QUEUE_LENGTH, NETWORK_QUEUE_LENGTH)
            .map_err(StartError::Call)?;
        network_handle
            .set_param(WINDIVERT_PARAM_QUEUE_SIZE, NETWORK_QUEUE_BYTES)
            .map_err(StartError::Call)?;

        let forward_handle = match WinDivertHandle::open(PACKET_FILTER, WinDivertLayer::NetworkForward, 0, FORWARD_LAYER_FLAGS) {
            Ok(handle) => {
                let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, NETWORK_QUEUE_LENGTH);
                let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, NETWORK_QUEUE_BYTES);
                Some(handle)
            }
            Err(error) => {
                eprintln!(
                    "Opening WinDivert's forward layer failed, so routed traffic won't count toward the whole-PC limit: {error}"
                );
                None
            }
        };

        let network_sender_handle = network_handle.clone();
        self.scheduler
            .set_sender(Arc::new(move |packets: &[u8], addrs: &[WinDivertAddress]| {
                if let Err(error) = network_sender_handle.send_ex(packets, addrs) {
                    panic!("{error}");
                }
            }))
            .map_err(|error| StartError::Preflight(error.to_string()))?;
        if let Some(forward) = &forward_handle {
            let forward_sender_handle = forward.clone();
            self.forward_scheduler
                .set_sender(Arc::new(move |packets: &[u8], addrs: &[WinDivertAddress]| {
                    if let Err(error) = forward_sender_handle.send_ex(packets, addrs) {
                        panic!("{error}");
                    }
                }))
                .map_err(|error| StartError::Preflight(error.to_string()))?;
        }

        let flow_thread_handle = flow_handle.clone();
        let network_thread_handle = network_handle.clone();
        let forward_thread_handle = forward_handle.clone();
        *self.handles.lock() = Some(OpenHandles {
            flow: flow_handle,
            network: network_handle,
            forward: forward_handle,
        });

        let flow_thread = {
            let inner = self.clone();
            let cancel = cancel.clone();
            let scheduler_handle = flow_thread_handle;
            std::thread::Builder::new()
                .name("OpenNetLimit.FlowLoop".to_string())
                .spawn(move || inner.flow_loop(scheduler_handle, cancel))
                .ok()
        };
        let network_thread = {
            let inner = self.clone();
            let cancel = cancel.clone();
            let scheduler = self.scheduler.clone();
            let handle = network_thread_handle;
            std::thread::Builder::new()
                .name("OpenNetLimit.NetworkLoop".to_string())
                .spawn(move || inner.packet_loop(handle, scheduler, true, "NetworkLoop", cancel))
                .ok()
        };
        let forward_thread = forward_thread_handle.map(|handle| {
            let inner = self.clone();
            let cancel = cancel.clone();
            let scheduler = self.forward_scheduler.clone();
            std::thread::Builder::new()
                .name("OpenNetLimit.ForwardLoop".to_string())
                .spawn(move || inner.packet_loop(handle, scheduler, false, "ForwardLoop", cancel))
                .ok()
        });
        let refresh_thread = {
            let inner = self.clone();
            let cancel = cancel.clone();
            std::thread::Builder::new()
                .name("OpenNetLimit.SocketRefresh".to_string())
                .spawn(move || inner.refresh_loop(cancel))
                .ok()
        };
        *self.threads.lock() = Some(ThreadHandles {
            flow: flow_thread,
            network: network_thread,
            forward: forward_thread.flatten(),
            refresh: refresh_thread,
        });
        Ok(())
    }

    fn stop(self: &Arc<Self>) {
        let _lifecycle = self.lifecycle.lock();
        if !self.opened.load(Ordering::SeqCst) {
            return;
        }
        if let Some(cancel) = self.cancel.lock().take() {
            cancel.cancel();
        }
        // The loops wait inside RecvEx, which never sees cancellation. Shutting down receive
        // makes a waiting RecvEx return once its queue is empty.
        if let Some(handles) = self.handles.lock().as_ref() {
            for result in [
                handles.network.shutdown_recv(),
                handles.flow.shutdown_recv(),
            ] {
                if let Err(error) = result {
                    eprintln!("Stopping WinDivert receive failed: {error}");
                }
            }
            if let Some(forward) = &handles.forward {
                if let Err(error) = forward.shutdown_recv() {
                    eprintln!("Stopping WinDivert receive failed: {error}");
                }
            }
        }
        if let Some(threads) = self.threads.lock().take() {
            for thread in [threads.network, threads.forward, threads.flow, threads.refresh].into_iter().flatten() {
                let _ = thread.join();
            }
        }
        // Detached, not disposed, so a later start can attach the new handle.
        self.scheduler.detach();
        self.forward_scheduler.detach();
        self.handles.lock().take();
        self.is_running.store(false, Ordering::SeqCst);
        self.opened.store(false, Ordering::SeqCst);
    }

    /// Called by a loop that can't go on. A handle nobody reads from still takes every packet,
    /// which cuts the PC off, so all of them stop taking packets and traffic goes by unfiltered
    /// until the engine is started again.
    fn give_up(&self, name: &str) {
        self.is_running.store(false, Ordering::SeqCst);
        if let Some(cancel) = self.cancel.lock().as_ref() {
            cancel.cancel();
        }
        if let Some(handles) = self.handles.lock().as_ref() {
            let _ = handles.network.shutdown_recv();
            let _ = handles.flow.shutdown_recv();
            if let Some(forward) = &handles.forward {
                let _ = forward.shutdown_recv();
            }
        }
        eprintln!("{name}: too many consecutive errors, stopping");
    }

    fn flow_loop(self: &Arc<Self>, handle: WinDivertHandle, cancel: CancelToken) {
        let mut addrs = vec![WinDivertAddress::default(); FLOW_BATCH_SIZE];
        let mut consecutive_errors = 0i32;
        while !cancel.is_cancelled() {
            match handle.recv_ex(None, &mut addrs) {
                Ok((_, addr_count)) => {
                    consecutive_errors = 0;
                    let count = addr_count.min(addrs.len());
                    for addr in addrs.iter().take(count) {
                        let addr = *addr;
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            self.handle_flow_event(&addr);
                        }));
                        if result.is_err() {
                            eprintln!("Handling a flow event failed");
                        }
                    }
                }
                Err(error) => {
                    if cancel.is_cancelled() {
                        break;
                    }
                    consecutive_errors += 1;
                    eprintln!("FlowLoop error ({consecutive_errors}): {error}");
                    if consecutive_errors >= 10 {
                        self.give_up("FlowLoop");
                        break;
                    }
                    let delay = Duration::from_millis((consecutive_errors as u64 * 100).min(1000));
                    if sleep_interruptible(delay, &cancel).is_err() {
                        break;
                    }
                }
            }
        }
    }

    fn handle_flow_event(&self, addr: &WinDivertAddress) {
        let flow_key = flow_key_of_address(addr);
        if addr.event() == WINDIVERT_EVENT_FLOW_ESTABLISHED {
            let registered = self
                .socket_owners
                .register_established(&flow_key, addr.flow_process_id(), addr.timestamp());
            if !registered.registered {
                return;
            }
            if registered.process_id == std::process::id() {
                return;
            }
            self.connection_log.log(ConnectionLogEntry {
                timestamp: Utc::now(),
                process_id: registered.process_id,
                process_name: registered.identity.name,
                action: "Established".to_string(),
                protocol: protocol_name(flow_key.protocol).to_string(),
                local_endpoint: format!("{}:{}", flow_key.local_address, addr.flow_local_port()),
                remote_endpoint: format!("{}:{}", flow_key.remote_address, addr.flow_remote_port()),
                remote_domain: self.dns_cache.lookup_domain(flow_key.remote_address),
                remote_ip_name: None,
                rule_name: None,
            });
        } else if addr.event() == WINDIVERT_EVENT_FLOW_DELETED {
            self.flows.unregister_flow(flow_key);
        }
    }

    fn refresh_loop(self: &Arc<Self>, cancel: CancelToken) {
        let mut next = Instant::now();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            if Instant::now() >= next {
                let refreshed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.socket_owners.refresh();
                }));
                if refreshed.is_err() {
                    eprintln!("Reading the socket tables failed");
                }
                self.service_hosts.refresh();
                next = Instant::now() + SOCKET_REFRESH_INTERVAL;
            }
            let mut remaining = next.saturating_duration_since(Instant::now());
            while !remaining.is_zero() {
                if cancel.is_cancelled() {
                    return;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(25)));
                remaining = next.saturating_duration_since(Instant::now());
            }
        }
    }

    /// Receives a handle's packets in batches, handles each, and sends on the ones that go now.
    fn packet_loop(
        self: &Arc<Self>,
        handle: WinDivertHandle,
        scheduler: Arc<PacketScheduler>,
        network_layer: bool,
        name: &str,
        cancel: CancelToken,
    ) {
        let mut buffer = vec![0u8; NETWORK_BUFFER_BYTES];
        let mut addrs = vec![WinDivertAddress::default(); NETWORK_BATCH_SIZE];
        let mut consecutive_errors = 0i32;
        while !cancel.is_cancelled() {
            match handle.recv_ex(Some(&mut buffer), &mut addrs) {
                Ok((total_bytes, total_packets)) => {
                    consecutive_errors = 0;
                    let total_packets = total_packets.min(addrs.len());
                    if total_bytes == 0 || total_packets == 0 {
                        continue;
                    }
                    let mut should_send_now = |packet: &[u8], addr: &WinDivertAddress| -> Result<bool, String> {
                        let inner = self;
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            if network_layer {
                                inner.process_network_packet(packet, addr)
                            } else {
                                inner.process_forward_packet(packet, addr)
                            }
                        })) {
                            Ok(send) => Ok(send),
                            Err(_) => Err("handling the packet panicked".to_string()),
                        }
                    };
                    let mut on_error = |message: String| {
                        scheduler.record_drop();
                        eprintln!("Handling a packet failed, so it was dropped: {message}");
                    };
                    let mut send = |packets: &[u8], addrs: &[WinDivertAddress]| -> Result<(), String> {
                        handle.send_ex(packets, addrs).map(|_| ()).map_err(|e| e.to_string())
                    };
                    let result = handle_batch(
                        &mut buffer,
                        total_bytes,
                        &mut addrs,
                        total_packets,
                        &mut should_send_now,
                        &mut on_error,
                        &mut send,
                        &scheduler,
                    );
                    if result.lost > 0 {
                        scheduler.record_drops(result.lost);
                        eprintln!(
                            "Reinjecting packets failed, {} or more lost: {}",
                            result.lost,
                            result.send_error.unwrap_or_default()
                        );
                    }
                }
                Err(error) => {
                    if cancel.is_cancelled() {
                        break;
                    }
                    consecutive_errors += 1;
                    eprintln!("{name} error ({consecutive_errors}): {error}");
                    if consecutive_errors >= 10 {
                        self.give_up(name);
                        break;
                    }
                    let delay = Duration::from_millis((consecutive_errors as u64 * 100).min(1000));
                    if sleep_interruptible(delay, &cancel).is_err() {
                        break;
                    }
                }
            }
        }
    }

    fn process_network_packet(&self, packet: &[u8], addr: &WinDivertAddress) -> bool {
        let mut parsed = parse_packet(packet);
        if let Some(readable) = parsed.as_ref() {
            self.udp_fragments.lock().saw(packet, readable.flow_key);
        } else {
            let found = self.udp_fragments.lock().try_find(packet);
            if let Some((datagram, part_length)) = found {
                parsed = Some(ParsedPacket {
                    flow_key: datagram,
                    payload_length: part_length,
                    payload_start: 0,
                    payload_end: 0,
                    closes_flow: false,
                    tcp_sequence: None,
                    tcp_syn: false,
                });
            }
        }
        let Some(parsed) = parsed else {
            // ESP, GRE or IP in IP sent on a real adapter is a VPN's encrypted side, which
            // nothing here counts. What crosses its tunnel has to count there instead.
            self.tunnel_adapters
                .saw_unparsed(packet, addr.network_if_index(), addr.outbound());
            return self.charge_unparsed(&self.scheduler, packet, addr, false);
        };

        let flow_key = parsed.flow_key;
        let payload_length = parsed.payload_length;
        let closes_flow = parsed.closes_flow;
        let is_outbound = addr.outbound();
        let header_bytes = header_bytes(packet.len(), payload_length as usize);
        let flow_id = flow_id_of(&flow_key);

        // Lookups and their answers are read before attribution: lookups usually go out from
        // the DNS Client service, not the app, and domain rules need them either way.
        try_cache_dns_response(&self.dns_cache, &flow_key, is_outbound, parsed.payload(packet));

        let endpoints = PacketEndpoints::from(&flow_key, is_outbound);
        let mut connection = self.flows.lookup_connection(flow_key);
        if connection.is_none() && self.socket_owners.try_adopt(&flow_key, is_outbound) {
            connection = self.flows.lookup_connection(flow_key);
        }
        let Some(connection) = connection else {
            // What Windows' NAT translates for WSL or a VM comes back with no socket behind it.
            let line = unowned_line(is_outbound, flow_id);
            let (fate, delay) = charge_unowned(
                &self.rate_limiter,
                &self.scheduler,
                endpoints.remote_port as i32,
                payload_length,
                closes_flow,
                is_outbound,
                endpoints.remote_address,
                addr.loopback(),
                self.tunnel_adapters.side_of(addr.network_if_index()),
                self.tunnel_adapters.is_windows_vpn_server(endpoints.remote_address),
                self.lookup_port_tunnels
                    .saw(flow_key.protocol, &endpoints, payload_length),
                flow_id,
                header_bytes,
            );
            return apply(
                fate,
                line,
                packet,
                addr,
                delay,
                &self.scheduler,
                payload_length > 0 || closes_flow,
                PacketTraffic {
                    bytes: payload_length,
                    connection: None,
                    ..Default::default()
                },
            );
        };

        let process_id = connection.process_id;
        if process_id == std::process::id() {
            // The service's own traffic (webhooks, GeoIP, speed test) is never shaped, blocked or
            // counted as an app's traffic: let the packet go straight out.
            return true;
        }
        let process_name = connection.process_name.as_str();
        let named_at_ms = self.flows.identified_at_tick_ms(flow_key);
        let remote_addr = endpoints.remote_address;
        let remote_port = endpoints.remote_port as i32;
        let protocol_str = protocol_name(flow_key.protocol);
        let loopback = addr.loopback();
        let side = self.tunnel_adapters.side_of(addr.network_if_index());
        let past_a_link = side == Side::PastALink;
        // The first data from the app may be a TLS ClientHello; read its host name before
        // attribution so a domain rule covers the packet that says the name (1.3.1).
        let mut tls_name: Option<String> = None;
        if is_outbound && payload_length > 0 {
            if let Some(sequence) = parsed.tcp_sequence {
                tls_name = self.flows.read_tls_hello(&flow_key, sequence, parsed.payload(packet));
            }
        }
        // Names the flow keeps from when it opened, plus what DNS knows now; a TLS name is
        // used when no lookup names the address.
        let dns_domains = self.dns_cache.lookup_domains(remote_addr);
        let flow_names = self.flows.names_of(&flow_key, &self.dns_cache, remote_addr);
        let resolved_domains = merge_names(flow_names, dns_domains);
        let resolved_domain = resolved_domains
            .as_ref()
            .and_then(|names| names.first().cloned())
            .or_else(|| self.dns_cache.lookup_domain(remote_addr));
        if payload_length > 0 {
            let local_endpoint = format!("{}:{}", endpoints.local_address, endpoints.local_port);
            let remote_endpoint = format!("{}:{}", endpoints.remote_address, endpoints.remote_port);
            if let Some(name) = tls_name.as_deref() {
                self.url_capture.log_tls(
                    is_outbound,
                    process_id,
                    process_name,
                    &local_endpoint,
                    &remote_endpoint,
                    name,
                );
            }
            let fallback_host = resolved_domain
                .clone()
                .unwrap_or_else(|| remote_addr.to_string());
            self.url_capture.observe_payload(
                &flow_key,
                is_outbound,
                flow_key.protocol,
                parsed.payload(packet),
                process_id,
                process_name,
                &local_endpoint,
                &remote_endpoint,
                &fallback_host,
            );
        }
        let country_code = self.country_lookup.as_ref().and_then(|lookup| lookup(remote_addr));
        let token_check = if ProtectedProcesses::may_be_protected(process_name) {
            process_token::check_cached(process_id)
        } else {
            TokenCheck::NotChecked
        };
        let head = self
            .traffic_monitor
            .families()
            .and_then(|families| families.head_of(process_id));
        let (matching_rule, protection) = attribute(
            &self.rule_engine,
            self.service_hosts.as_ref(),
            process_id,
            process_name,
            connection.process_path.as_deref(),
            remote_addr,
            remote_port,
            protocol_str,
            resolved_domain.as_deref(),
            country_code.as_deref(),
            token_check,
            resolved_domains.as_deref(),
            loopback,
            past_a_link,
            head.as_ref(),
        );
        // A rule counts the connections that fall under it, once each, and nothing for a
        // process rules may not touch.
        if let Some(rule) = &matching_rule {
            if protection == ProcessProtection::None && self.flows.is_first_under(&flow_key, rule.id) {
                self.rule_engine.count_match(rule.id);
            }
        }
        // Only one whose opening was seen: a lookup for a connection already open went by unseen.
        if parsed.tcp_syn && connection.flow_key == flow_key {
            self.flows.mark_name_unchecked(&flow_key);
        } else if resolved_domain.is_none()
            && protection == ProcessProtection::None
            && self.flows.take_name_unchecked_settled(&flow_key)
        {
            let services = self.service_hosts.services_in(process_id);
            if RuleEngine::scope_of(remote_addr, loopback, past_a_link) == TrafficScope::Internet {
                self.rule_engine.count_unnamed(
                    process_name,
                    connection.process_path.as_deref(),
                    Some(&remote_addr),
                    Some(remote_port),
                    Some(protocol_str),
                    country_code.as_deref(),
                    services.as_deref(),
                    past_a_link,
                );
            }
        }
        let blocked_by_rule = matching_rule.as_ref().is_some_and(|rule| rule.action == RuleAction::Block);
        if matching_rule.is_none() {
            if let Some(ask_gate) = &self.ask_gate {
                if ask_gate.enabled() {
                    let has_rule = || {
                        let services = self.service_hosts.services_in(process_id);
                        self.rule_engine.has_rule_for_family(
                            process_name,
                            connection.process_path.as_deref(),
                            services.as_deref(),
                            head.as_ref(),
                        )
                    };
                    let awaits_publisher = || {
                        let services = self.service_hosts.services_in(process_id);
                        self.rule_engine.awaits_publisher_of(
                            process_name,
                            connection.process_path.as_deref(),
                            services.as_deref(),
                        )
                    };
                    let verdict = ask_gate.check_with_awaits(
                        process_id,
                        process_name,
                        connection.process_path.as_deref(),
                        protection,
                        addr.loopback(),
                        remote_addr,
                        remote_port,
                        protocol_str,
                        resolved_domain.as_deref(),
                        &has_rule,
                        Some(&awaits_publisher),
                    );
                    if verdict != Verdict::Pass {
                        // Held, not blocked: nothing counts, and the app still shows in the list.
                        self.traffic_monitor.record_bytes(
                            process_id,
                            process_name,
                            0,
                            is_outbound,
                            connection.process_path.as_deref(),
                            Some(connection.identified_at),
                            named_at_ms,
                            TrafficScope::Internet,
                            false,
                        );
                        if verdict == Verdict::HoldAndAsk {
                            self.connection_log.log(ConnectionLogEntry {
                                timestamp: Utc::now(),
                                process_id,
                                process_name: process_name.to_string(),
                                action: "Waiting".to_string(),
                                protocol: protocol_str.to_string(),
                                local_endpoint: format!("{}:{}", endpoints.local_address, endpoints.local_port),
                                remote_endpoint: format!("{}:{}", endpoints.remote_address, endpoints.remote_port),
                                remote_domain: resolved_domain.clone(),
                                remote_ip_name: None,
                                rule_name: Some("Ask mode".to_string()),
                            });
                        }
                        return false;
                    }
                }
            }
        }
        if drops(protection, matching_rule.as_ref(), self.rate_limiter.is_blocked(process_id)) {
            self.total_blocked.fetch_add(1, Ordering::SeqCst);
            // A blocked TCP connection is closed rather than left hanging: the app stops at once
            // instead of waiting for a reply that never comes (1.3.1).
            if connection.flow_key.protocol == TransportProtocol::Tcp {
                close_blocked_connection(self, &connection.flow_key);
            }
            // Dropped bytes never reached the app, so they don't count as its traffic or fill
            // its quota. Recording zero still lists the app.
            self.traffic_monitor.record_bytes(
                process_id,
                process_name,
                0,
                is_outbound,
                connection.process_path.as_deref(),
                Some(connection.identified_at),
                named_at_ms,
                TrafficScope::Internet,
                false,
            );
            self.connection_log.log(ConnectionLogEntry {
                timestamp: Utc::now(),
                process_id,
                process_name: process_name.to_string(),
                action: "Blocked".to_string(),
                protocol: protocol_str.to_string(),
                local_endpoint: format!("{}:{}", endpoints.local_address, endpoints.local_port),
                remote_endpoint: format!("{}:{}", endpoints.remote_address, endpoints.remote_port),
                remote_domain: resolved_domain.clone(),
                remote_ip_name: None,
                rule_name: Some(if blocked_by_rule {
                    matching_rule.as_ref().map(|r| r.name.clone()).unwrap_or_default()
                } else {
                    "Quota used up".to_string()
                }),
            });
            return false;
        }

        // Let all processes of a program share one limit and one whole-PC share, unless the
        // program only runs other apps or the rule asks for each process to get its own.
        let app = app_for_process(
            process_id,
            process_name,
            connection.process_path.as_deref(),
            matching_rule.as_ref(),
            head.as_ref(),
        );
        self.rate_limiter.set_app(process_id, app.as_deref());
        let line = line_of(&self.rate_limiter, process_id, matching_rule.as_ref(), is_outbound, flow_id);

        let kernel = process_id == SYSTEM_PROCESS_ID;
        let carries_windows_vpn = protection == ProcessProtection::Windows
            && (self.carries_a_windows_vpn(process_id, remote_addr)
                || self.carries_a_transition_tunnel(process_id, flow_key.protocol, endpoints.local_port, remote_addr));
        let (fate, delay) = charge(
            &self.rate_limiter,
            &self.scheduler,
            process_id,
            protection,
            flow_key.protocol,
            remote_port,
            payload_length,
            closes_flow,
            is_outbound,
            remote_addr,
            addr.loopback(),
            self.tunnel_adapters.side_of(addr.network_if_index()),
            carries_windows_vpn,
            kernel
                && self
                    .lookup_port_tunnels
                    .saw(flow_key.protocol, &endpoints, payload_length),
            matching_rule.as_ref(),
            line,
            header_bytes,
        );
        let traffic = PacketTraffic::for_packet(
            connection.clone(),
            payload_length,
            header_bytes,
            remote_addr,
            loopback,
            past_a_link,
            side,
            carries_windows_vpn,
        );
        let sent_now = apply(
            fate,
            line,
            packet,
            addr,
            delay,
            &self.scheduler,
            payload_length > 0 || closes_flow,
            traffic.clone(),
        );
        if sent_now {
            self.count_packet(&connection, &traffic, is_outbound, named_at_ms);
            return true;
        }
        // One the limit drops isn't traffic either: the app sends or gets it again, and that one
        // counts. One that waits can still be dropped, so it counts when it leaves.
        self.traffic_monitor.record_bytes(
            process_id,
            process_name,
            0,
            is_outbound,
            connection.process_path.as_deref(),
            Some(connection.identified_at),
            named_at_ms,
            TrafficScope::Internet,
            false,
        );
        false
    }

    fn count_packet(
        &self,
        connection: &ConnectionInfo,
        traffic: &PacketTraffic,
        is_outbound: bool,
        named_at_ms: Option<i64>,
    ) {
        let flow_key = connection.flow_key;
        if is_outbound {
            self.flows.add_connection_bytes(flow_key, traffic.bytes as i64, 0);
        } else {
            self.flows.add_connection_bytes(flow_key, 0, traffic.bytes as i64);
        }
        self.traffic_monitor.record_bytes(
            connection.process_id,
            &connection.process_name,
            traffic.bytes,
            is_outbound,
            connection.process_path.as_deref(),
            Some(connection.identified_at),
            named_at_ms,
            traffic.scope,
            traffic.repeated,
        );
        if traffic.is_internet {
            self.traffic_monitor.record_internet_bytes(traffic.wire_bytes, is_outbound);
        }
    }

    fn carries_a_windows_vpn(&self, process_id: u32, remote: IpAddr) -> bool {
        self.tunnel_adapters.is_windows_vpn_server(remote)
            && (process_id == SYSTEM_PROCESS_ID
                || WindowsVpnServers::hosted_in(self.service_hosts.services_in(process_id).as_deref()))
    }

    fn carries_a_transition_tunnel(
        &self,
        process_id: u32,
        protocol: TransportProtocol,
        local_port: u16,
        remote: IpAddr,
    ) -> bool {
        (self.tunnel_adapters.is_transition_server(remote)
            || (protocol == TransportProtocol::Udp && self.tunnel_adapters.is_teredo_port(local_port)))
            && (process_id == SYSTEM_PROCESS_ID
                || transition_servers::hosted_in(self.service_hosts.services_in(process_id).as_deref()))
    }

    fn process_forward_packet(&self, packet: &[u8], addr: &WinDivertAddress) -> bool {
        let Some(parsed) = parse_packet(packet) else {
            return self.charge_unparsed(&self.forward_scheduler, packet, addr, true);
        };
        let flow_key = parsed.flow_key;
        // A packet's key runs from its source to its destination.
        let upload = is_routed_upload(flow_key.local_address, flow_key.remote_address);
        let endpoints = PacketEndpoints::from(&flow_key, upload);
        let flow_id = flow_id_of(&flow_key);
        let line = unowned_line(upload, flow_id);
        let packet_header_bytes = header_bytes(packet.len(), parsed.payload_length as usize);
        let (fate, delay) = charge_unowned(
            &self.rate_limiter,
            &self.forward_scheduler,
            endpoints.remote_port as i32,
            parsed.payload_length,
            parsed.closes_flow,
            upload,
            endpoints.remote_address,
            false,
            self.tunnel_adapters.side_of(addr.network_if_index()),
            false,
            self.lookup_port_tunnels
                .saw(flow_key.protocol, &endpoints, parsed.payload_length),
            flow_id,
            packet_header_bytes,
        );
        apply(
            fate,
            line,
            packet,
            addr,
            delay,
            &self.forward_scheduler,
            parsed.payload_length > 0 || parsed.closes_flow,
            PacketTraffic {
                bytes: parsed.payload_length,
                connection: None,
                ..Default::default()
            },
        )
    }

    fn charge_unparsed(
        &self,
        scheduler: &PacketScheduler,
        packet: &[u8],
        addr: &WinDivertAddress,
        forwarded: bool,
    ) -> bool {
        let Some((source, destination, protocol, payload_length)) = try_read_ip_header(packet) else {
            return true;
        };
        if protocol == ICMP || protocol == ICMP_V6 || (!forwarded && TunnelAdapters::is_carrier(protocol)) {
            return true;
        }
        let is_outbound = if forwarded {
            is_routed_upload(source, destination)
        } else {
            addr.outbound()
        };
        let line = unowned_line(is_outbound, 0);
        let packet_header_bytes = header_bytes(packet.len(), payload_length as usize);
        let (fate, delay) = charge_unowned(
            &self.rate_limiter,
            scheduler,
            0,
            payload_length,
            false,
            is_outbound,
            if is_outbound { destination } else { source },
            addr.loopback(),
            self.tunnel_adapters.side_of(addr.network_if_index()),
            false,
            false,
            0,
            packet_header_bytes,
        );
        apply(
            fate,
            line,
            packet,
            addr,
            delay,
            scheduler,
            true,
            PacketTraffic {
                bytes: payload_length,
                connection: None,
                ..Default::default()
            },
        )
    }
}

fn is_routed_upload(source: IpAddr, destination: IpAddr) -> bool {
    PcLimitScope::is_local_network(source) && !PcLimitScope::is_local_network(destination)
}

/// Where an IP packet is from and to, the protocol it carries past IPv6's extension headers,
/// and how many bytes follow its fixed header. None for anything but IPv4 or IPv6.
pub fn try_read_ip_header(packet: &[u8]) -> Option<(IpAddr, IpAddr, i32, i32)> {
    let (protocol, _) = TunnelAdapters::try_read_carried(packet)?;
    if packet.is_empty() {
        return None;
    }
    if packet[0] >> 4 == 4 {
        if packet.len() < 20 {
            return None;
        }
        let header_length = ((packet[0] & 0x0F) as usize) * 4;
        let total_length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        let total_length = total_length.min(packet.len());
        if header_length < 20 || total_length < header_length {
            return None;
        }
        let source = IpAddr::V4(std::net::Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
        let destination = IpAddr::V4(std::net::Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
        Some((source, destination, protocol, (total_length - header_length) as i32))
    } else {
        if packet.len() < 40 {
            return None;
        }
        let mut source_bytes = [0u8; 16];
        source_bytes.copy_from_slice(&packet[8..24]);
        let mut destination_bytes = [0u8; 16];
        destination_bytes.copy_from_slice(&packet[24..40]);
        let payload_length = (u16::from_be_bytes([packet[4], packet[5]]) as usize).min(packet.len() - 40);
        Some((
            IpAddr::V6(std::net::Ipv6Addr::from(source_bytes)),
            IpAddr::V6(std::net::Ipv6Addr::from(destination_bytes)),
            protocol,
            payload_length as i32,
        ))
    }
}

/// An Ethernet frame's header, and the most TCP data one frame carries.
const FRAME_HEADER: i64 = 14;
const FRAME_DATA: i64 = 1460;

/// What a packet takes on the line besides its data: its IP and TCP or UDP headers and the
/// frame's. One bigger than a frame is several the network card splits or has joined, each with
/// its own headers. `packet_length` is the whole IP packet, `payload_length` the data it carries.
pub fn header_bytes(packet_length: usize, payload_length: usize) -> i32 {
    let payload = payload_length as i64;
    let frames = ((payload + FRAME_DATA - 1) / FRAME_DATA).max(1);
    let headers = (packet_length as i64 - payload + FRAME_HEADER).max(0) * frames;
    headers as i32
}

fn flow_id_of(flow_key: &FlowKey) -> i64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    flow_key.hash(&mut hasher);
    let id = hasher.finish();
    if id == 0 {
        1
    } else {
        (id & 0x7FFF_FFFF) as i64 + 1
    }
}

fn unowned_line(is_outbound: bool, flow: i64) -> PacketLine {
    PacketLine {
        owner: UNOWNED_TRAFFIC_ID as u64,
        rule_id: Uuid::nil(),
        is_outbound,
        flow,
    }
}

/// Whether a rule limits speed in this direction.
fn caps_direction(rule: &BandwidthRule, is_outbound: bool) -> bool {
    rule.action == RuleAction::Limit
        && if is_outbound {
            matches!(rule.direction, RuleDirection::Both | RuleDirection::Upload) && rule.upload_bytes_per_second > 0
        } else {
            matches!(rule.direction, RuleDirection::Both | RuleDirection::Download) && rule.download_bytes_per_second > 0
        }
}

/// The app whose whole-PC share and shared limit a process uses, or None when each process
/// gets its own (host programs like Java or Python, svchost, and rules that limit each process).
fn app_for_process(
    process_id: u32,
    process_name: &str,
    process_path: Option<&str>,
    matching_rule: Option<&BandwidthRule>,
    head: Option<&FamilyHead>,
) -> Option<String> {
    // A program started by another whose rule includes the programs it starts shares the head's
    // app budget, so its traffic counts against the same limit and whole-PC share.
    let (name, path) = match head {
        Some(head) if head.process_id != process_id => (head.name.as_str(), head.path.as_deref()),
        _ => (process_name, process_path),
    };
    if HostPrograms::contains(name, path) || BandwidthRule::is_service_host(name, path) {
        return None;
    }
    if let Some(rule) = matching_rule {
        if !rule.has_connection_filters() && rule.limit_each_process {
            return None;
        }
    }
    Some(HostPrograms::program_of(name, path))
}

/// Where a packet waits. Processes that share a limit share its line, so their connections take
/// turns. A connection-filtered rule has a line of its own, which every process it matches
/// shares unless the packet also waits for something that isn't the rule's.
pub fn line_of(
    limiter: &ProcessRateLimiter,
    process_id: u32,
    matching_rule: Option<&BandwidthRule>,
    is_outbound: bool,
    flow: i64,
) -> PacketLine {
    let Some(rule) = matching_rule.filter(|rule| {
        rule.has_connection_filters()
            || (rule.limit_each_connection && caps_direction(rule, is_outbound))
    }) else {
        return PacketLine {
            owner: limiter.share_of(process_id),
            rule_id: Uuid::nil(),
            is_outbound,
            flow,
        };
    };
    let pc_limit = limiter.pc_limit();
    let pc_rate = pc_limit.map_or(0, |limit| {
        if is_outbound {
            limit.upload_bytes_per_second
        } else {
            limit.download_bytes_per_second
        }
    });
    let rule_only =
        caps_direction(rule, is_outbound) && !limiter.has_quota_throttle(process_id) && pc_rate <= 0;
    PacketLine {
        owner: if rule_only { 0 } else { limiter.share_of(process_id) },
        rule_id: rule.id,
        is_outbound,
        flow,
    }
}

/// Charges a packet no process owns: what the PC routes or translates for WSL, a VM or another
/// device, and what the parser can't read.
#[allow(clippy::too_many_arguments)]
pub fn charge_unowned(
    limiter: &ProcessRateLimiter,
    scheduler: &PacketScheduler,
    remote_port: i32,
    payload_length: i32,
    closes_flow: bool,
    is_outbound: bool,
    remote: IpAddr,
    loopback: bool,
    side: Side,
    carries_a_windows_vpn: bool,
    tunnel_on_lookup_port: bool,
    flow: i64,
    header_bytes: i32,
) -> (PacketFate, Duration) {
    let past_a_link = side == Side::PastALink;
    let pc_limit = limiter.pc_limit();
    let pc_limit_counts = side != Side::CountedOnItsCarrier
        && !carries_a_windows_vpn
        && (past_a_link || !PcLimitScope::is_local_network(remote))
        && PcLimitScope::applies_past_a_link(pc_limit.as_ref(), is_outbound, remote, loopback, past_a_link);
    let limits = limits_for(
        ProcessProtection::Windows,
        TransportProtocol::Other,
        remote_port,
        payload_length,
        closes_flow,
        pc_limit_counts,
        false,
        true,
        tunnel_on_lookup_port,
    );
    let line = unowned_line(is_outbound, flow);
    reserve(
        limiter,
        scheduler,
        UNOWNED_TRAFFIC_ID,
        limits,
        payload_length,
        header_bytes,
        line,
        None,
        false,
    )
}

/// The byte length of the next IPv4/IPv6 packet inside a concatenated WinDivert batch buffer,
/// read from its IP header the way the driver splits a batch, or -1 if it can't be split there.
pub fn slice_packet_length(remaining: &[u8]) -> i32 {
    if remaining.is_empty() {
        return 0;
    }
    let version = remaining[0] >> 4;
    if version == 4 && remaining.len() >= 20 {
        let total_len = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
        if total_len >= 20 && total_len <= remaining.len() {
            return total_len as i32;
        }
        return -1;
    }
    if version == 6 && remaining.len() >= 40 {
        let total_len = 40 + u16::from_be_bytes([remaining[4], remaining[5]]) as usize;
        if total_len >= 40 && total_len <= remaining.len() {
            return total_len as i32;
        }
        return -1;
    }
    -1
}

/// Which limits a packet waits for.
#[allow(clippy::too_many_arguments)]
pub fn limits_for(
    protection: ProcessProtection,
    _protocol: TransportProtocol,
    remote_port: i32,
    payload_length: i32,
    closes_flow: bool,
    pc_limit_counts: bool,
    has_app_limit: bool,
    kernel: bool,
    tunnel_on_lookup_port: bool,
) -> PacketLimits {
    let counts = match protection {
        ProcessProtection::None => true,
        ProcessProtection::Windows => {
            !matches!(remote_port, DNS_PORT_I32 | 67 | 68 | 123 | 546 | 547)
                || (kernel && (payload_length > LOOKUP_PAYLOAD_MAX || tunnel_on_lookup_port))
        }
        ProcessProtection::Networking => false,
    };
    // A pure ACK or SYN carries no data, so it never waits behind the debt data ran up.
    // Holding an upload's ACKs behind a download cap's queue slowed the upload too. It's still
    // charged, so the data after it leaves it room. FIN and RST wait, or they'd get there
    // before the data queued ahead of them.
    if payload_length == 0 && !closes_flow {
        return PacketLimits {
            whole_pc: false,
            app: false,
            uses_whole_pc: pc_limit_counts && counts,
        };
    }
    PacketLimits {
        whole_pc: pc_limit_counts && counts,
        app: has_app_limit && protection == ProcessProtection::None,
        uses_whole_pc: false,
    }
}

/// Charges a packet to the limits it waits for: it goes now, waits `delay`, or is dropped. Every
/// packet is charged, the delayed ones too, so a burst queues behind its own debt and leaves at
/// the limit. A packet with nowhere to wait is dropped. One that may go now still waits its turn
/// when its connection has packets queued, so it can't overtake them.
#[allow(clippy::too_many_arguments)]
pub fn charge(
    limiter: &ProcessRateLimiter,
    scheduler: &PacketScheduler,
    process_id: u32,
    protection: ProcessProtection,
    protocol: TransportProtocol,
    remote_port: i32,
    payload_length: i32,
    closes_flow: bool,
    is_outbound: bool,
    remote: IpAddr,
    loopback: bool,
    side: Side,
    carries_a_windows_vpn: bool,
    tunnel_on_lookup_port: bool,
    matching_rule: Option<&BandwidthRule>,
    line: PacketLine,
    header_bytes: i32,
) -> (PacketFate, Duration) {
    let left_out = protection == ProcessProtection::None
        && (matching_rule.is_some_and(|rule| rule.skip_pc_limit) || limiter.skips_pc_limit(process_id));
    let pc_limit = limiter.pc_limit();
    let pc_limit_counts = !left_out
        && side != Side::CountedOnItsCarrier
        && !carries_a_windows_vpn
        && PcLimitScope::applies_past_a_link(
            pc_limit.as_ref(),
            is_outbound,
            remote,
            loopback,
            side == Side::PastALink,
        );

    let mut rule_limit_id: Option<Uuid> = None;
    let mut rule_each_connection = false;
    let has_app_limit;
    if let Some(rule) = matching_rule.filter(|rule| {
        rule.has_connection_filters() || (rule.action == RuleAction::Limit && rule.limit_each_connection)
    }) {
        if rule.action == RuleAction::Limit {
            if caps_direction(rule, is_outbound) {
                let mut has_rule_limit = limiter.has_rule_rate_limit(rule.id, is_outbound);
                if !has_rule_limit {
                    // If a scheduled rule activated between reconciles, materialize its bucket
                    // immediately.
                    limiter.set_rule_limit(
                        rule.id,
                        if caps_direction(rule, false) {
                            rule.download_bytes_per_second
                        } else {
                            0
                        },
                        if caps_direction(rule, true) {
                            rule.upload_bytes_per_second
                        } else {
                            0
                        },
                    );
                    has_rule_limit = limiter.has_rule_rate_limit(rule.id, is_outbound);
                }
                rule_limit_id = Some(rule.id);
                rule_each_connection = rule.limit_each_connection;
                has_app_limit = has_rule_limit || limiter.has_quota_throttle(process_id);
            } else {
                // This direction isn't capped by the rule; don't touch any stale per-rule bucket.
                let quota_throttled = limiter.has_quota_throttle(process_id);
                rule_limit_id = quota_throttled.then(Uuid::nil);
                has_app_limit = quota_throttled;
            }
        } else {
            // A higher-priority connection-filtered Allow rule exempts this connection from a
            // lower-priority process-wide rule limit, while keeping any active quota throttle
            // and whole-PC limit in force.
            let quota_throttled = limiter.has_quota_throttle(process_id);
            rule_limit_id = quota_throttled.then(Uuid::nil);
            has_app_limit = quota_throttled;
        }
    } else {
        has_app_limit = limiter.has_rate_limit(process_id);
    }
    let limits = limits_for(
        protection,
        protocol,
        remote_port,
        payload_length,
        closes_flow,
        pc_limit_counts,
        has_app_limit,
        process_id == SYSTEM_PROCESS_ID,
        tunnel_on_lookup_port,
    );
    reserve(
        limiter,
        scheduler,
        process_id,
        limits,
        payload_length,
        header_bytes,
        line,
        rule_limit_id,
        rule_each_connection,
    )
}

#[allow(clippy::too_many_arguments)]
fn reserve(
    limiter: &ProcessRateLimiter,
    scheduler: &PacketScheduler,
    process_id: u32,
    limits: PacketLimits,
    payload_length: i32,
    header_bytes: i32,
    line: PacketLine,
    rule_limit_id: Option<Uuid>,
    rule_each_connection: bool,
) -> (PacketFate, Duration) {
    if !limits.any() {
        if limits.uses_whole_pc {
            limiter.charge_whole_pc(header_bytes, line.is_outbound);
        }
        return (PacketFate::Send, Duration::ZERO);
    }
    let max_delay = scheduler.longest_wait(&line);
    if max_delay.is_zero() {
        return (PacketFate::Drop, Duration::ZERO);
    }
    if scheduler.take_dropped(&line, payload_length.max(0) as usize) {
        return (PacketFate::Delay, IN_A_DROPPED_PLACE);
    }
    let is_outbound = line.is_outbound;
    let reserved = if limits.app {
        if let Some(rule_id) = rule_limit_id {
            if rule_each_connection {
                limiter.try_reserve_rule_flow(
                    rule_id,
                    line.flow,
                    process_id,
                    payload_length,
                    is_outbound,
                    limits.whole_pc,
                    max_delay,
                    header_bytes,
                )
            } else {
                limiter.try_reserve_rule(
                    rule_id,
                    process_id,
                    payload_length,
                    is_outbound,
                    limits.whole_pc,
                    max_delay,
                    header_bytes,
                )
            }
        } else {
            limiter.try_reserve_with_pc_headers(
                process_id,
                payload_length,
                is_outbound,
                limits.whole_pc,
                max_delay,
                header_bytes,
            )
        }
    } else {
        limiter.try_reserve_whole_pc(
            process_id,
            payload_length + header_bytes,
            is_outbound,
            max_delay,
        )
    };
    let Some(delay) = reserved else {
        return (PacketFate::Drop, Duration::ZERO);
    };
    if delay > Duration::ZERO || scheduler.has_queued_line(&line) {
        (PacketFate::Delay, delay)
    } else {
        (PacketFate::Send, delay)
    }
}

/// Carries out what `charge` decided: true when the packet goes in this batch, false when it was
/// dropped or staged to leave later. `holds_its_place` says it carries data or closes its
/// connection, so it mustn't pass what that connection has waiting.
#[allow(clippy::too_many_arguments)]
fn apply(
    fate: PacketFate,
    line: PacketLine,
    packet: &[u8],
    addr: &WinDivertAddress,
    delay: Duration,
    scheduler: &PacketScheduler,
    holds_its_place: bool,
    traffic: PacketTraffic,
) -> bool {
    match fate {
        PacketFate::Drop => {
            scheduler.record_drop();
            false
        }
        PacketFate::Delay => {
            // Held until this batch's own packets are out; see handle_batch.
            if delay == IN_A_DROPPED_PLACE {
                scheduler.stage_in_dropped_place(line, packet, addr, traffic);
            } else {
                scheduler.stage_line(line, packet, addr, delay, traffic);
            }
            false
        }
        PacketFate::Send => !holds_its_place || !scheduler.stage_behind_its_own(line, packet, addr, traffic),
    }
}

/// The rule a packet falls under and how far rules may touch its process.
#[allow(clippy::too_many_arguments)]
pub fn attribute(
    rule_engine: &RuleEngine,
    service_hosts: &dyn ServiceHostsSource,
    process_id: u32,
    process_name: &str,
    process_path: Option<&str>,
    remote_address: IpAddr,
    remote_port: i32,
    protocol: &str,
    resolved_domain: Option<&str>,
    country_code: Option<&str>,
    token_check: TokenCheck,
    resolved_domains: Option<&[String]>,
    loopback: bool,
    past_a_link: bool,
    head: Option<&FamilyHead>,
) -> (Option<BandwidthRule>, ProcessProtection) {
    let services = service_hosts.services_in(process_id);
    let rule = rule_engine.find_matching_rule_full(
        process_name,
        process_path,
        Some(&remote_address),
        Some(remote_port),
        Some(protocol),
        country_code,
        resolved_domain,
        services.as_deref(),
        resolved_domains,
        loopback,
        past_a_link,
        head,
    );
    let protection = ProtectedProcesses::of(process_name, services.as_deref(), process_path, token_check);
    (rule, protection)
}

/// Closes a blocked TCP flow's connection once per half second rather than on every packet.
fn close_blocked_connection(inner: &Inner, flow: &FlowKey) {
    let now = Instant::now();
    {
        let mut recent = inner.closed_blocked.lock();
        if recent
            .get(flow)
            .is_some_and(|at| now.duration_since(*at) < Duration::from_millis(500))
        {
            return;
        }
        if recent.len() > 4096 {
            recent.retain(|_, at| now.duration_since(*at) < Duration::from_secs(5));
        }
        recent.insert(*flow, now);
    }
    close_in_windows(flow);
}

/// All the names a flow goes by: the ones it keeps (or its TLS hello's) plus what DNS knows now,
/// without duplicates.
pub(crate) fn merge_names(first: Option<Vec<String>>, second: Option<Vec<String>>) -> Option<Vec<String>> {
    let mut merged: Vec<String> = Vec::new();
    for name in first.into_iter().flatten().chain(second.into_iter().flatten()) {
        if !name.is_empty() && !merged.iter().any(|existing| existing.eq_ignore_ascii_case(&name)) {
            merged.push(name);
        }
    }
    (!merged.is_empty()).then_some(merged)
}

/// Closes a TCP connection through Windows (IPv4 only; `SetTcpEntry` with state DELETE_TCB=12).
/// The next packet on an IPv6 connection, which Windows offers nothing for, is left alone.
#[cfg(windows)]
fn close_in_windows(flow: &FlowKey) {
    let (IpAddr::V4(local), IpAddr::V4(remote)) = (flow.local_address, flow.remote_address) else {
        return;
    };
    #[repr(C)]
    struct TcpRow {
        state: u32,
        local_address: u32,
        local_port: u32,
        remote_address: u32,
        remote_port: u32,
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        fn SetTcpEntry(row: *mut TcpRow) -> u32;
    }
    let mut row = TcpRow {
        state: 12,
        local_address: u32::from_ne_bytes(local.octets()),
        // Ports in network byte order, as MIB_TCPROW has them.
        local_port: u32::from(flow.local_port.swap_bytes()),
        remote_address: u32::from_ne_bytes(remote.octets()),
        remote_port: u32::from(flow.remote_port.swap_bytes()),
    };
    // ERR: a connection already gone (317) or not ours is not an error worth reporting.
    unsafe {
        let _ = SetTcpEntry(&mut row);
    }
}

#[cfg(not(windows))]
fn close_in_windows(_flow: &FlowKey) {}

/// Whether a packet is dropped: a Block rule or a used-up quota that blocks, on a process rules
/// may touch. Dropping what a protected process sends could take the PC offline.
pub fn drops(protection: ProcessProtection, matching_rule: Option<&BandwidthRule>, quota_blocked: bool) -> bool {
    protection == ProcessProtection::None
        && (matching_rule.is_some_and(|rule| rule.action == RuleAction::Block) || quota_blocked)
}

/// Learns names from DNS over UDP. A lookup this PC sends to port 53 is remembered, and an
/// answer from port 53 is cached only when it answers one of them.
pub fn try_cache_dns_response(cache: &DnsDomainCache, packet_key: &FlowKey, is_outbound: bool, payload: &[u8]) -> bool {
    if packet_key.protocol != TransportProtocol::Udp || payload.len() <= 12 {
        return false;
    }
    let ends = PacketEndpoints::from(packet_key, is_outbound);
    if ends.remote_port != DNS_PORT {
        return false;
    }
    if is_outbound {
        cache.record_query(ends.local_address, ends.local_port, ends.remote_address, payload);
        false
    } else {
        cache.record_answer(ends.local_address, ends.local_port, ends.remote_address, payload)
    }
}

/// The packet's flow, its payload, and whether it's a TCP FIN or RST. None for anything but TCP
/// or UDP over IP.
pub fn parse_packet(packet: &[u8]) -> Option<ParsedPacket> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    let mut proto: u8;
    let mut transport_offset: usize;
    let ip_end: usize;
    let src;
    let dst;

    if version == 4 {
        if packet.len() < 20 {
            return None;
        }
        let ihl = ((packet[0] & 0x0F) as usize) * 4;
        if ihl < 20 || ihl > packet.len() {
            return None;
        }
        let frag = u16::from_be_bytes([packet[6], packet[7]]);
        // Non-first IPv4 fragments carry no transport header.
        if frag & 0x1FFF != 0 {
            return None;
        }
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        ip_end = if total_len >= ihl && total_len <= packet.len() {
            total_len
        } else {
            packet.len()
        };
        proto = packet[9];
        src = IpAddr::V4(std::net::Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
        dst = IpAddr::V4(std::net::Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
        transport_offset = ihl;
    } else if version == 6 {
        if packet.len() < 40 {
            return None;
        }
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        ip_end = if 40 + payload_len <= packet.len() {
            40 + payload_len
        } else {
            packet.len()
        };
        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&packet[8..24]);
        let mut dst_bytes = [0u8; 16];
        dst_bytes.copy_from_slice(&packet[24..40]);
        src = IpAddr::V6(std::net::Ipv6Addr::from(src_bytes));
        dst = IpAddr::V6(std::net::Ipv6Addr::from(dst_bytes));
        proto = packet[6];
        transport_offset = 40;
        let mut current_proto = proto;
        for _ in 0..8 {
            if matches!(current_proto, 0 | 43 | 60) {
                if transport_offset + 2 > ip_end {
                    return None;
                }
                let ext_len = (packet[transport_offset + 1] as usize + 1) * 8;
                if transport_offset + ext_len > ip_end {
                    return None;
                }
                current_proto = packet[transport_offset];
                transport_offset += ext_len;
            } else if current_proto == 44 {
                if transport_offset + 8 > ip_end {
                    return None;
                }
                let frag = u16::from_be_bytes([packet[transport_offset + 2], packet[transport_offset + 3]]);
                if frag >> 3 != 0 {
                    return None;
                }
                current_proto = packet[transport_offset];
                transport_offset += 8;
            } else if current_proto == 51 {
                if transport_offset + 2 > ip_end {
                    return None;
                }
                let ext_len = (packet[transport_offset + 1] as usize + 2) * 4;
                if transport_offset + ext_len > ip_end {
                    return None;
                }
                current_proto = packet[transport_offset];
                transport_offset += ext_len;
            } else {
                break;
            }
        }
        proto = current_proto;
    } else {
        return None;
    }

    if ip_end < transport_offset {
        return None;
    }
    let transport_len = ip_end - transport_offset;
    if proto == 6 {
        // TCP
        if transport_len < 20 {
            return None;
        }
        let src_port = u16::from_be_bytes([packet[transport_offset], packet[transport_offset + 1]]);
        let dst_port = u16::from_be_bytes([packet[transport_offset + 2], packet[transport_offset + 3]]);
        let data_offset = ((packet[transport_offset + 12] >> 4) as usize) * 4;
        if data_offset < 20 || data_offset > transport_len {
            return None;
        }
        // The flags are the TCP header's 14th byte: FIN is 0x01, SYN 0x02, RST 0x04.
        let closes_flow = packet[transport_offset + 13] & 0x05 != 0;
        let tcp_syn = packet[transport_offset + 13] & 0x02 != 0;
        let tcp_sequence = Some(u32::from_be_bytes([
            packet[transport_offset + 4],
            packet[transport_offset + 5],
            packet[transport_offset + 6],
            packet[transport_offset + 7],
        ]));
        let payload_length = transport_len - data_offset;
        let payload_start = transport_offset + data_offset;
        let payload_end = payload_start + payload_length;
        return Some(ParsedPacket {
            flow_key: FlowKey {
                protocol: TransportProtocol::Tcp,
                local_address: src,
                local_port: src_port,
                remote_address: dst,
                remote_port: dst_port,
            },
            payload_length: payload_length as i32,
            payload_start,
            payload_end,
            closes_flow,
            tcp_sequence,
            tcp_syn,
        });
    }
    if proto == 17 {
        // UDP
        if transport_len < 8 {
            return None;
        }
        let src_port = u16::from_be_bytes([packet[transport_offset], packet[transport_offset + 1]]);
        let dst_port = u16::from_be_bytes([packet[transport_offset + 2], packet[transport_offset + 3]]);
        let udp_len = u16::from_be_bytes([packet[transport_offset + 4], packet[transport_offset + 5]]) as usize;
        let payload_length = if udp_len >= 8 && udp_len <= transport_len {
            udp_len - 8
        } else {
            transport_len - 8
        };
        let payload_start = transport_offset + 8;
        let payload_end = payload_start + payload_length;
        return Some(ParsedPacket {
            flow_key: FlowKey {
                protocol: TransportProtocol::Udp,
                local_address: src,
                local_port: src_port,
                remote_address: dst,
                remote_port: dst_port,
            },
            payload_length: payload_length as i32,
            payload_start,
            payload_end,
            closes_flow: false,
            tcp_sequence: None,
            tcp_syn: false,
        });
    }
    None
}

/// Result of one received batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchResult {
    pub lost: usize,
    pub send_error: Option<String>,
}

/// One received batch: each packet is handled, the ones that go now are reinjected together,
/// and only then does the pacer get the ones it delayed, so none of those can leave ahead of a
/// packet this batch sends. Returns how many packets are counted lost to a failed send.
pub fn handle_batch(
    buffer: &mut [u8],
    total_bytes: usize,
    addr_buffer: &mut [WinDivertAddress],
    total_packets: usize,
    should_send_now: &mut dyn FnMut(&[u8], &WinDivertAddress) -> Result<bool, String>,
    on_packet_error: &mut dyn FnMut(String),
    send: &mut dyn FnMut(&[u8], &[WinDivertAddress]) -> Result<(), String>,
    scheduler: &PacketScheduler,
) -> BatchResult {
    struct CommitGuard<'a>(&'a PacketScheduler);
    impl Drop for CommitGuard<'_> {
        fn drop(&mut self) {
            // Even when the batch failed partway, what it delayed was charged for and still goes.
            self.0.commit_staged();
        }
    }
    let _guard = CommitGuard(scheduler);
    let kept = filter_batch(
        buffer,
        total_bytes,
        addr_buffer,
        total_packets,
        should_send_now,
        on_packet_error,
    );
    let (lost, send_error) = send_kept(send, buffer, addr_buffer, kept);
    BatchResult { lost, send_error }
}

/// Walks a concatenated WinDivert batch, invokes `should_send_now` on each packet, and compacts
/// packets that should be reinjected immediately in-place (zero-copy when all pass). A packet
/// whose handling fails is dropped on its own and reported to `on_error`.
pub fn filter_batch(
    buffer: &mut [u8],
    total_bytes: usize,
    addr_buffer: &mut [WinDivertAddress],
    total_packets: usize,
    should_send_now: &mut dyn FnMut(&[u8], &WinDivertAddress) -> Result<bool, String>,
    on_error: &mut dyn FnMut(String),
) -> KeptPackets {
    let total_bytes = total_bytes.min(buffer.len());
    let mut offset = 0usize;
    let mut send_bytes = 0usize;
    let mut send_count = 0usize;
    let mut compacting = false;
    let mut i = 0usize;
    while i < total_packets && offset < total_bytes {
        let pkt_len = slice_packet_length(&buffer[offset..total_bytes]);
        let remaining_len = total_bytes - offset;
        // The last packet has to end where the batch does, or it isn't one whole packet either.
        if pkt_len <= 0 || (i == total_packets - 1 && pkt_len as usize != remaining_len) {
            // Cannot split remaining bytes cleanly; pass the entire remainder through unchanged.
            let rem_bytes = total_bytes - offset;
            let rem_packets = total_packets - i;
            if compacting {
                buffer.copy_within(offset..offset + rem_bytes, send_bytes);
                addr_buffer.copy_within(i..i + rem_packets, send_count);
            }
            return KeptPackets {
                bytes: send_bytes,
                count: send_count,
                remainder_bytes: rem_bytes,
                remainder_count: rem_packets,
            };
        }
        let pkt_len = pkt_len as usize;
        let addr = addr_buffer[i];
        let result = should_send_now(&buffer[offset..offset + pkt_len], &addr);
        let send_now = match result {
            Ok(value) => value,
            Err(error) => {
                // One packet that can't be handled is dropped alone, not with the rest of the batch.
                on_error(error);
                false
            }
        };
        if send_now {
            if compacting {
                buffer.copy_within(offset..offset + pkt_len, send_bytes);
                addr_buffer[send_count] = addr;
            }
            send_bytes += pkt_len;
            send_count += 1;
        } else {
            compacting = true;
        }
        offset += pkt_len;
        i += 1;
    }
    KeptPackets {
        bytes: send_bytes,
        count: send_count,
        remainder_bytes: 0,
        remainder_count: 0,
    }
}

/// Reinjects what `filter_batch` kept: the cleanly split packets in one send, then any remainder
/// in a call of its own. A failed call is never retried. Returns `(lost, error)`.
pub fn send_kept(
    send: &mut dyn FnMut(&[u8], &[WinDivertAddress]) -> Result<(), String>,
    buffer: &[u8],
    addrs: &[WinDivertAddress],
    kept: KeptPackets,
) -> (usize, Option<String>) {
    let mut error: Option<String> = None;
    let mut lost = 0usize;
    if kept.count > 0 {
        let result = send(&buffer[..kept.bytes], &addrs[..kept.count]);
        if let Err(e) = result {
            lost += 1;
            error = Some(e);
        }
    }
    if kept.remainder_count > 0 {
        let start = kept.bytes;
        let end = start + kept.remainder_bytes;
        let result = send(
            &buffer[start..end],
            &addrs[kept.count..kept.count + kept.remainder_count],
        );
        if let Err(e) = result {
            lost += kept.remainder_count;
            error = Some(e);
        }
    }
    (lost, error)
}

/// Expose `DriverPreflight` result helpers through the module for callers that only import the
/// interceptor namespace.
pub fn sleep_for_interruptible(delay: Duration, cancel: &CancelToken) -> Result<(), CancelledError> {
    sleep_interruptible(delay, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring::traffic_monitor::TrafficMonitorOptions;
    use crate::monitoring::ServiceHostsSource;
    use crate::monitoring::TrafficUsageSource;
    use crate::rate_limiting::TokenBucket;
    use crate::rules::RuleEngine;
    use super::super::tunnel_adapters::Adapter;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::mpsc;

    #[derive(Default)]
    struct FakeServiceHosts {
        services: Mutex<HashMap<u32, Vec<String>>>,
    }

    impl FakeServiceHosts {
        fn new() -> Self {
            Self::default()
        }
        fn set(&self, process_id: u32, services: &[&str]) {
            self.services
                .lock()
                .insert(process_id, services.iter().map(|s| s.to_string()).collect());
        }
    }

    impl ServiceHostsSource for FakeServiceHosts {
        fn services_in(&self, process_id: u32) -> Option<Vec<String>> {
            self.services.lock().get(&process_id).cloned()
        }
        fn resolve(&self, process_id: u32, _process_name: &str) -> Option<Vec<String>> {
            self.services_in(process_id)
        }
        fn refresh(&self) {}
    }

    struct NoopDriverService;

    impl DriverService for NoopDriverService {
        fn query_state(&self) -> Result<super::super::windivert_driver_service::DriverServiceState, super::super::windivert_driver_service::DriverServiceError> {
            Ok(super::super::windivert_driver_service::DriverServiceState::Stopped)
        }
        fn registered_image_path(&self) -> Result<Option<String>, super::super::windivert_driver_service::DriverServiceError> {
            Ok(None)
        }
        fn delete_registration(&self) -> Result<(), super::super::windivert_driver_service::DriverServiceError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), super::super::windivert_driver_service::DriverServiceError> {
            Ok(())
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn pc() -> IpAddr {
        ip("192.168.1.27")
    }
    fn vm() -> IpAddr {
        ip("172.20.0.2")
    }
    fn server() -> IpAddr {
        ip("203.0.113.9")
    }

    fn limiter_with_pc_limit_used_up(include_lan: bool) -> ProcessRateLimiter {
        let limiter = ProcessRateLimiter::with_clock(Arc::new(|| 0));
        limiter.set_pc_limit(Some(onl_core::models::WholePcLimit {
            download_bytes_per_second: 10_000,
            upload_bytes_per_second: 10_000,
            include_lan,
            ..onl_core::models::WholePcLimit::OFF
        }));
        let max_delay = Duration::from_millis(MAX_DELAY_MS);
        assert!(limiter.try_reserve_whole_pc(UNOWNED_TRAFFIC_ID, 3_028, false, max_delay).is_some());
        assert!(limiter.try_reserve_whole_pc(UNOWNED_TRAFFIC_ID, 3_028, true, max_delay).is_some());
        limiter
    }

    fn new_monitor() -> Arc<TrafficMonitor> {
        TrafficMonitor::new(TrafficMonitorOptions {
            snapshot_interval: Duration::from_secs(1),
            sample_on_timer: false,
            ..Default::default()
        })
    }

    fn new_interceptor_with(
        flows: Arc<FlowTracker>,
        limiter: ProcessRateLimiter,
        monitor: Arc<TrafficMonitor>,
        hosts: Arc<dyn ServiceHostsSource>,
        adapters: Arc<TunnelAdapters>,
    ) -> WinDivertInterceptor {
        WinDivertInterceptor::with_tunnel_adapters(
            flows,
            limiter,
            Arc::new(RuleEngine::new()),
            monitor,
            Arc::new(NoopDriverService),
            hosts,
            adapters,
            None,
            None,
        )
    }

    fn empty_adapters() -> Arc<TunnelAdapters> {
        Arc::new(TunnelAdapters::with_sources(
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(None)),
            Arc::new(|| 0),
            Arc::new(|work| work()),
        ))
    }

    fn new_interceptor(limiter: ProcessRateLimiter, monitor: Arc<TrafficMonitor>) -> WinDivertInterceptor {
        new_interceptor_with(
            Arc::new(FlowTracker::new()),
            limiter,
            monitor,
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        )
    }

    fn network_addr(outbound: bool) -> WinDivertAddress {
        let mut addr = WinDivertAddress::default();
        addr.set_layer(super::super::windivert_address::WINDIVERT_LAYER_NETWORK);
        addr.set_outbound(outbound);
        addr
    }

    fn forwarded_addr() -> WinDivertAddress {
        let mut addr = WinDivertAddress::default();
        addr.set_layer(super::super::windivert_address::WINDIVERT_LAYER_NETWORK_FORWARD);
        addr
    }

    fn ipv4(src: IpAddr, dst: IpAddr, protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20 + transport.len()];
        packet[0] = 0x45;
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        if let IpAddr::V4(v) = src {
            packet[12..16].copy_from_slice(&v.octets());
        }
        if let IpAddr::V4(v) = dst {
            packet[16..20].copy_from_slice(&v.octets());
        }
        packet[20..].copy_from_slice(transport);
        packet
    }

    fn tcp(src_port: u16, dst_port: u16, payload: usize) -> Vec<u8> {
        let mut segment = vec![0u8; 20 + payload];
        segment[0..2].copy_from_slice(&src_port.to_be_bytes());
        segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = 0x18;
        segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
        segment
    }

    fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut datagram = vec![0u8; 8 + payload.len()];
        datagram[0..2].copy_from_slice(&src_port.to_be_bytes());
        datagram[2..4].copy_from_slice(&dst_port.to_be_bytes());
        let len = datagram.len() as u16;
        datagram[4..6].copy_from_slice(&len.to_be_bytes());
        datagram[8..].copy_from_slice(payload);
        datagram
    }

    fn ipv4_tcp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: usize) -> Vec<u8> {
        ipv4(src, dst, 6, &tcp(src_port, dst_port, payload))
    }

    fn ipv4_udp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        ipv4(src, dst, 17, &udp(src_port, dst_port, payload))
    }

    fn ipv6_tcp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: usize) -> Vec<u8> {
        let transport = tcp(src_port, dst_port, payload);
        let mut packet = vec![0u8; 40 + transport.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(transport.len() as u16).to_be_bytes());
        packet[6] = 6;
        packet[7] = 64;
        if let IpAddr::V6(v) = src {
            packet[8..24].copy_from_slice(&v.octets());
        }
        if let IpAddr::V6(v) = dst {
            packet[24..40].copy_from_slice(&v.octets());
        }
        packet[40..].copy_from_slice(&transport);
        packet
    }

    fn flow_key_tcp(local: IpAddr, local_port: u16, remote: IpAddr, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_address: local,
            local_port,
            remote_address: remote,
            remote_port,
        }
    }

    fn flow_key_udp(local: IpAddr, local_port: u16, remote: IpAddr, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Udp,
            local_address: local,
            local_port,
            remote_address: remote,
            remote_port,
        }
    }

    #[test]
    fn layer_flags_queues_and_batch_constants_match_windivert() {
        assert_eq!(FLOW_LAYER_FLAGS, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        assert_eq!(NETWORK_LAYER_FLAGS, 0);
        assert_eq!(FORWARD_LAYER_FLAGS, 0);
        assert_eq!(NETWORK_QUEUE_LENGTH, 16_384);
        assert_eq!(NETWORK_QUEUE_BYTES, 33_554_432);
        assert!((16..=255).contains(&NETWORK_BATCH_SIZE));
        assert!((16..=255).contains(&FLOW_BATCH_SIZE));
        assert!(NETWORK_BUFFER_BYTES >= NETWORK_BATCH_SIZE * (40 + 0xFFFF));
    }

    #[test]
    fn unowned_packet_waits_for_whole_pc_limit() {
        let monitor = new_monitor();
        let interceptor = new_interceptor(limiter_with_pc_limit_used_up(false), monitor.clone());
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50123, 1000),
            &network_addr(false)
        ));
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50123, server(), 443, 1000),
            &network_addr(true)
        ));
        assert_eq!(interceptor.total_delayed(), 2);
        assert!(monitor.take_snapshot().processes.is_empty());
    }

    #[test]
    fn unowned_packet_leaves_lookups_acks_and_local_network_free() {
        let monitor = new_monitor();
        let interceptor = new_interceptor(limiter_with_pc_limit_used_up(true), monitor);
        let resolver = ip("1.1.1.1");
        assert!(interceptor.process_network_packet(
            &ipv4_udp(resolver, 53, pc(), 51000, &[0u8; 100]),
            &network_addr(false)
        ));
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50123, 0),
            &network_addr(false)
        ));
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(ip("192.168.1.50"), 445, pc(), 50124, 1000),
            &network_addr(false)
        ));
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, vm(), 40000, 1000),
            &network_addr(true)
        ));
        assert_eq!(interceptor.total_delayed(), 0);
    }

    #[test]
    fn unparsed_packet_counts_by_size_but_not_vpn_carrier_or_icmp() {
        let monitor = new_monitor();
        let interceptor = new_interceptor(limiter_with_pc_limit_used_up(false), monitor);
        let mut fragment = ipv4(server(), pc(), 17, &[0u8; 1000]);
        fragment[6..8].copy_from_slice(&185u16.to_be_bytes());
        assert!(!interceptor.process_network_packet(&fragment, &network_addr(false)));
        assert!(interceptor.process_network_packet(
            &ipv4(server(), pc(), 50, &[0u8; 1000]),
            &network_addr(false)
        ));
        assert!(interceptor.process_network_packet(
            &ipv4(server(), pc(), 1, &[0u8; 1000]),
            &network_addr(false)
        ));
        assert_eq!(interceptor.total_delayed(), 1);
    }

    #[test]
    fn routed_packet_counts_by_where_far_end_is() {
        let monitor = new_monitor();
        let interceptor = new_interceptor(limiter_with_pc_limit_used_up(true), monitor);
        assert!(!interceptor.process_forward_packet(
            &ipv4_tcp(server(), 443, vm(), 40000, 1000),
            &forwarded_addr()
        ));
        assert!(!interceptor.process_forward_packet(
            &ipv4_tcp(vm(), 40000, server(), 443, 1000),
            &forwarded_addr()
        ));
        assert!(!interceptor.process_forward_packet(
            &ipv4(server(), vm(), 50, &[0u8; 1000]),
            &forwarded_addr()
        ));
        assert_eq!(interceptor.total_delayed(), 3);
        assert!(interceptor.process_forward_packet(
            &ipv4_udp(ip("1.1.1.1"), 53, vm(), 40001, &[0u8; 100]),
            &forwarded_addr()
        ));
        assert!(interceptor.process_forward_packet(
            &ipv4_tcp(server(), 443, vm(), 40000, 0),
            &forwarded_addr()
        ));
        assert!(interceptor.process_forward_packet(
            &ipv4_tcp(ip("192.168.1.50"), 445, vm(), 40002, 1000),
            &forwarded_addr()
        ));
        assert!(interceptor.process_forward_packet(
            &ipv4(server(), vm(), 1, &[0u8; 1000]),
            &forwarded_addr()
        ));
        assert_eq!(interceptor.total_delayed(), 3);
    }

    #[test]
    fn service_host_carrying_windows_vpn_leaves_server_traffic_out_of_pc_limit() {
        let monitor = new_monitor();
        let flows = Arc::new(FlowTracker::new());
        let hosts = Arc::new(FakeServiceHosts::new());
        const GROUPED: u32 = 0x7FFF_FF00;
        const APP: u32 = 0x7FFF_FF04;
        hosts.set(GROUPED, &["BITS", "SstpSvc", "RasMan"]);
        let ras: IpAddr = ip("198.51.100.20");
        flows.register_flow(flow_key_tcp(pc(), 50123, ras, 443), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), 50124, server(), 443), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_udp(pc(), 4500, ras, 4500), SYSTEM_PROCESS_ID, "System", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), 50125, ras, 443), APP, "chrome", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), None, None);
        let adapters = Arc::new(TunnelAdapters::with_sources(
            Arc::new(|| Ok(Vec::new())),
            Arc::new(move || Ok(vec![ras])),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(None)),
            Arc::new(|| 0),
            Arc::new(|work| work()),
        ));
        adapters.side_of(0);
        let interceptor = new_interceptor_with(flows, limiter_with_pc_limit_used_up(false), monitor, hosts, adapters);

        assert!(interceptor.process_network_packet(&ipv4_tcp(pc(), 50123, ras, 443, 1000), &network_addr(true)));
        assert!(interceptor.process_network_packet(&ipv4_tcp(ras, 443, pc(), 50123, 1000), &network_addr(false)));
        assert!(interceptor.process_network_packet(&ipv4_udp(pc(), 4500, ras, 4500, &[0u8; 1000]), &network_addr(true)));
        assert_eq!(interceptor.total_delayed(), 0);

        assert!(!interceptor.process_network_packet(&ipv4_tcp(server(), 443, pc(), 50124, 1000), &network_addr(false)));
        assert!(!interceptor.process_network_packet(&ipv4_tcp(ras, 443, pc(), 50125, 1000), &network_addr(false)));
        assert_eq!(interceptor.total_delayed(), 2);
    }

    #[test]
    fn service_host_running_ip_helper_leaves_transition_server_traffic_free() {
        let monitor = new_monitor();
        let flows = Arc::new(FlowTracker::new());
        let hosts = Arc::new(FakeServiceHosts::new());
        const GROUPED: u32 = 0x7FFF_FF00;
        const APP: u32 = 0x7FFF_FF04;
        hosts.set(GROUPED, &["Schedule", "iphlpsvc", "BITS"]);
        let teredo_server = ip("65.54.227.120");
        let teredo_second = ip("65.54.227.121");
        let iphttps_server = ip("198.51.100.44");
        flows.register_flow(flow_key_udp(pc(), 50200, teredo_server, 3544), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_udp(pc(), 50201, teredo_second, 3544), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), 50202, iphttps_server, 443), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), 50203, iphttps_server, 443), SYSTEM_PROCESS_ID, "System", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), 50204, server(), 443), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), 50205, iphttps_server, 443), APP, "chrome", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), None, None);
        let teredo = Adapter::new(70, 131, "Teredo Tunneling Pseudo-Interface")
            .with_addresses(vec![ip("2001:0:4136:e378:8000:63bf:3fff:fdd2")]);
        let adapters = Arc::new(TunnelAdapters::with_sources(
            Arc::new(move || Ok(vec![teredo.clone()])),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(move || Ok(vec![iphttps_server])),
            Arc::new(|| Ok(None)),
            Arc::new(|| 0),
            Arc::new(|work| work()),
        ));
        adapters.side_of(0);
        let interceptor = new_interceptor_with(flows, limiter_with_pc_limit_used_up(false), monitor, hosts, adapters);

        assert!(interceptor.process_network_packet(&ipv4_udp(pc(), 50200, teredo_server, 3544, &[0u8; 1000]), &network_addr(true)));
        assert!(interceptor.process_network_packet(&ipv4_udp(teredo_server, 3544, pc(), 50200, &[0u8; 1000]), &network_addr(false)));
        assert!(interceptor.process_network_packet(&ipv4_udp(teredo_second, 3544, pc(), 50201, &[0u8; 1000]), &network_addr(false)));
        assert!(interceptor.process_network_packet(&ipv4_tcp(pc(), 50202, iphttps_server, 443, 1000), &network_addr(true)));
        assert!(interceptor.process_network_packet(&ipv4_tcp(iphttps_server, 443, pc(), 50202, 1000), &network_addr(false)));
        assert!(interceptor.process_network_packet(&ipv4_tcp(iphttps_server, 443, pc(), 50203, 1000), &network_addr(false)));
        assert_eq!(interceptor.total_delayed(), 0);

        assert!(!interceptor.process_network_packet(&ipv4_tcp(server(), 443, pc(), 50204, 1000), &network_addr(false)));
        assert!(!interceptor.process_network_packet(&ipv4_tcp(iphttps_server, 443, pc(), 50205, 1000), &network_addr(false)));
        assert_eq!(interceptor.total_delayed(), 2);
    }

    #[test]
    fn teredo_through_relay_stays_free_by_teredo_port() {
        let monitor = new_monitor();
        let flows = Arc::new(FlowTracker::new());
        let hosts = Arc::new(FakeServiceHosts::new());
        const GROUPED: u32 = 0x7FFF_FF00;
        hosts.set(GROUPED, &["Schedule", "iphlpsvc", "BITS"]);
        let teredo_port: u16 = 61964;
        let relay = ip("203.0.113.80");
        let peer = ip("198.51.100.90");
        flows.register_flow(flow_key_udp(pc(), teredo_port, relay, 3544), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_udp(pc(), teredo_port, peer, 51413), SYSTEM_PROCESS_ID, "System", None, None, None);
        flows.register_flow(flow_key_udp(pc(), 50300, relay, 3544), GROUPED, "svchost", None, None, None);
        flows.register_flow(flow_key_tcp(pc(), teredo_port, server(), 443), GROUPED, "svchost", None, None, None);
        let teredo = Adapter::new(70, 131, "Teredo Tunneling Pseudo-Interface")
            .with_addresses(vec![ip("2001:0:4136:e378:8000:63bf:3fff:fdd2")]);
        let adapters = Arc::new(TunnelAdapters::with_sources(
            Arc::new(move || Ok(vec![teredo.clone()])),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(move || Ok(Some(teredo_port))),
            Arc::new(|| 0),
            Arc::new(|work| work()),
        ));
        adapters.side_of(0);
        let interceptor = new_interceptor_with(flows, limiter_with_pc_limit_used_up(false), monitor, hosts, adapters);

        assert!(interceptor.process_network_packet(&ipv4_udp(pc(), teredo_port, relay, 3544, &[0u8; 1000]), &network_addr(true)));
        assert!(interceptor.process_network_packet(&ipv4_udp(relay, 3544, pc(), teredo_port, &[0u8; 1000]), &network_addr(false)));
        assert!(interceptor.process_network_packet(&ipv4_udp(peer, 51413, pc(), teredo_port, &[0u8; 1000]), &network_addr(false)));
        assert_eq!(interceptor.total_delayed(), 0);

        assert!(!interceptor.process_network_packet(&ipv4_udp(pc(), 50300, relay, 3544, &[0u8; 1000]), &network_addr(true)));
        assert!(!interceptor.process_network_packet(&ipv4_tcp(server(), 443, pc(), teredo_port, 1000), &network_addr(false)));
        assert_eq!(interceptor.total_delayed(), 2);
    }

    #[test]
    fn kernel_flow_on_lookup_port_counts_once_it_carries_more_than_lookups() {
        let monitor = new_monitor();
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(flow_key_udp(pc(), 51820, server(), 53), SYSTEM_PROCESS_ID, "System", None, None, None);
        let interceptor = new_interceptor_with(
            flows,
            limiter_with_pc_limit_used_up(false),
            monitor,
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        assert!(interceptor.process_network_packet(&ipv4_udp(pc(), 51820, server(), 53, &[0u8; 100]), &network_addr(true)));
        assert!(!interceptor.process_network_packet(&ipv4_udp(pc(), 51820, server(), 53, &[0u8; 1300]), &network_addr(true)));
        assert!(!interceptor.process_network_packet(&ipv4_udp(pc(), 51820, server(), 53, &[0u8; 32]), &network_addr(true)));
        assert!(!interceptor.process_network_packet(&ipv4_udp(server(), 53, pc(), 51820, &[0u8; 100]), &network_addr(false)));

        assert!(!interceptor.process_network_packet(&ipv4_udp(pc(), 40000, server(), 123, &[0u8; 1300]), &network_addr(true)));
        assert!(!interceptor.process_network_packet(&ipv4_udp(pc(), 40000, server(), 123, &[0u8; 48]), &network_addr(true)));

        assert!(interceptor.process_network_packet(&ipv4_udp(pc(), 51000, ip("1.1.1.1"), 53, &[0u8; 100]), &network_addr(true)));
    }

    #[test]
    fn routed_packet_with_no_pc_limit_goes_straight_through() {
        let monitor = new_monitor();
        let interceptor = new_interceptor(ProcessRateLimiter::with_clock(Arc::new(|| 0)), monitor);
        assert!(interceptor.process_forward_packet(&ipv4_tcp(server(), 443, vm(), 40000, 1000), &forwarded_addr()));
        assert!(interceptor.process_network_packet(&ipv4_tcp(server(), 443, pc(), 50123, 1000), &network_addr(false)));
    }

    #[test]
    fn parse_packet_attribution_tcp_flags_and_ipv6() {
        let tracker = Arc::new(FlowTracker::new());
        tracker.register_flow(flow_key_tcp(pc(), 50123, ip("104.20.23.154"), 443), 4242, "browser", None, None, None);
        let remote = ip("104.20.23.154");
        for outbound in [true, false] {
            let packet = if outbound {
                ipv4_tcp(pc(), 50123, remote, 443, 100)
            } else {
                ipv4_tcp(remote, 443, pc(), 50123, 100)
            };
            let parsed = parse_packet(&packet).expect("parsed");
            assert_eq!(parsed.payload_length, 100);
            assert_eq!(parsed.payload(&packet).len(), 100);
            assert_eq!(tracker.lookup_process_id(parsed.flow_key), Some(4242));
        }

        for &(flags, closes) in &[(0x10u8, false), (0x02, false), (0x18, false), (0x11, true), (0x14, true), (0x04, true)] {
            let mut packet = ipv4_tcp(pc(), 50123, remote, 443, 0);
            packet[20 + 13] = flags;
            let parsed = parse_packet(&packet).expect("parsed");
            assert_eq!(parsed.payload_length, 0);
            assert_eq!(parsed.closes_flow, closes);
        }
        let udp_packet = ipv4_udp(pc(), 50000, ip("8.8.8.8"), 53, &[0x05]);
        assert!(!parse_packet(&udp_packet).unwrap().closes_flow);

        let v6_tracker = FlowTracker::new();
        let v6_local = ip("2001:db8::10");
        let v6_remote = ip("2001:db8:1::20");
        v6_tracker.register_flow(flow_key_tcp(v6_local, 61000, v6_remote, 80), 777, "curl", None, None, None);
        let packet = ipv6_tcp(v6_remote, 80, v6_local, 61000, 32);
        let parsed = parse_packet(&packet).expect("parsed");
        assert_eq!(v6_tracker.lookup_process_id(parsed.flow_key), Some(777));
    }

    #[test]
    fn parse_packet_rejects_fragments_esp_and_parses_hop_by_hop() {
        let mut packet = ipv4_tcp(ip("10.0.0.1"), 1001, ip("10.0.0.2"), 443, 20);
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(parse_packet(&packet).is_none());
        let esp = ipv4(ip("10.0.0.1"), ip("10.0.0.2"), 50, &[0u8; 32]);
        assert!(parse_packet(&esp).is_none());

        let segment = tcp(54321, 443, 30);
        let mut ext = vec![0u8; 8];
        ext[0] = 6;
        ext[1] = 0;
        let mut packet = vec![0u8; 40 + ext.len() + segment.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((ext.len() + segment.len()) as u16).to_be_bytes());
        packet[6] = 0;
        packet[7] = 64;
        if let IpAddr::V6(v) = ip("2001:db8::1") {
            packet[8..24].copy_from_slice(&v.octets());
        }
        if let IpAddr::V6(v) = ip("2001:db8::2") {
            packet[24..40].copy_from_slice(&v.octets());
        }
        packet[40..48].copy_from_slice(&ext);
        packet[48..].copy_from_slice(&segment);
        let parsed = parse_packet(&packet).expect("parsed");
        assert_eq!(parsed.flow_key.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.flow_key.local_port, 54321);
        assert_eq!(parsed.flow_key.remote_port, 443);
        assert_eq!(parsed.payload_length, 30);
    }

    #[test]
    fn packet_endpoints_put_remote_side_first_for_inbound() {
        let local = pc();
        let remote = ip("104.20.23.154");
        let inbound = parse_packet(&ipv4_tcp(remote, 443, local, 50123, 10)).unwrap().flow_key;
        let outbound = parse_packet(&ipv4_tcp(local, 50123, remote, 443, 10)).unwrap().flow_key;
        let from_inbound = PacketEndpoints::from(&inbound, false);
        let from_outbound = PacketEndpoints::from(&outbound, true);
        assert_eq!(from_inbound, from_outbound);
        assert_eq!(from_inbound.remote_address, remote);
        assert_eq!(from_inbound.remote_port, 443);
        assert_eq!(from_inbound.local_address, local);
        assert_eq!(from_inbound.local_port, 50123);
    }

    fn dns_query(id: u16, name: &str) -> Vec<u8> {
        dns_message(id, false, name, &[])
    }

    fn dns_write_name(out: &mut Vec<u8>, name: &str) {
        for part in name.split('.') {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        out.push(0);
    }

    fn dns_message(id: u16, response: bool, question: &str, answers: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&(if response { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        dns_write_name(&mut out, question);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for (name, rtype, data) in answers {
            dns_write_name(&mut out, name);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn dns_response(domain: &str, answer: [u8; 4]) -> Vec<u8> {
        dns_message(0x3412, true, domain, &[(domain, 1, answer.to_vec())])
    }

    #[test]
    fn dns_answer_to_sent_lookup_is_cached_and_forgeries_are_not() {
        let cache = DnsDomainCache::new();
        let answer_ip = ip("93.184.216.34");
        let query_packet = ipv4_udp(pc(), 51000, ip("1.1.1.1"), 53, &dns_query(0x3412, "example.com"));
        let reply_packet = ipv4_udp(ip("1.1.1.1"), 53, pc(), 51000, &dns_response("example.com", [93, 184, 216, 34]));
        let query = parse_packet(&query_packet).unwrap();
        let reply = parse_packet(&reply_packet).unwrap();
        assert!(!try_cache_dns_response(&cache, &query.flow_key, true, query.payload(&query_packet)));
        assert!(try_cache_dns_response(&cache, &reply.flow_key, false, reply.payload(&reply_packet)));
        assert_eq!(cache.lookup_domain(answer_ip).as_deref(), Some("example.com"));

        let fresh = DnsDomainCache::new();
        assert!(!try_cache_dns_response(&fresh, &reply.flow_key, false, reply.payload(&reply_packet)));
        assert_eq!(fresh.count(), 0);

        let outbound_response = ipv4_udp(
            pc(),
            51000,
            ip("1.1.1.1"),
            53,
            &dns_response("example.com", [93, 184, 216, 34]),
        );
        let parsed = parse_packet(&outbound_response).unwrap();
        assert!(!try_cache_dns_response(&fresh, &parsed.flow_key, true, parsed.payload(&outbound_response)));
        assert_eq!(fresh.count(), 0);

        let other_port = ipv4_udp(
            ip("1.1.1.1"),
            5353,
            pc(),
            53,
            &dns_response("example.com", [93, 184, 216, 34]),
        );
        let parsed = parse_packet(&other_port).unwrap();
        assert!(!try_cache_dns_response(&fresh, &parsed.flow_key, false, parsed.payload(&other_port)));
    }

    fn concat(packets: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for packet in packets {
            out.extend_from_slice(packet);
        }
        out
    }

    fn numbered_addrs(count: usize) -> Vec<WinDivertAddress> {
        (1..=count)
            .map(|i| {
                let mut addr = WinDivertAddress::default();
                addr.set_timestamp(i as i64);
                addr
            })
            .collect()
    }

    fn test_packet(port: u16, payload: usize) -> Vec<u8> {
        ipv4_tcp(ip("10.0.0.1"), port, ip("10.0.0.2"), 443, payload)
    }

    #[test]
    fn slice_packet_length_splits_ipv4_and_ipv6_packets() {
        let p1 = ipv4_tcp(ip("10.0.0.1"), 1234, ip("10.0.0.2"), 443, 100);
        let p2 = ipv6_tcp(ip("2001:db8::1"), 5678, ip("2001:db8::2"), 80, 50);
        let p3 = ipv4_udp(ip("10.0.0.1"), 5000, ip("8.8.8.8"), 53, &[0u8; 24]);
        let combined = concat(&[&p1, &p2, &p3]);
        assert_eq!(slice_packet_length(&combined), p1.len() as i32);
        assert_eq!(slice_packet_length(&combined[p1.len()..]), p2.len() as i32);
        assert_eq!(slice_packet_length(&combined[p1.len() + p2.len()..]), p3.len() as i32);
    }

    #[test]
    fn filter_batch_drops_throwing_packet_alone_and_compacts() {
        let p1 = test_packet(1001, 10);
        let p2 = test_packet(1002, 25);
        let p3 = test_packet(1003, 40);
        let p4 = test_packet(1004, 15);
        let mut buf = concat(&[&p1, &p2, &p3, &p4]);
        let total = buf.len();
        let mut addrs = numbered_addrs(4);
        let mut errors = Vec::new();
        let kept = filter_batch(
            &mut buf,
            total,
            &mut addrs,
            4,
            &mut |_packet, addr| {
                if addr.timestamp() == 2 {
                    Err("boom".into())
                } else {
                    Ok(true)
                }
            },
            &mut |error| errors.push(error),
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(
            kept,
            KeptPackets {
                bytes: p1.len() + p3.len() + p4.len(),
                count: 3,
                remainder_bytes: 0,
                remainder_count: 0
            }
        );
        let timestamps: Vec<i64> = addrs.iter().take(3).map(|a| a.timestamp()).collect();
        assert_eq!(timestamps, vec![1, 3, 4]);
        assert_eq!(&buf[..kept.bytes], concat(&[&p1, &p3, &p4]).as_slice());

        let mut buf = concat(&[&p1, &p2, &p3, &p4]);
        let total = buf.len();
        let mut addrs = numbered_addrs(4);
        let kept = filter_batch(
            &mut buf,
            total,
            &mut addrs,
            4,
            &mut |_p, addr| Ok(addr.timestamp() == 1 || addr.timestamp() == 3),
            &mut |_| {},
        );
        assert_eq!(kept.count, 2);
        assert_eq!(kept.bytes, p1.len() + p3.len());
        assert_eq!(kept.remainder_count, 0);
        assert_eq!(addrs[0].timestamp(), 1);
        assert_eq!(addrs[1].timestamp(), 3);
        assert_eq!(&buf[..p1.len()], p1.as_slice());
        assert_eq!(&buf[p1.len()..p1.len() + p3.len()], p3.as_slice());
    }

    #[test]
    fn filter_batch_remainder_and_short_last_packet_are_sent_apart() {
        let p1 = test_packet(1001, 10);
        let p2 = test_packet(1002, 20);
        let junk = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let mut buf = concat(&[&p1, &p2, &junk]);
        let total = buf.len();
        let mut addrs = numbered_addrs(4);
        let kept = filter_batch(
            &mut buf,
            total,
            &mut addrs,
            4,
            &mut |_p, addr| Ok(addr.timestamp() != 1),
            &mut |_| {},
        );
        assert_eq!(
            kept,
            KeptPackets {
                bytes: p2.len(),
                count: 1,
                remainder_bytes: junk.len(),
                remainder_count: 2
            }
        );
        let timestamps: Vec<i64> = addrs.iter().take(3).map(|a| a.timestamp()).collect();
        assert_eq!(timestamps, vec![2, 3, 4]);
        let mut calls = Vec::new();
        let (lost, error) = send_kept(
            &mut |packets, _| {
                calls.push(packets.len());
                Ok(())
            },
            &buf[..total],
            &addrs,
            kept,
        );
        assert_eq!(calls, vec![p2.len(), junk.len()]);
        assert_eq!(lost, 0);
        assert!(error.is_none());

        let p1 = test_packet(1001, 10);
        let trailing = [0xEEu8, 0xEE];
        let mut buf = concat(&[&p1, &trailing]);
        let total = buf.len();
        let mut addrs = numbered_addrs(1);
        let mut handled = 0;
        let kept = filter_batch(
            &mut buf,
            total,
            &mut addrs,
            1,
            &mut |_p, _a| {
                handled += 1;
                Ok(true)
            },
            &mut |_| {},
        );
        assert_eq!(handled, 0);
        assert_eq!(
            kept,
            KeptPackets {
                bytes: 0,
                count: 0,
                remainder_bytes: total,
                remainder_count: 1
            }
        );
    }

    #[test]
    fn send_kept_does_not_retry_failed_batch() {
        let p1 = test_packet(1001, 10);
        let p2 = test_packet(1002, 20);
        let p3 = test_packet(1003, 30);
        let buf = concat(&[&p1, &p2, &p3]);
        let addrs = numbered_addrs(3);
        let mut delivered: Vec<i64> = Vec::new();
        let mut calls = 0;
        let (lost, error) = send_kept(
            &mut |_packets, sent| {
                calls += 1;
                let mut rejected = false;
                for address in sent {
                    if address.timestamp() == 2 {
                        rejected = true;
                    } else {
                        delivered.push(address.timestamp());
                    }
                }
                if rejected {
                    Err("Simulated injection failure".into())
                } else {
                    Ok(())
                }
            },
            &buf,
            &addrs,
            KeptPackets {
                bytes: buf.len(),
                count: 3,
                remainder_bytes: 0,
                remainder_count: 0,
            },
        );
        assert_eq!(calls, 1);
        assert_eq!(delivered, vec![1, 3]);
        assert_eq!(lost, 1);
        assert!(error.unwrap().contains("Simulated"));
    }

    #[test]
    fn handle_batch_sends_own_packets_before_delayed_ones() {
        let p1 = test_packet(1001, 10);
        let p2 = test_packet(1001, 20);
        let mut buf = concat(&[&p1, &p2]);
        let total = buf.len();
        let mut addrs = numbered_addrs(2);
        let order = Arc::new(Mutex::new(Vec::<i64>::new()));
        let scheduler = PacketScheduler::new();
        let (tx, rx) = mpsc::channel::<Vec<i64>>();
        scheduler
            .set_sender(Arc::new(move |_bytes, sent| {
                let timestamps: Vec<i64> = sent.iter().map(|a| a.timestamp()).collect();
                let _ = tx.send(timestamps);
            }))
            .unwrap();
        let order_sched = order.clone();
        let result = handle_batch(
            &mut buf,
            total,
            &mut addrs,
            2,
            &mut |packet, addr| {
                if addr.timestamp() == 1 {
                    Ok(true)
                } else {
                    scheduler.stage(7, packet, addr, Duration::ZERO);
                    Ok(false)
                }
            },
            &mut |_| {},
            &mut |_packets, sent| {
                std::thread::sleep(Duration::from_millis(100));
                let mut order = order_sched.lock();
                order.extend(sent.iter().map(|a| a.timestamp()));
                Ok(())
            },
            &scheduler,
        );
        assert_eq!(result.lost, 0);
        let delayed = rx.recv_timeout(Duration::from_secs(2)).expect("delayed sent");
        assert_eq!(delayed, vec![2]);
        order.lock().extend(delayed);
        assert_eq!(*order.lock(), vec![1, 2]);
        scheduler.dispose();
    }

    #[test]
    fn handle_batch_commits_staged_packets_even_when_it_unwinds() {
        let p1 = test_packet(1001, 10);
        let p2 = test_packet(1001, 20);
        let mut buf = concat(&[&p1, &p2]);
        let total = buf.len();
        let mut addrs = numbered_addrs(2);
        let scheduler = PacketScheduler::new();
        let (tx, rx) = mpsc::channel::<i64>();
        scheduler
            .set_sender(Arc::new(move |_bytes, sent| {
                for a in sent {
                    let _ = tx.send(a.timestamp());
                }
            }))
            .unwrap();
        let sched_clone = scheduler.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle_batch(
                &mut buf,
                total,
                &mut addrs,
                2,
                &mut |packet, addr| {
                    if addr.timestamp() == 2 {
                        panic!("bad packet");
                    }
                    sched_clone.stage(7, packet, addr, Duration::ZERO);
                    Ok(false)
                },
                &mut |_| panic!("reporting it failed too"),
                &mut |_, _| Ok(()),
                &scheduler,
            )
        }));
        assert!(result.is_err());
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).ok(), Some(1));
        scheduler.dispose();
    }

    #[test]
    fn open_connections_are_active_newest_first_with_dns_names() {
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(flow_key_tcp(pc(), 50123, ip("93.184.216.34"), 443), 42, "browser", None, None, None);
        let cache = DnsDomainCache::new();
        cache.record_mapping(ip("93.184.216.34"), "example.com", None);
        let mut connections = flows.get_active_connections();
        connections[0].add_bytes_sent(123);
        connections[0].current_download_bytes_per_second = 4_000;
        connections[0].current_upload_bytes_per_second = 600;
        let list = open_connections(connections, &cache);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].process_id, 42);
        assert_eq!(list[0].protocol, "Tcp");
        assert_eq!(list[0].remote_host.as_deref(), Some("example.com"));
        assert_eq!(list[0].bytes_sent, 123);
        assert_eq!(list[0].current_download_bytes_per_second, 4_000);
        assert_eq!(list[0].current_upload_bytes_per_second, 600);
        assert_eq!(list[0].remote_port, 443);
    }

    #[test]
    fn start_without_available_driver_fails_cleanly_and_stop_is_safe() {
        let monitor = new_monitor();
        let interceptor = new_interceptor(ProcessRateLimiter::new(), monitor);
        let status = interceptor.status();
        assert!(!status.running);
        assert!(status.paused);
        match interceptor.start() {
            Ok(()) => {
                assert!(interceptor.is_running() || interceptor.is_open());
                interceptor.stop();
                assert!(!interceptor.is_running());
                assert!(!interceptor.is_open());
            }
            Err(error) => {
                assert!(!error.to_string().is_empty());
                assert!(!interceptor.is_running());
                assert!(!interceptor.is_open());
                assert!(interceptor.is_paused());
            }
        }
        interceptor.stop();
        interceptor.stop();
        let status = interceptor.status();
        assert_eq!(status.packets_blocked, 0);
        assert_eq!(status.packets_delayed, 0);
        assert_eq!(status.packets_dropped, 0);
        assert_eq!(status.packets_sent, 0);
    }

    #[test]
    fn interfaces_expose_open_connections_and_logs() {
        let monitor = new_monitor();
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(flow_key_tcp(pc(), 50123, server(), 443), 42, "browser", None, None, None);
        let interceptor = new_interceptor_with(
            flows,
            ProcessRateLimiter::new(),
            monitor,
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        let all = interceptor.get_open_connections(None);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].process_id, 42);
        assert_eq!(interceptor.get_open_connections(Some(42)).len(), 1);
        assert!(interceptor.get_open_connections(Some(7)).is_empty());
        assert!(interceptor.get_recent_connection_log(10).is_empty());
        let _: &dyn PacketInterceptor = &interceptor;
    }

    #[test]
    fn lookup_port_tunnel_limit_function_checks_against_token_bucket_helper() {
        let bucket = TokenBucket::new(1000);
        assert_eq!(bucket.capacity_bytes(), crate::rate_limiting::token_bucket::MIN_BURST_BYTES);
        let limiter = limiter_with_pc_limit_used_up(false);
        let scheduler = PacketScheduler::new();
        let (fate, _) = charge_unowned(
            &limiter,
            &scheduler,
            443,
            1000,
            false,
            false,
            server(),
            false,
            Side::Ordinary,
            false,
            false,
            0,
            0,
        );
        assert_eq!(fate, PacketFate::Delay);
        let (fate, _) = charge_unowned(
            &limiter,
            &scheduler,
            53,
            100,
            false,
            false,
            server(),
            false,
            Side::Ordinary,
            false,
            false,
            0,
            0,
        );
        assert_eq!(fate, PacketFate::Send);
    }

    #[test]
    fn packet_filter_leaves_out_only_dhcp_handshakes() {
        assert!(PACKET_FILTER.starts_with("not udp or ("));
        assert!(PACKET_FILTER.contains("udp.SrcPort != 68 or udp.DstPort != 67"));
        assert!(PACKET_FILTER.contains("udp.SrcPort != 67 or (udp.DstPort != 68 and udp.DstPort != 67)"));
        assert!(PACKET_FILTER.contains("udp.SrcPort != 546 or udp.DstPort != 547"));
        assert!(PACKET_FILTER.contains("udp.SrcPort != 547 or udp.DstPort != 546"));
        // A server answering from its own port on UDP 67 is not DHCP and is taken like the rest.
        assert_eq!(PACKET_FILTER.matches("udp.SrcPort != 67").count(), 1);
        assert!(!PACKET_FILTER.contains("SrcPort != 67 and"));
    }

    #[test]
    fn header_bytes_count_ip_transport_and_ethernet_headers_per_frame() {
        // 1460 payload in a 1500-byte IPv4+TCP packet: 40 bytes headers + 14 Ethernet.
        assert_eq!(header_bytes(1500, 1460), 54);
        // A 1040-byte packet with 1000 payload.
        assert_eq!(header_bytes(1040, 1000), 54);
        // A jumbo packet is split into frames each with its own headers: 3960 bytes = 3 frames
        // of 1460; packet is 4000 bytes, so 40+14 per frame.
        assert_eq!(header_bytes(4000, 3960), 3 * 54);
        // A bare ACK has no payload: the whole IP packet plus the frame header is counted.
        assert_eq!(header_bytes(40, 0), 54);
    }

    #[test]
    fn dropped_packet_is_not_counted_and_delayed_packet_is_counted_when_it_leaves() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        limiter.set_pc_limit(Some(onl_core::models::WholePcLimit {
            download_bytes_per_second: 10_000,
            upload_bytes_per_second: 0,
            include_lan: false,
            ..onl_core::models::WholePcLimit::OFF
        }));
        let max_delay = Duration::from_millis(MAX_DELAY_MS);
        assert!(limiter.try_reserve_whole_pc(UNOWNED_TRAFFIC_ID, 3_028, false, max_delay).is_some());
        let flows = Arc::new(FlowTracker::new());
        let flow_key = flow_key_tcp(pc(), 50123, server(), 443);
        flows.register_flow(flow_key, 4242, "game", Some(r"C:\Games\game.exe"), None, None);
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows.clone(),
            limiter,
            monitor.clone(),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        let (tx, rx) = mpsc::channel::<usize>();
        interceptor
            .scheduler()
            .set_sender(Arc::new(move |bytes: &[u8], _addrs: &[WinDivertAddress]| {
                let _ = tx.send(bytes.len());
            }))
            .unwrap();

        // 1000 bytes waits about 105 ms, so it is staged and not counted yet.
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50123, 1000),
            &network_addr(false)
        ));
        assert_eq!(monitor.get_process_info(4242).map(|info| info.total_bytes_received), Some(0));
        interceptor.scheduler().commit_staged();
        let sent_len = rx.recv_timeout(Duration::from_secs(2)).expect("delayed packet sent");
        assert_eq!(sent_len, 1040);
        let deadline = Instant::now() + Duration::from_secs(2);
        while monitor
            .get_process_info(4242)
            .is_none_or(|info| info.total_bytes_received != 1000)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(monitor.get_process_info(4242).map(|info| info.total_bytes_received), Some(1000));
        let connection = flows.lookup_connection(flow_key).unwrap();
        assert_eq!(connection.bytes_received, 1000);

        // A 60 KB packet would wait past 400 ms and is dropped: it is never counted.
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50124, 60_000),
            &network_addr(false)
        ));
        assert_eq!(interceptor.total_dropped(), 1);
        assert_eq!(monitor.get_process_info(4242).map(|info| info.total_bytes_received), Some(1000));
        assert_eq!(flows.lookup_connection(flow_key).unwrap().bytes_received, 1000);
    }

    #[test]
    fn bare_ack_is_sent_at_once_and_charged_to_the_upload_limit() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        limiter.set_pc_limit(Some(onl_core::models::WholePcLimit {
            download_bytes_per_second: 0,
            upload_bytes_per_second: 10_000,
            include_lan: false,
            follow_line: false,
        }));
        let max_delay = Duration::from_millis(MAX_DELAY_MS);
        assert!(limiter.try_reserve_whole_pc(UNOWNED_TRAFFIC_ID, 3_028, true, max_delay).is_some());
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(
            flow_key_tcp(pc(), 50123, server(), 443),
            4242,
            "game",
            Some(r"C:\Games\game.exe"),
            None,
            None,
        );
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows,
            limiter.clone(),
            monitor,
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        // The outbound ACK carries no data and goes at once, even with the bucket empty.
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50123, server(), 443, 0),
            &network_addr(true)
        ));
        // Its 40-byte IP packet plus the frame header is 54 bytes: with the bucket at 0, the next
        // 106 bytes wait (106 + 54) / 10_000 = 16 ms instead of 10.6 ms.
        let delay = limiter
            .try_reserve_whole_pc(UNOWNED_TRAFFIC_ID, 106, true, Duration::from_secs(1))
            .unwrap();
        assert!(
            delay >= Duration::from_millis(15) && delay <= Duration::from_millis(17),
            "delay {:?}",
            delay
        );
    }

    #[test]
    fn processes_of_one_app_share_its_limit_and_host_programs_do_not() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        limiter.set_limit(1, 0, 100_000);
        limiter.set_limit(2, 0, 100_000);
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(
            flow_key_tcp(pc(), 50001, server(), 443),
            1,
            "chrome",
            Some(r"C:\Program Files\Chrome\chrome.exe"),
            None,
            None,
        );
        flows.register_flow(
            flow_key_tcp(pc(), 50002, server(), 443),
            2,
            "chrome",
            Some(r"C:\Program Files\Chrome\chrome.exe"),
            None,
            None,
        );
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows,
            limiter.clone(),
            monitor,
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        // First process uses 4000 of the shared 5000-byte burst.
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50001, server(), 443, 4000),
            &network_addr(true)
        ));
        // The second process of the same program joins the app's bucket and waits ~30 ms.
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50002, server(), 443, 4000),
            &network_addr(true)
        ));
        assert_eq!(limiter.share_of(1), limiter.share_of(2));

        // Two Python processes are two unrelated scripts: each has the limit to itself.
        let clock2: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let host_limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock2.load(Ordering::SeqCst)));
        host_limiter.set_limit(3, 0, 100_000);
        host_limiter.set_limit(4, 0, 100_000);
        let host_flows = Arc::new(FlowTracker::new());
        host_flows.register_flow(
            flow_key_tcp(pc(), 50003, server(), 443),
            3,
            "python",
            Some(r"C:\Python\python.exe"),
            None,
            None,
        );
        host_flows.register_flow(
            flow_key_tcp(pc(), 50004, server(), 443),
            4,
            "python",
            Some(r"C:\Python\python.exe"),
            None,
            None,
        );
        let host_interceptor = new_interceptor_with(
            host_flows,
            host_limiter,
            new_monitor(),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        assert!(host_interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50003, server(), 443, 4000),
            &network_addr(true)
        ));
        assert!(host_interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50004, server(), 443, 4000),
            &network_addr(true)
        ));
    }

    #[test]
    fn connection_filtered_rule_paces_matches_with_one_shared_bucket() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(
            flow_key_tcp(pc(), 50001, server(), 443),
            42,
            "chrome",
            Some(r"C:\Program Files\Chrome\chrome.exe"),
            None,
            None,
        );
        let rules = Arc::new(RuleEngine::new());
        let mut rule = BandwidthRule {
            process_name: Some("chrome".to_string()),
            action: RuleAction::Limit,
            direction: RuleDirection::Download,
            download_bytes_per_second: 100_000,
            ..Default::default()
        };
        rule.remote_port_filter = Some(onl_core::models::PortFilter::parse("443"));
        rules.add_rule(rule).unwrap();
        let monitor = new_monitor();
        let interceptor = WinDivertInterceptor::with_tunnel_adapters(
            flows,
            limiter,
            rules,
            monitor,
            Arc::new(NoopDriverService),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
            None,
            None,
        );
        // First 4000 bytes use the rule's 5000-byte burst; the next 4000 wait ~30 ms.
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50001, 4000),
            &network_addr(false)
        ));
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50001, 4000),
            &network_addr(false)
        ));
        // Port 80 doesn't match the filtered rule and goes straight out.
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 80, pc(), 50001, 4000),
            &network_addr(false)
        ));
    }

    #[test]
    fn connection_limited_rule_gives_each_connection_its_own_burst() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        let flows = Arc::new(FlowTracker::new());
        for local_port in [50001u16, 50002u16] {
            flows.register_flow(
                flow_key_tcp(pc(), local_port, server(), 443),
                42,
                "chrome",
                Some(r"C:\Program Files\Chrome\chrome.exe"),
                None,
                None,
            );
        }
        let rules = Arc::new(RuleEngine::new());
        rules
            .add_rule(BandwidthRule {
                process_name: Some("chrome".to_string()),
                action: RuleAction::Limit,
                direction: RuleDirection::Download,
                download_bytes_per_second: 100_000,
                limit_each_connection: true,
                ..Default::default()
            })
            .unwrap();
        let interceptor = WinDivertInterceptor::with_tunnel_adapters(
            flows,
            limiter,
            rules,
            new_monitor(),
            Arc::new(NoopDriverService),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
            None,
            None,
        );
        // Each connection gets its own 5000-byte burst, so the first 4000 bytes of both go now.
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50001, 4000),
            &network_addr(false)
        ));
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50002, 4000),
            &network_addr(false)
        ));
        // The second packet of the first connection waits behind that connection's own debt.
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50001, 4000),
            &network_addr(false)
        ));
        // The other connection still has its own burst intact and does not wait behind flow 1.
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50002, 1000),
            &network_addr(false)
        ));
    }

    #[test]
    fn connection_filtered_rule_can_limit_each_connection_separately() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        let flows = Arc::new(FlowTracker::new());
        for local_port in [50001u16, 50002u16] {
            flows.register_flow(
                flow_key_tcp(pc(), local_port, server(), 443),
                42,
                "chrome",
                Some(r"C:\Program Files\Chrome\chrome.exe"),
                None,
                None,
            );
        }
        let rules = Arc::new(RuleEngine::new());
        let mut rule = BandwidthRule {
            process_name: Some("chrome".to_string()),
            action: RuleAction::Limit,
            direction: RuleDirection::Download,
            download_bytes_per_second: 100_000,
            limit_each_connection: true,
            remote_port_filter: Some(onl_core::models::PortFilter::parse("443")),
            ..Default::default()
        };
        rule.id = uuid::Uuid::new_v4();
        rules.add_rule(rule).unwrap();
        let interceptor = WinDivertInterceptor::with_tunnel_adapters(
            flows,
            limiter,
            rules,
            new_monitor(),
            Arc::new(NoopDriverService),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
            None,
            None,
        );
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50001, 4000),
            &network_addr(false)
        ));
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50002, 4000),
            &network_addr(false)
        ));
        assert!(!interceptor.process_network_packet(
            &ipv4_tcp(server(), 443, pc(), 50001, 4000),
            &network_addr(false)
        ));
    }

    #[test]
    fn service_own_traffic_bypasses_blocks_limits_and_accounting() {
        let own_pid = std::process::id();
        let limiter = ProcessRateLimiter::with_clock(Arc::new(|| 0));
        limiter.block(own_pid);
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(
            flow_key_tcp(pc(), 50001, server(), 443),
            own_pid,
            "onl-service",
            None,
            None,
            None,
        );
        let monitor = new_monitor();
        let rules = Arc::new(RuleEngine::new());
        rules
            .add_rule(BandwidthRule {
                process_name: Some("onl-service".to_string()),
                action: RuleAction::Block,
                ..Default::default()
            })
            .unwrap();
        let interceptor = WinDivertInterceptor::with_tunnel_adapters(
            flows,
            limiter,
            rules,
            monitor.clone(),
            Arc::new(NoopDriverService),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
            None,
            None,
        );
        assert!(interceptor.process_network_packet(
            &ipv4_tcp(pc(), 50001, server(), 443, 4000),
            &network_addr(true)
        ));
        assert!(monitor.get_process_info(own_pid).is_none());
        assert!(interceptor.get_open_connections(None).is_empty());
    }

    #[test]
    fn later_fragments_of_a_large_udp_datagram_are_charged_to_its_app() {
        let clock: Arc<AtomicI64> = Arc::new(AtomicI64::new(0));
        let limiter = ProcessRateLimiter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        limiter.set_limit(42, 10_000, 0);
        let flows = Arc::new(FlowTracker::new());
        flows.register_flow(
            flow_key_udp(server(), 5000, pc(), 50000),
            42,
            "game",
            Some(r"C:\Games\game.exe"),
            None,
            None,
        );
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows,
            limiter,
            monitor.clone(),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        // First fragment: 2000 bytes of a larger UDP datagram (MF set, UDP length 8008).
        let mut first = ipv4_udp(server(), 5000, pc(), 50000, &vec![0u8; 2000]);
        first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        first[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
        first[24..26].copy_from_slice(&8008u16.to_be_bytes());
        assert!(interceptor.process_network_packet(&first, &network_addr(false)));
        assert_eq!(monitor.get_process_info(42).map(|info| info.total_bytes_received), Some(2000));

        // Later fragment has no ports; its 2000 bytes still wait for the app's 10 KB/s bucket.
        let mut later = vec![0u8; 20 + 2000];
        later[0] = 0x45;
        let total = later.len() as u16;
        later[2..4].copy_from_slice(&total.to_be_bytes());
        later[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
        later[6..8].copy_from_slice(&(185u16).to_be_bytes());
        later[9] = 17;
        if let IpAddr::V4(v) = server() {
            later[12..16].copy_from_slice(&v.octets());
        }
        if let IpAddr::V4(v) = pc() {
            later[16..20].copy_from_slice(&v.octets());
        }
        assert!(!interceptor.process_network_packet(&later, &network_addr(false)));
        assert_eq!(interceptor.total_delayed(), 1);
    }

    #[test]
    fn forgetting_a_process_drops_packets_queued_for_its_own_limit() {
        let flows = Arc::new(FlowTracker::new());
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows.clone(),
            ProcessRateLimiter::new(),
            monitor,
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        interceptor.scheduler().enqueue(7, &[1, 2, 3, 4], &network_addr(true), Duration::ZERO);
        assert_eq!(interceptor.total_dropped(), 0);
        flows.forget_process(7, None, None);
        assert_eq!(interceptor.total_dropped(), 1);
        assert!(!interceptor.scheduler().has_queued(7, true));
    }

    #[test]
    fn non_dhcp_traffic_on_dhcp_ports_is_limited_like_anything_else() {
        // Only the handshake pairs are filtered at the driver; anything else on those ports
        // reaches the packet loop and counts for its app and the whole-PC limit.
        let limits = limits_for(
            ProcessProtection::None,
            TransportProtocol::Udp,
            67,
            500,
            false,
            true,
            true,
            false,
            false,
        );
        assert!(limits.whole_pc);
        assert!(limits.app);
        let limits = limits_for(
            ProcessProtection::None,
            TransportProtocol::Udp,
            547,
            500,
            false,
            true,
            true,
            false,
            false,
        );
        assert!(limits.whole_pc && limits.app);
    }

    #[test]
    fn merge_names_keeps_each_name_once() {
        assert_eq!(
            merge_names(Some(vec!["Example.com".into()]), Some(vec!["example.com".into(), "cdn.example.com".into()])),
            Some(vec!["Example.com".into(), "cdn.example.com".into()])
        );
        assert_eq!(merge_names(None, None), None);
        assert_eq!(merge_names(Some(vec![]), Some(vec!["a.test".into()])), Some(vec!["a.test".into()]));
    }

    #[test]
    fn app_key_follows_the_family_head_for_children() {
        use crate::rate_limiting::HostPrograms;
        let head = FamilyHead {
            process_id: 10,
            started_at: 1,
            name: "launcher".into(),
            path: Some(r"C:\Games\launcher.exe".into()),
        };
        // A child follows the head's program, so it shares the head's budget; the head keeps its own.
        assert_eq!(
            app_for_process(11, "helper", Some(r"C:\Temp\helper.exe"), None, Some(&head)),
            Some(HostPrograms::program_of("launcher", Some(r"C:\Games\launcher.exe")))
        );
        assert_eq!(
            app_for_process(10, "launcher", Some(r"C:\Games\launcher.exe"), None, Some(&head)),
            Some(HostPrograms::program_of("launcher", Some(r"C:\Games\launcher.exe")))
        );
    }

    #[test]
    fn packet_traffic_classifies_scope_internet_and_repeated() {
        let flows = FlowTracker::new();
        let key = flow_key_tcp(pc(), 50123, server(), 443);
        flows.register_flow(key, 42, "app", None, None, None);
        let conn = flows.lookup_connection(key).unwrap();

        let internet = PacketTraffic::for_packet(
            conn.clone(), 1000, 54, server(), false, false, Side::Ordinary, false,
        );
        assert_eq!(internet.scope, TrafficScope::Internet);
        assert!(internet.is_internet);
        assert!(!internet.repeated);
        assert_eq!(internet.wire_bytes, 1054);

        let local = PacketTraffic::for_packet(
            conn.clone(), 1000, 54, ip("192.168.1.50"), false, false, Side::Ordinary, false,
        );
        assert_eq!(local.scope, TrafficScope::Local);
        assert!(!local.is_internet);
        assert!(!local.repeated);

        let same_pc = PacketTraffic::for_packet(
            conn.clone(), 1000, 54, server(), true, false, Side::Ordinary, false,
        );
        assert_eq!(same_pc.scope, TrafficScope::All);
        assert!(!same_pc.is_internet);

        // Past a dial-up/VPN link a private address is out on the internet.
        let past_link = PacketTraffic::for_packet(
            conn.clone(), 1000, 54, ip("10.20.0.5"), false, true, Side::PastALink, false,
        );
        assert_eq!(past_link.scope, TrafficScope::Internet);
        assert!(past_link.is_internet);

        // The tunnel's own side repeats what its carrier side already counts.
        let tunnel = PacketTraffic::for_packet(
            conn.clone(), 1000, 54, server(), false, false, Side::CountedOnItsCarrier, false,
        );
        assert!(tunnel.repeated);
        assert!(!tunnel.is_internet);
        let windows_vpn = PacketTraffic::for_packet(
            conn, 1000, 54, server(), false, false, Side::Ordinary, true,
        );
        assert!(windows_vpn.repeated);
        assert!(!windows_vpn.is_internet);
    }

    #[test]
    fn loopback_packet_shows_in_speed_and_in_no_total() {
        let flows = Arc::new(FlowTracker::new());
        let key = flow_key_tcp(pc(), 50123, pc(), 8080);
        flows.register_flow(key, 42, "game", None, None, None);
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows,
            ProcessRateLimiter::new(),
            monitor.clone(),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        let mut addr = network_addr(true);
        addr.set_loopback(true);
        assert!(interceptor.process_network_packet(&ipv4_tcp(pc(), 50123, pc(), 8080, 1400), &addr));
        monitor.sample_rates();

        let usage = monitor.take_usage();
        assert_eq!(usage.total_bytes_sent, 0);
        assert_eq!(monitor.get_usage_totals()[0].total_bytes_sent, 0);
        assert_eq!(monitor.get_all_processes()[0].current_upload_bytes_per_second, 1400);
        assert_eq!(monitor.internet_bytes_moved(), (0, 0));
    }

    #[test]
    fn tunnel_packets_are_counted_as_repeated_and_not_on_the_internet_line() {
        let flows = Arc::new(FlowTracker::new());
        let key = flow_key_tcp(ip("10.8.0.2"), 50123, server(), 443);
        flows.register_flow(key, 42, "chrome", None, None, None);
        let adapters = Arc::new(TunnelAdapters::with_sources(
            Arc::new(|| {
                Ok(vec![
                    Adapter::new(5, 6, "Ethernet"),
                    Adapter::new(70, 53, "WireGuard Tunnel"),
                ])
            }),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(None)),
            Arc::new(|| 0),
            Arc::new(|work| work()),
        ));
        adapters.side_of(70);
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows,
            ProcessRateLimiter::new(),
            monitor.clone(),
            Arc::new(FakeServiceHosts::new()),
            adapters,
        );
        let mut addr = network_addr(false);
        addr.set_network_if_index(70);
        assert!(interceptor.process_network_packet(&ipv4_tcp(server(), 443, ip("10.8.0.2"), 50123, 1000), &addr));

        let app = monitor.get_process_info(42).unwrap();
        assert_eq!(app.total_bytes_received, 1000);
        assert_eq!(app.local_bytes_received, 0);
        assert_eq!(app.repeated_bytes_received, 1000);
        monitor.sample_rates();
        let snapshot = monitor.take_snapshot();
        assert_eq!(snapshot.total_download_bytes_per_second, 0);
        assert_eq!(snapshot.internet_download_bytes_per_second, 0);
        assert_eq!(monitor.take_usage().total_bytes_received, 0);
        assert_eq!(monitor.internet_bytes_moved(), (0, 0));
    }

    #[test]
    fn local_network_packet_is_split_out_of_internet_bytes_and_line_speed() {
        let flows = Arc::new(FlowTracker::new());
        let nas = ip("192.168.1.50");
        let key = flow_key_tcp(pc(), 50124, nas, 445);
        flows.register_flow(key, 42, "robocopy", None, None, None);
        let monitor = new_monitor();
        let interceptor = new_interceptor_with(
            flows,
            ProcessRateLimiter::new(),
            monitor.clone(),
            Arc::new(FakeServiceHosts::new()),
            empty_adapters(),
        );
        assert!(interceptor.process_network_packet(&ipv4_tcp(pc(), 50124, nas, 445, 1000), &network_addr(true)));
        let app = monitor.get_process_info(42).unwrap();
        assert_eq!(app.total_bytes_sent, 1000);
        assert_eq!(app.local_bytes_sent, 1000);
        monitor.sample_rates();
        let snapshot = monitor.take_snapshot();
        assert_eq!(snapshot.total_upload_bytes_per_second, 1000);
        assert_eq!(snapshot.internet_upload_bytes_per_second, 0);
        assert_eq!(monitor.internet_bytes_moved(), (0, 0));
    }

}
