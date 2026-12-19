//! Which network interfaces are VPN tunnels, and how the whole-PC limit counts packets crossing
//! them. With a VPN up, an app's packets cross WinDivert twice: on the tunnel as the app sent
//! them, and again encrypted on the real adapter. The whole-PC limit counts only the encrypted
//! side, so the same bytes don't count twice.

use super::route_hops;
use super::transition_servers;
use super::windows_vpn_servers;
use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

pub type ReadAdaptersFn = Arc<dyn Fn() -> Result<Vec<Adapter>, String> + Send + Sync>;
pub type ReadServersFn = Arc<dyn Fn() -> Result<Vec<IpAddr>, String> + Send + Sync>;
pub type ReadTeredoPortFn = Arc<dyn Fn() -> Result<Option<u16>, String> + Send + Sync>;
pub type RunFn = Arc<dyn Fn(Box<dyn FnOnce() + Send + 'static>) + Send + Sync>;

const REFRESH_EVERY_MS: i64 = 60_000;
const UNKNOWN_WAIT_MS: i64 = 2_000;
const UNCOUNTED_CARRIER_COUNTS_FOR_MS: i64 = 10_000;
const CARRIER_FORGOTTEN_AFTER_MS: i64 = 60_000;
const MAX_CARRIERS: usize = 32;

const PROP_VIRTUAL: i32 = 53;
const TUNNEL: i32 = 131;
const PPP: i32 = 23;

const VPN_MARKERS: &[&str] = &[
    "TAP-",
    "VPN",
    "Tunnel",
    "WireGuard",
    "Wintun",
    "AnyConnect",
    "Cisco Secure Client",
    "PANGP",
    "ZeroTier",
    "Hamachi",
    "Fortinet",
    "Juniper",
    "Pulse Secure",
    "Ivanti",
    "SonicWall",
    "Zscaler",
    "NordLynx",
    "ExpressVPN",
];

const TRANSITION_MARKERS: &[&str] = &["Teredo", "6to4", "ISATAP", "IP-HTTPS"];

// What only a tunnel's encrypted side is: IPv4 in IP, IPv6 in IP, GRE, ESP and AH.
const IPV4_IN_IP: i32 = 4;
const IPV6_IN_IP: i32 = 41;
const GRE: i32 = 47;
const ESP: i32 = 50;
const AH: i32 = 51;

const HOP_BY_HOP: i32 = 0;
const ROUTING: i32 = 43;
const FRAGMENT: i32 = 44;
const DESTINATION_OPTIONS: i32 = 60;
const MAX_EXTENSION_HEADERS: usize = 8;

/// One network interface: its index, its IANA interface type, its description, and the
/// addresses it has and its routes go through or to in the family it was read for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    pub interface_type: i32,
    pub description: String,
    pub addresses: Vec<IpAddr>,
    pub hops: Vec<IpAddr>,
}

impl Adapter {
    pub fn new(index: u32, interface_type: i32, description: impl Into<String>) -> Self {
        Self {
            index,
            interface_type,
            description: description.into(),
            addresses: Vec::new(),
            hops: Vec::new(),
        }
    }

    pub fn with_addresses(mut self, addresses: Vec<IpAddr>) -> Self {
        self.addresses = addresses;
        self
    }

    pub fn with_hops(mut self, hops: Vec<IpAddr>) -> Self {
        self.hops = hops;
        self
    }
}

/// How the whole-PC limit takes a packet on an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// An ordinary adapter. The local network counts only when the limit includes it.
    Ordinary,
    /// A VPN tunnel whose encrypted side the limit counts on the real adapter, so this side doesn't.
    CountedOnItsCarrier,
    /// A tunnel counted on its own side.
    CountsHere,
    /// A dial-up link, Windows' own VPNs included, or a tunnel whose own carrier, one the limit
    /// can't count, has crossed in the last 10 seconds.
    PastALink,
}

#[derive(Debug, Clone)]
struct Snapshot {
    known: HashSet<u32>,
    tunnels: HashSet<u32>,
    links: HashSet<u32>,
    owners: HashMap<IpAddr, u32>,
    tunnel_hops: HashMap<IpAddr, u32>,
    vpn_servers: HashSet<IpAddr>,
    teredo_servers: HashSet<IpAddr>,
    iphttps_servers: HashSet<IpAddr>,
    teredo_port: Option<u16>,
    read_at_ms: i64,
    id: u64,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            known: HashSet::new(),
            tunnels: HashSet::new(),
            links: HashSet::new(),
            owners: HashMap::new(),
            tunnel_hops: HashMap::new(),
            vpn_servers: HashSet::new(),
            teredo_servers: HashSet::new(),
            iphttps_servers: HashSet::new(),
            teredo_port: None,
            read_at_ms: 0,
            id: 0,
        }
    }
}

/// An encrypted side the limit can't count, by the server it goes to.
struct Carrier {
    server: Vec<u8>,
    tunnel: Option<u32>,
    marks: bool,
    weighed_on_id: u64,
    seen_at_ms: AtomicI64,
}

struct TunnelInner {
    read: ReadAdaptersFn,
    read_vpn_servers: ReadServersFn,
    read_iphttps_servers: ReadServersFn,
    read_teredo_port: ReadTeredoPortFn,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    run: RunFn,
    snapshot: ArcSwap<Snapshot>,
    carriers: RwLock<Vec<Arc<Carrier>>>,
    carriers_lock: Mutex<()>,
    carrier_at_ms: AtomicI64,
    looked_for: Mutex<HashMap<u32, i64>>,
    reading: AtomicBool,
}

/// Tracks which interfaces are VPN tunnels and how whole-PC accounting treats each side.
#[derive(Clone)]
pub struct TunnelAdapters {
    inner: Arc<TunnelInner>,
}

impl Default for TunnelAdapters {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelAdapters {
    pub fn new() -> Self {
        Self::with_sources(
            Arc::new(|| read_adapters().map_err(|e| e)),
            Arc::new(|| windows_vpn_servers::read().map_err(|code| format!("Windows error {code}"))),
            Arc::new(transition_servers::read_iphttps),
            Arc::new(|| transition_servers::read_teredo_port().map_err(|code| format!("Windows error {code}"))),
            Arc::new(crate::clock::monotonic_ms),
            Arc::new(|work| {
                let _ = std::thread::Builder::new()
                    .name("OpenNetLimit.TunnelAdapters".to_string())
                    .spawn(work);
            }),
        )
    }

    /// Tracks adapters from `read`, with no Windows VPN, IP-HTTPS or Teredo sources.
    pub fn with_read(read: ReadAdaptersFn) -> Self {
        Self::with_sources(
            read,
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(Vec::new())),
            Arc::new(|| Ok(None)),
            Arc::new(crate::clock::monotonic_ms),
            Arc::new(|work| {
                let _ = std::thread::Builder::new()
                    .name("OpenNetLimit.TunnelAdapters".to_string())
                    .spawn(work);
            }),
        )
    }

    /// Full constructor with injectable system readers, clock and background runner.
    pub fn with_sources(
        read: ReadAdaptersFn,
        read_vpn_servers: ReadServersFn,
        read_iphttps_servers: ReadServersFn,
        read_teredo_port: ReadTeredoPortFn,
        now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
        run: RunFn,
    ) -> Self {
        let now = now_ms();
        let snapshot = Snapshot {
            read_at_ms: now - REFRESH_EVERY_MS,
            ..Default::default()
        };
        let inner = Arc::new(TunnelInner {
            read,
            read_vpn_servers,
            read_iphttps_servers,
            read_teredo_port,
            now_ms,
            run,
            snapshot: ArcSwap::from_pointee(snapshot),
            carriers: RwLock::new(Vec::new()),
            carriers_lock: Mutex::new(()),
            carrier_at_ms: AtomicI64::new(now - UNCOUNTED_CARRIER_COUNTS_FOR_MS),
            looked_for: Mutex::new(HashMap::new()),
            reading: AtomicBool::new(false),
        });
        Self { inner }
    }

    /// Whether an address is the server of a VPN Windows dialed, as of the last read.
    pub fn is_windows_vpn_server(&self, address: IpAddr) -> bool {
        self.inner.snapshot.load().vpn_servers.contains(&address)
    }

    /// Whether an address is the Teredo server or the IP-HTTPS server.
    pub fn is_transition_server(&self, address: IpAddr) -> bool {
        let snapshot = self.inner.snapshot.load();
        snapshot.teredo_servers.contains(&address) || snapshot.iphttps_servers.contains(&address)
    }

    /// Whether a local UDP port is the Teredo client's.
    pub fn is_teredo_port(&self, local_port: u16) -> bool {
        self.inner.snapshot.load().teredo_port == Some(local_port)
    }

    /// Whether the interface a packet crossed is a VPN tunnel, as of the last read.
    pub fn is_tunnel(&self, interface_index: u32) -> bool {
        self.inner.is_tunnel(interface_index)
    }

    /// How the whole-PC limit takes a packet on this interface.
    pub fn side_of(&self, interface_index: u32) -> Side {
        self.inner.side_of(interface_index)
    }

    /// Looks at a packet nothing parsed; starts/keps a carrier tracked when it's the encrypted
    /// side of a tunnel.
    pub fn saw_unparsed(&self, packet: &[u8], interface_index: u32, outbound: bool) {
        self.inner.saw_unparsed(packet, interface_index, outbound)
    }

    /// The protocol an IP packet carries, past IPv6's option, routing and fragment headers, and
    /// where what it carries starts (-1 past the first fragment or when headers run past the
    /// end). None for anything but IPv4 or IPv6, or an IPv6 header cut short.
    pub fn try_read_carried(packet: &[u8]) -> Option<(i32, i32)> {
        try_read_carried(packet)
    }

    /// The source of the packet a carrier carries, when it shows: IPv4 or IPv6 inside IP, or
    /// inside plain GRE. None for ESP and AH, PPTP's GRE, or anything cut short/fragmented.
    pub fn carried_source(packet: &[u8], protocol: i32, offset: i32) -> Option<IpAddr> {
        carried_source(packet, protocol, offset)
    }

    /// ESP, AH, GRE, or IPv4 or IPv6 inside IP.
    pub fn is_carrier(protocol: i32) -> bool {
        is_carrier(protocol)
    }

    /// Whether an interface of this type and description is a VPN tunnel.
    pub fn is_tunnel_type(interface_type: i32, description: &str) -> bool {
        is_tunnel_type(interface_type, description)
    }
}

impl TunnelInner {
    fn start_read(self: &Arc<Self>) {
        if self.reading.swap(true, Ordering::SeqCst) {
            return;
        }
        let inner = self.clone();
        (self.run)(Box::new(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.read_snapshot()));
            if result.is_err() {
                eprintln!("Couldn't read the network adapters: the reader failed unexpectedly");
            }
            inner.reading.store(false, Ordering::SeqCst);
        }));
    }

    fn read_snapshot(self: &Arc<Self>) {
        let read_at = (self.now_ms)();
        let adapters = match (self.read)() {
            Ok(list) => list,
            Err(error) => {
                eprintln!("Couldn't read the network adapters: {error}");
                self.keep_last_until(read_at);
                return;
            }
        };
        let mut known = HashSet::new();
        let mut tunnels = HashSet::new();
        let mut links = HashSet::new();
        let mut owners: HashMap<IpAddr, u32> = HashMap::new();
        let mut tunnel_hops: HashMap<IpAddr, u32> = HashMap::new();
        let mut teredo_servers = HashSet::new();
        for adapter in adapters {
            known.insert(adapter.index);
            if is_tunnel_type(adapter.interface_type, &adapter.description) {
                tunnels.insert(adapter.index);
                for hop in &adapter.hops {
                    tunnel_hops.entry(*hop).or_insert(adapter.index);
                }
            } else if adapter.interface_type == PPP {
                links.insert(adapter.index);
            }
            for address in &adapter.addresses {
                owners.entry(*address).or_insert(adapter.index);
                teredo_servers.extend(transition_servers::teredo_servers(*address));
            }
        }
        let last = self.snapshot.load_full();
        let vpn_servers = read_servers(&self.read_vpn_servers, &last.vpn_servers, "Windows' VPN connections");
        let iphttps_servers = read_servers(&self.read_iphttps_servers, &last.iphttps_servers, "the IP-HTTPS server");
        let teredo_port = match (self.read_teredo_port)() {
            Ok(port) => port,
            Err(error) => {
                eprintln!("Couldn't read the Teredo client's port: {error}");
                last.teredo_port
            }
        };
        let snapshot = Snapshot {
            known,
            tunnels,
            links,
            owners,
            tunnel_hops,
            vpn_servers,
            teredo_servers,
            iphttps_servers,
            teredo_port,
            read_at_ms: read_at,
            id: last.id.wrapping_add(1),
        };
        let known = snapshot.known.clone();
        self.snapshot.store(Arc::new(snapshot));
        self.looked_for.lock().retain(|index, _| !known.contains(index));
    }

    fn keep_last_until(&self, read_at: i64) {
        let last = self.snapshot.load_full();
        let mut copy = (*last).clone();
        copy.read_at_ms = read_at;
        self.snapshot.store(Arc::new(copy));
    }

    fn is_tunnel(self: &Arc<Self>, interface_index: u32) -> bool {
        let snapshot = self.snapshot.load_full();
        let now = (self.now_ms)();
        let since_read = now - snapshot.read_at_ms;
        let should_read = if since_read >= REFRESH_EVERY_MS {
            true
        } else if since_read >= UNKNOWN_WAIT_MS && !snapshot.known.contains(&interface_index) {
            let first_asked = *self.looked_for.lock().entry(interface_index).or_insert(now);
            snapshot.read_at_ms < first_asked
        } else {
            false
        };
        if should_read {
            self.start_read();
        }
        self.snapshot.load().tunnels.contains(&interface_index)
    }

    fn side_of(self: &Arc<Self>, interface_index: u32) -> Side {
        if self.is_tunnel(interface_index) {
            self.tunnel_side(interface_index, (self.now_ms)())
        } else if self.snapshot.load().links.contains(&interface_index) {
            Side::PastALink
        } else {
            Side::Ordinary
        }
    }

    fn tunnel_side(&self, tunnel: u32, now: i64) -> Side {
        if now - self.carrier_at_ms.load(Ordering::SeqCst) >= UNCOUNTED_CARRIER_COUNTS_FOR_MS {
            return Side::CountedOnItsCarrier;
        }
        let mut untied = false;
        let mut has_its_own = false;
        let carriers = self.carriers.read();
        for carrier in carriers.iter() {
            let quiet = now - carrier.seen_at_ms.load(Ordering::SeqCst);
            if !carrier.marks || quiet >= CARRIER_FORGOTTEN_AFTER_MS {
                continue;
            }
            let live = quiet < UNCOUNTED_CARRIER_COUNTS_FOR_MS;
            if carrier.tunnel == Some(tunnel) {
                // Its own carrier: what crosses it is what reaches the far network.
                if live {
                    return Side::PastALink;
                }
                has_its_own = true;
            } else if carrier.tunnel.is_none() && live {
                untied = true;
            }
        }
        if untied && !has_its_own {
            Side::CountsHere
        } else {
            Side::CountedOnItsCarrier
        }
    }

    fn saw_unparsed(self: &Arc<Self>, packet: &[u8], interface_index: u32, outbound: bool) {
        let Some((protocol, offset)) = try_read_carried(packet) else {
            return;
        };
        if !is_carrier(protocol) || self.is_tunnel(interface_index) {
            return;
        }
        let server = server_of(packet, outbound);
        let now = (self.now_ms)();
        let snapshot = self.snapshot.load_full();
        if let Some(carrier) = self.find(server, now) {
            if !outbound || carrier.weighed_on_id == snapshot.id {
                self.seen(&carrier, now);
                return;
            }
        }
        if !outbound {
            return;
        }
        let carrier = self.weigh(packet, protocol, offset, server, &snapshot, now);
        self.keep(carrier.clone(), now);
        self.seen(&carrier, now);
    }

    fn find(&self, server: &[u8], now: i64) -> Option<Arc<Carrier>> {
        let carriers = self.carriers.read();
        for carrier in carriers.iter() {
            if carrier.server.as_slice() == server && now - carrier.seen_at_ms.load(Ordering::SeqCst) < CARRIER_FORGOTTEN_AFTER_MS {
                return Some(carrier.clone());
            }
        }
        None
    }

    fn seen(&self, carrier: &Arc<Carrier>, now: i64) {
        carrier.seen_at_ms.store(now, Ordering::SeqCst);
        if carrier.marks {
            self.carrier_at_ms.store(now, Ordering::SeqCst);
        }
    }

    fn weigh(
        &self,
        packet: &[u8],
        protocol: i32,
        offset: i32,
        server: &[u8],
        snapshot: &Snapshot,
        now: i64,
    ) -> Arc<Carrier> {
        let mut tunnel = None;
        let Some(server_address) = bytes_to_ip(server) else {
            return Arc::new(Carrier {
                server: server.to_vec(),
                tunnel: None,
                marks: false,
                weighed_on_id: snapshot.id,
                seen_at_ms: AtomicI64::new(now),
            });
        };
        let mut marks = !snapshot.vpn_servers.contains(&server_address);
        if marks {
            let mut handled = false;
            if let Some(source) = carried_source(packet, protocol, offset) {
                if let Some(&owner) = snapshot.owners.get(&source) {
                    handled = true;
                    if snapshot.tunnels.contains(&owner) {
                        tunnel = Some(owner);
                    } else {
                        marks = false;
                    }
                }
            }
            if !handled {
                if let Some(&routed) = snapshot.tunnel_hops.get(&server_address) {
                    tunnel = Some(routed);
                }
            }
        }
        Arc::new(Carrier {
            server: server.to_vec(),
            tunnel,
            marks,
            weighed_on_id: snapshot.id,
            seen_at_ms: AtomicI64::new(now),
        })
    }

    fn keep(&self, carrier: Arc<Carrier>, now: i64) {
        let _guard = self.carriers_lock.lock();
        let mut kept: Vec<Arc<Carrier>> = self
            .carriers
            .read()
            .iter()
            .filter(|other| {
                other.server.as_slice() != carrier.server.as_slice()
                    && now - other.seen_at_ms.load(Ordering::SeqCst) < CARRIER_FORGOTTEN_AFTER_MS
            })
            .cloned()
            .collect();
        if kept.len() >= MAX_CARRIERS {
            if let Some((index, _)) = kept
                .iter()
                .enumerate()
                .min_by_key(|(_, other)| other.seen_at_ms.load(Ordering::SeqCst))
            {
                kept.remove(index);
            }
        }
        kept.push(carrier);
        *self.carriers.write() = kept;
    }
}

fn read_servers(read: &ReadServersFn, last: &HashSet<IpAddr>, what: &str) -> HashSet<IpAddr> {
    match read() {
        Ok(list) => list.into_iter().collect(),
        Err(error) => {
            eprintln!("Couldn't read {what}: {error}");
            last.clone()
        }
    }
}

fn bytes_to_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn server_of(packet: &[u8], outbound: bool) -> &[u8] {
    if packet.is_empty() {
        return &[];
    }
    if packet[0] >> 4 == 4 {
        let start = if outbound { 16 } else { 12 };
        packet.get(start..start + 4).unwrap_or(&[])
    } else {
        let start = if outbound { 24 } else { 8 };
        packet.get(start..start + 16).unwrap_or(&[])
    }
}

fn try_read_carried(packet: &[u8]) -> Option<(i32, i32)> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    if version == 4 {
        if packet.len() < 20 {
            return None;
        }
        let protocol = packet[9] as i32;
        let header_length = ((packet[0] & 0x0F) as usize) * 4;
        let first_fragment = (((packet[6] as u16) << 8) | packet[7] as u16) & 0x1FFF == 0;
        let offset = if first_fragment && header_length >= 20 && header_length <= packet.len() {
            header_length as i32
        } else {
            -1
        };
        return Some((protocol, offset));
    }
    if version != 6 || packet.len() < 40 {
        return None;
    }
    // IPv6 can put option, routing and fragment headers ahead of what it carries.
    let mut next = packet[6] as i32;
    let mut at = 40usize;
    for _ in 0..MAX_EXTENSION_HEADERS {
        match next {
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS if packet.len() >= at + 2 => {
                next = packet[at] as i32;
                at += (packet[at + 1] as usize + 1) * 8;
            }
            FRAGMENT if packet.len() >= at + 8 => {
                next = packet[at] as i32;
                // Past the first fragment, what follows is the middle of the packet.
                let offset = (((packet[at + 2] as u16) << 8) | packet[at + 3] as u16) >> 3;
                if offset != 0 {
                    return Some((next, -1));
                }
                at += 8;
            }
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS | FRAGMENT => return None,
            _ => {
                let offset = if at <= packet.len() { at as i32 } else { -1 };
                return Some((next, offset));
            }
        }
    }
    None
}

fn carried_source(packet: &[u8], protocol: i32, offset: i32) -> Option<IpAddr> {
    if offset < 0 || offset as usize > packet.len() {
        return None;
    }
    let mut inner = &packet[offset as usize..];
    let mut protocol = protocol;
    if protocol == GRE {
        // Flags and version, then the protocol it carries. A checksum, a key and a sequence
        // number follow when their flags say so (RFC 2784 and 2890).
        if inner.len() < 4 || inner[1] & 0x07 != 0 {
            return None;
        }
        let mut length = 4usize;
        if inner[0] & 0x80 != 0 {
            length += 4;
        }
        if inner[0] & 0x20 != 0 {
            length += 4;
        }
        if inner[0] & 0x10 != 0 {
            length += 4;
        }
        if inner.len() < length {
            return None;
        }
        let kind = ((inner[2] as u16) << 8) | inner[3] as u16;
        protocol = match kind {
            0x0800 => IPV4_IN_IP,
            0x86DD => IPV6_IN_IP,
            _ => -1,
        };
        inner = &inner[length..];
    }
    match protocol {
        IPV4_IN_IP if inner.len() >= 20 && inner[0] >> 4 == 4 => {
            Some(IpAddr::V4(Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15])))
        }
        IPV6_IN_IP if inner.len() >= 40 && inner[0] >> 4 == 6 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&inner[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn is_carrier(protocol: i32) -> bool {
    matches!(protocol, IPV4_IN_IP | IPV6_IN_IP | GRE | ESP | AH)
}

fn is_tunnel_type(interface_type: i32, description: &str) -> bool {
    if interface_type == PPP || has_any(description, TRANSITION_MARKERS) {
        return false;
    }
    interface_type == PROP_VIRTUAL || interface_type == TUNNEL || has_any(description, VPN_MARKERS)
}

fn has_any(description: &str, markers: &[&str]) -> bool {
    let lower = description.to_lowercase();
    markers.iter().any(|marker| lower.contains(&marker.to_lowercase()))
}

// --- Real system adapters through GetAdaptersAddresses + RouteHops ---

#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut u8,
        size: *mut u32,
    ) -> u32;
}

const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;

fn read_u16_at(base: *const u8, offset: usize) -> u16 {
    unsafe { base.add(offset).cast::<u16>().read_unaligned() }
}

fn read_u32_at(base: *const u8, offset: usize) -> u32 {
    unsafe { base.add(offset).cast::<u32>().read_unaligned() }
}

fn read_ptr_at(base: *const u8, offset: usize) -> *const u8 {
    unsafe { base.add(offset).cast::<*const u8>().read_unaligned() }
}

fn read_wide_ptr(pointer: *const u8) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 512 {
            let value = (pointer as *const u16).add(len).read_unaligned();
            if value == 0 {
                break;
            }
            len += 1;
        }
        let slice = std::slice::from_raw_parts(pointer as *const u16, len);
        String::from_utf16_lossy(slice)
    }
}

/// Reads the system adapters (IPv4 and IPv6 addresses, interface type/description, route hops).
pub fn read_adapters() -> Result<Vec<Adapter>, String> {
    let hops = match route_hops::read() {
        Ok(hops) => hops,
        Err(code) => {
            eprintln!("Couldn't read the routes: Windows error {code}");
            HashMap::new()
        }
    };
    // Skip anycast, multicast, DNS servers and friendly names; keep unicast addresses.
    const FLAGS: u32 = 0x2 | 0x4 | 0x8 | 0x10;
    let mut result = Vec::new();
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u8> = Vec::new();
    let mut succeeded = false;
    for _ in 0..6 {
        buffer = vec![0u8; size as usize];
        let error = unsafe {
            GetAdaptersAddresses(
                0,
                FLAGS,
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                &mut size,
            )
        };
        if error == 0 {
            succeeded = true;
            break;
        }
        if error == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if error == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        return Err(format!("GetAdaptersAddresses failed with Windows error {error}"));
    }
    if !succeeded {
        return Err("GetAdaptersAddresses kept overflowing its buffer.".to_string());
    }
    let mut node = buffer.as_ptr();
    while !node.is_null() {
        let if_index = read_u32_at(node, 4);
        let if_type = read_u32_at(node, 100) as i32;
        let ipv6_index = read_u32_at(node, 108);
        let description = read_wide_ptr(read_ptr_at(node, 64));
        let mut v4_addresses = Vec::new();
        let mut v6_addresses = Vec::new();
        let mut unicast = read_ptr_at(node, 24);
        while !unicast.is_null() {
            let sockaddr = read_ptr_at(unicast, 16);
            if !sockaddr.is_null() {
                let family = read_u16_at(sockaddr, 0);
                if family == 2 {
                    v4_addresses.push(IpAddr::V4(Ipv4Addr::new(
                        unsafe { *sockaddr.add(4) },
                        unsafe { *sockaddr.add(5) },
                        unsafe { *sockaddr.add(6) },
                        unsafe { *sockaddr.add(7) },
                    )));
                } else if family == 23 {
                    let mut bytes = [0u8; 16];
                    unsafe {
                        std::ptr::copy_nonoverlapping(sockaddr.add(8), bytes.as_mut_ptr(), 16);
                    }
                    v6_addresses.push(IpAddr::V6(Ipv6Addr::from(bytes)));
                }
            }
            unicast = read_ptr_at(unicast, 8);
        }
        if if_index != 0 {
            let v4_hops: Vec<IpAddr> = hops
                .get(&if_index)
                .map(|list| list.iter().filter(|a| a.is_ipv4()).copied().collect())
                .unwrap_or_default();
            result.push(Adapter {
                index: if_index,
                interface_type: if_type,
                description: description.clone(),
                addresses: v4_addresses,
                hops: v4_hops,
            });
        }
        let v6_effective = if ipv6_index != 0 { ipv6_index } else { if_index };
        if v6_effective != 0 {
            let v6_hops: Vec<IpAddr> = hops
                .get(&v6_effective)
                .or_else(|| hops.get(&if_index))
                .map(|list| list.iter().filter(|a| a.is_ipv6()).copied().collect())
                .unwrap_or_default();
            result.push(Adapter {
                index: v6_effective,
                interface_type: if_type,
                description,
                addresses: v6_addresses,
                hops: v6_hops,
            });
        }
        node = read_ptr_at(node, 8);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct Fake {
        adapters: Arc<Mutex<Vec<Adapter>>>,
        queued: Arc<Mutex<Vec<Box<dyn FnOnce() + Send>>>>,
        now: Arc<AtomicI64>,
        reads: Arc<AtomicUsize>,
        fail: Arc<Mutex<Option<String>>>,
        vpn_servers: Arc<Mutex<Vec<IpAddr>>>,
        vpn_fail: Arc<Mutex<Option<String>>>,
        iphttps_servers: Arc<Mutex<Vec<IpAddr>>>,
        iphttps_fail: Arc<Mutex<Option<String>>>,
        teredo_port: Arc<Mutex<Option<u16>>>,
        teredo_fail: Arc<Mutex<Option<String>>>,
        during_read: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                adapters: Arc::new(Mutex::new(Vec::new())),
                queued: Arc::new(Mutex::new(Vec::new())),
                now: Arc::new(AtomicI64::new(0)),
                reads: Arc::new(AtomicUsize::new(0)),
                fail: Arc::new(Mutex::new(None)),
                vpn_servers: Arc::new(Mutex::new(Vec::new())),
                vpn_fail: Arc::new(Mutex::new(None)),
                iphttps_servers: Arc::new(Mutex::new(Vec::new())),
                iphttps_fail: Arc::new(Mutex::new(None)),
                teredo_port: Arc::new(Mutex::new(None)),
                teredo_fail: Arc::new(Mutex::new(None)),
                during_read: Arc::new(Mutex::new(None)),
            }
        }

        fn create(&self) -> TunnelAdapters {
            let adapters = self.adapters.clone();
            let reads = self.reads.clone();
            let fail = self.fail.clone();
            let during = self.during_read.clone();
            let read: ReadAdaptersFn = Arc::new(move || {
                reads.fetch_add(1, Ordering::SeqCst);
                if let Some(error) = fail.lock().clone() {
                    return Err(error);
                }
                let list = adapters.lock().clone();
                if let Some(work) = during.lock().take() {
                    work();
                }
                Ok(list)
            });
            let vpn_servers = self.vpn_servers.clone();
            let vpn_fail = self.vpn_fail.clone();
            let read_vpn: ReadServersFn = Arc::new(move || match vpn_fail.lock().clone() {
                Some(error) => Err(error),
                None => Ok(vpn_servers.lock().clone()),
            });
            let iphttps_servers = self.iphttps_servers.clone();
            let iphttps_fail = self.iphttps_fail.clone();
            let read_iphttps: ReadServersFn = Arc::new(move || match iphttps_fail.lock().clone() {
                Some(error) => Err(error),
                None => Ok(iphttps_servers.lock().clone()),
            });
            let port = self.teredo_port.clone();
            let port_fail = self.teredo_fail.clone();
            let read_port: ReadTeredoPortFn = Arc::new(move || match port_fail.lock().clone() {
                Some(error) => Err(error),
                None => Ok(*port.lock()),
            });
            let now = self.now.clone();
            let queued = self.queued.clone();
            TunnelAdapters::with_sources(
                read,
                read_vpn,
                read_iphttps,
                read_port,
                Arc::new(move || now.load(Ordering::SeqCst)),
                Arc::new(move |work| queued.lock().push(work)),
            )
        }

        fn run_queued(&self) {
            let work: Vec<Box<dyn FnOnce() + Send>> = self.queued.lock().drain(..).collect();
            for item in work {
                item();
            }
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        fn now(&self, value: i64) {
            self.now.store(value, Ordering::SeqCst);
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn is_tunnel_goes_by_type_then_description() {
        let cases: &[(i32, &str, bool)] = &[
            (53, "WireGuard Tunnel", true),
            (53, "Tailscale Tunnel", true),
            (131, "Contoso Secure Link", true),
            (131, "Teredo Tunneling Pseudo-Interface", false),
            (131, "Microsoft 6to4 Adapter", false),
            (131, "Microsoft ISATAP Adapter #2", false),
            (131, "Microsoft IP-HTTPS Platform Adapter", false),
            (6, "TAP-Windows Adapter V9", true),
            (6, "OpenVPN Data Channel Offload", true),
            (6, "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64", true),
            (6, "PANGP Virtual Ethernet Adapter Secure", true),
            (6, "ZeroTier Virtual Port", true),
            (6, "Cisco Secure Client Virtual Miniport Adapter for Windows x64", true),
            (6, "Zscaler Network Adapter 1.0.2.0", true),
            (6, "Ivanti Secure Access Client Virtual Adapter", true),
            (6, "Killer E3100G 2.5 Gigabit Ethernet Controller", false),
            (71, "Intel(R) Wi-Fi 7 BE200 320MHz", false),
            (6, "Hyper-V Virtual Ethernet Adapter #2", false),
            (6, "Cisco VIC Ethernet Interface", false),
            (24, "Software Loopback Interface 1", false),
            (23, "WAN Miniport (PPPOE)", false),
            (23, "Contoso VPN", false),
            (23, "WAN Miniport (IKEv2)", false),
        ];
        for &(kind, description, expected) in cases {
            assert_eq!(is_tunnel_type(kind, description), expected, "{kind} {description}");
        }
    }

    #[test]
    fn first_packet_starts_read_off_thread_and_later_ones_use_it() {
        let fake = Fake::new();
        fake.now(5_000);
        fake.adapters.lock().push(Adapter::new(11, 6, "Killer E3100G 2.5 Gigabit Ethernet Controller"));
        fake.adapters.lock().push(Adapter::new(40, 53, "WireGuard Tunnel"));
        let adapters = fake.create();
        assert!(!adapters.is_tunnel(40));
        assert_eq!(fake.reads(), 0);
        assert_eq!(fake.queued.lock().len(), 1);
        fake.run_queued();
        assert!(adapters.is_tunnel(40));
        assert!(!adapters.is_tunnel(11));
        assert_eq!(fake.reads(), 1);
        assert!(fake.queued.lock().is_empty());
    }

    #[test]
    fn new_adapter_looked_up_after_two_seconds_and_list_reread_every_minute() {
        let fake = Fake::new();
        fake.adapters.lock().push(Adapter::new(11, 6, "Killer E3100G 2.5 Gigabit Ethernet Controller"));
        let adapters = fake.create();
        adapters.is_tunnel(11);
        fake.run_queued();

        fake.adapters.lock().push(Adapter::new(40, 53, "WireGuard Tunnel"));
        fake.now(1_999);
        assert!(!adapters.is_tunnel(40));
        assert!(fake.queued.lock().is_empty());
        fake.now(2_000);
        assert!(!adapters.is_tunnel(40));
        assert!(adapters.is_tunnel(40) == false);
        fake.run_queued();
        assert!(adapters.is_tunnel(40));
        assert_eq!(fake.reads(), 2);

        fake.now(61_999);
        adapters.is_tunnel(11);
        assert!(fake.queued.lock().is_empty());
        fake.now(62_000);
        adapters.is_tunnel(11);
        adapters.is_tunnel(99);
        assert_eq!(fake.queued.lock().len(), 1);
    }

    #[test]
    fn interface_never_listed_is_looked_for_once_then_waits_for_the_minute() {
        let fake = Fake::new();
        fake.adapters.lock().push(Adapter::new(11, 6, "Killer E3100G 2.5 Gigabit Ethernet Controller"));
        let adapters = fake.create();
        adapters.is_tunnel(11);
        fake.run_queued();
        fake.now(2_000);
        assert!(!adapters.is_tunnel(99));
        fake.run_queued();
        assert_eq!(fake.reads(), 2);
        let mut t = 4_000;
        while t < 62_000 {
            fake.now(t);
            adapters.is_tunnel(99);
            assert!(fake.queued.lock().is_empty());
            t += 2_000;
        }
        fake.now(62_000);
        adapters.is_tunnel(99);
        assert_eq!(fake.queued.lock().len(), 1);
    }

    #[test]
    fn interface_first_asked_while_read_is_on_its_way_is_looked_for_by_next() {
        let fake = Fake::new();
        fake.adapters.lock().push(Adapter::new(11, 6, "Killer E3100G 2.5 Gigabit Ethernet Controller"));
        let adapters = fake.create();
        adapters.is_tunnel(11);
        fake.run_queued();

        fake.now(2_000);
        adapters.is_tunnel(99);
        {
            let adapters_inner = adapters.clone();
            let now = fake.now.clone();
            let in_read = fake.adapters.clone();
            *fake.during_read.lock() = Some(Box::new(move || {
                now.store(2_500, Ordering::SeqCst);
                in_read.lock().push(Adapter::new(40, 53, "WireGuard Tunnel"));
                assert!(!adapters_inner.is_tunnel(40));
            }));
        }
        fake.run_queued();
        assert!(!adapters.is_tunnel(40));
        fake.now(4_500);
        adapters.is_tunnel(40);
        assert_eq!(fake.queued.lock().len(), 1);
        fake.run_queued();
        assert!(adapters.is_tunnel(40));
    }

    #[test]
    fn failed_read_keeps_last_list_until_next_turn() {
        let fake = Fake::new();
        fake.adapters.lock().push(Adapter::new(40, 53, "WireGuard Tunnel"));
        let adapters = fake.create();
        adapters.is_tunnel(40);
        fake.run_queued();
        *fake.fail.lock() = Some("No adapters".into());
        fake.now(60_000);
        adapters.is_tunnel(40);
        fake.run_queued();
        assert!(adapters.is_tunnel(40));
        assert!(fake.queued.lock().is_empty());
        assert_eq!(fake.reads(), 2);
    }

    fn packet(version: u8, protocol: u8, length: usize) -> Vec<u8> {
        let default_len = if version == 4 { 20 } else { 40 };
        let mut p = vec![0u8; length.max(default_len)];
        p[0] = version << 4;
        p[if version == 4 { 9 } else { 6 }] = protocol;
        p
    }

    fn ip_packet(source: IpAddr, destination: IpAddr, protocol: u8, inside: &[u8]) -> Vec<u8> {
        let v4 = source.is_ipv4();
        let header = if v4 { 20 } else { 40 };
        let mut p = vec![0u8; header + inside.len()];
        if v4 {
            p[0] = 0x45;
            let total = p.len() as u16;
            p[2..4].copy_from_slice(&total.to_be_bytes());
            p[9] = protocol;
            if let IpAddr::V4(v) = source {
                p[12..16].copy_from_slice(&v.octets());
            }
            if let IpAddr::V4(v) = destination {
                p[16..20].copy_from_slice(&v.octets());
            }
        } else {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(inside.len() as u16).to_be_bytes());
            p[6] = protocol;
            if let IpAddr::V6(v) = source {
                p[8..24].copy_from_slice(&v.octets());
            }
            if let IpAddr::V6(v) = destination {
                p[24..40].copy_from_slice(&v.octets());
            }
        }
        p[header..].copy_from_slice(inside);
        p
    }

    fn inner_udp(source: &str, destination: &str) -> Vec<u8> {
        ip_packet(ip(source), ip(destination), 17, &[0u8; 28])
    }

    fn gre(flags: u8, version: u8, kind: u16, inside: &[u8]) -> Vec<u8> {
        let mut length = 4;
        if flags & 0x80 != 0 {
            length += 4;
        }
        if flags & 0x20 != 0 {
            length += 4;
        }
        if flags & 0x10 != 0 {
            length += 4;
        }
        let mut out = vec![0u8; length + inside.len()];
        out[0] = flags;
        out[1] = version;
        out[2..4].copy_from_slice(&kind.to_be_bytes());
        out[length..].copy_from_slice(inside);
        out
    }

    fn real_adapter() -> Adapter {
        Adapter::new(11, 6, "Killer E3100G 2.5 Gigabit Ethernet Controller").with_addresses(vec![ip("192.168.1.27")])
    }
    fn wireguard() -> Adapter {
        Adapter::new(40, 53, "WireGuard Tunnel").with_addresses(vec![ip("10.6.0.2")])
    }
    fn secure_link() -> Adapter {
        Adapter::new(50, 131, "Contoso Secure Link").with_addresses(vec![ip("10.8.0.2")])
    }
    fn site_link() -> Adapter {
        Adapter::new(51, 131, "Contoso Site Link").with_addresses(vec![ip("fd00:8::2")])
    }

    fn read(fake: &Fake) -> TunnelAdapters {
        let adapters = fake.create();
        adapters.is_tunnel(0);
        fake.run_queued();
        adapters
    }

    #[test]
    fn tunnel_counted_on_carrier_until_pc_sends_carrier_nothing_counts() {
        let fake = Fake::new();
        fake.adapters.lock().push(wireguard());
        fake.adapters.lock().push(real_adapter());
        fake.adapters.lock().push(Adapter::new(30, 23, "WAN Miniport (PPPOE)"));
        let adapters = fake.create();
        adapters.is_tunnel(40);
        fake.run_queued();
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
        assert_eq!(adapters.side_of(11), Side::Ordinary);
        assert_eq!(adapters.side_of(30), Side::PastALink);

        let esp = packet(4, 50, 0);
        fake.now(5_000);
        adapters.saw_unparsed(&esp, 11, false);
        adapters.saw_unparsed(&esp, 40, true);
        adapters.saw_unparsed(&packet(4, 17, 0), 11, true);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);

        adapters.saw_unparsed(&esp, 11, true);
        assert_eq!(adapters.side_of(40), Side::CountsHere);
        assert_eq!(adapters.side_of(11), Side::Ordinary);
        assert_eq!(adapters.side_of(30), Side::PastALink);
        fake.now(14_999);
        assert_eq!(adapters.side_of(40), Side::CountsHere);
        fake.now(15_000);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
    }

    #[test]
    fn uncounted_carrier_goes_by_ip_protocol_and_extension_headers() {
        let carrier = |p: &[u8]| try_read_carried(p).is_some_and(|(proto, _)| is_carrier(proto));
        for &(version, protocol, expected) in &[
            (4u8, 50u8, true),
            (4, 51, true),
            (4, 47, true),
            (4, 41, true),
            (4, 4, true),
            (6, 50, true),
            (6, 4, true),
            (4, 6, false),
            (4, 17, false),
            (4, 1, false),
            (6, 58, false),
            (6, 17, false),
        ] {
            let p = packet(version, protocol, 0);
            assert_eq!(carrier(&p), expected);
            let cut = if version == 4 { 19 } else { 39 };
            assert!(!carrier(&p[..cut]));
        }

        let mut options = packet(6, 0, 64);
        options[40] = 60;
        options[48] = 50;
        options[49] = 1;
        assert!(carrier(&options));

        let mut routed = packet(6, 43, 64);
        routed[40] = 17;
        assert!(!carrier(&routed));

        let mut first = packet(6, 44, 56);
        first[40] = 47;
        assert!(carrier(&first));
        let mut later = packet(6, 44, 56);
        later[40] = 50;
        later[43] = 0xA8;
        assert!(carrier(&later));

        let mut middle = packet(6, 44, 64);
        middle[40] = 60;
        middle[43] = 0xA8;
        middle[48] = 50;
        assert!(!carrier(&middle));

        assert!(!carrier(&packet(6, 0, 41)));
        assert!(!carrier(&packet(6, 44, 47)));
    }

    #[test]
    fn carrier_to_windows_vpn_server_leaves_every_tunnel_on_its_carrier() {
        let fake = Fake::new();
        fake.adapters.lock().extend([real_adapter(), wireguard()]);
        let adapters = read(&fake);
        let pc = ip("192.168.1.27");
        let ras_server = ip("198.51.100.20");
        let server = ip("203.0.113.9");
        let esp = ip_packet(pc, ras_server, 50, &[0u8; 100]);

        fake.now(5_000);
        adapters.saw_unparsed(&esp, 11, true);
        assert_eq!(adapters.side_of(40), Side::CountsHere);

        fake.adapters.lock().push(Adapter::new(30, 23, "Contoso VPN"));
        fake.vpn_servers.lock().push(ras_server);
        fake.now(7_000);
        assert_eq!(adapters.side_of(30), Side::Ordinary);
        fake.run_queued();
        assert!(adapters.is_windows_vpn_server(ras_server));
        assert!(!adapters.is_windows_vpn_server(server));

        fake.now(8_000);
        adapters.saw_unparsed(&esp, 11, true);
        let pptp_gre = ip_packet(pc, ras_server, 47, &gre(0x30, 1, 0x880B, &[0u8; 40]));
        adapters.saw_unparsed(&pptp_gre, 11, true);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
        assert_eq!(adapters.side_of(30), Side::PastALink);

        *fake.vpn_fail.lock() = Some("Windows error 5".into());
        fake.now(70_000);
        adapters.is_tunnel(40);
        fake.run_queued();
        assert!(adapters.is_windows_vpn_server(ras_server));
        assert!(adapters.is_tunnel(40));
    }

    #[test]
    fn carrier_tied_to_tunnel_counts_that_tunnel_alone_and_private_network_past_it() {
        let fake = Fake::new();
        fake.adapters.lock().extend([real_adapter(), wireguard(), secure_link(), site_link()]);
        let adapters = read(&fake);
        let pc = ip("192.168.1.27");
        let server = ip("203.0.113.9");
        let other = ip("203.0.113.77");

        fake.now(5_000);
        let v4_in_ip = ip_packet(pc, server, 4, &inner_udp("10.8.0.2", "10.20.0.5"));
        adapters.saw_unparsed(&v4_in_ip, 11, true);
        assert_eq!(adapters.side_of(50), Side::PastALink);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
        assert_eq!(adapters.side_of(51), Side::CountedOnItsCarrier);

        let gre_packet = ip_packet(pc, other, 47, &gre(0x20, 0, 0x86DD, &inner_udp("fd00:8::2", "fd00:20::5")));
        adapters.saw_unparsed(&gre_packet, 11, true);
        assert_eq!(adapters.side_of(51), Side::PastALink);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);

        fake.now(15_000);
        assert_eq!(adapters.side_of(50), Side::CountedOnItsCarrier);
        assert_eq!(adapters.side_of(51), Side::CountedOnItsCarrier);
    }

    #[test]
    fn carrier_from_transition_interface_leaves_every_tunnel_on_its_carrier() {
        let fake = Fake::new();
        let six_to_four = Adapter::new(60, 131, "Microsoft 6to4 Adapter").with_addresses(vec![ip("2002:c000:21b::c000:21b")]);
        fake.adapters.lock().extend([real_adapter(), wireguard(), six_to_four]);
        let adapters = read(&fake);
        fake.now(5_000);
        let p = ip_packet(
            ip("192.168.1.27"),
            ip("192.88.99.1"),
            41,
            &inner_udp("2002:c000:21b::c000:21b", "2001:db8::1"),
        );
        adapters.saw_unparsed(&p, 11, true);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
        assert_eq!(adapters.side_of(60), Side::Ordinary);
    }

    #[test]
    fn encrypted_carrier_counts_every_tunnel_not_tied_to_own_carrier() {
        let fake = Fake::new();
        fake.adapters.lock().extend([real_adapter(), wireguard(), secure_link()]);
        let adapters = read(&fake);
        let pc = ip("192.168.1.27");
        let server = ip("203.0.113.9");
        let other = ip("203.0.113.77");
        fake.now(5_000);
        let tied = ip_packet(pc, server, 4, &inner_udp("10.8.0.2", "10.20.0.5"));
        adapters.saw_unparsed(&tied, 11, true);
        fake.now(20_000);
        let esp = ip_packet(pc, other, 50, &[0u8; 100]);
        adapters.saw_unparsed(&esp, 11, true);
        assert_eq!(adapters.side_of(40), Side::CountsHere);
        assert_eq!(adapters.side_of(50), Side::CountedOnItsCarrier);
    }

    #[test]
    fn encrypted_carrier_to_tunnel_gateway_or_host_route_is_that_tunnels_alone() {
        let fake = Fake::new();
        let pc = ip("192.168.1.27");
        let server = ip("203.0.113.9");
        let other = ip("203.0.113.77");
        let mut gateway_link = secure_link();
        gateway_link.hops = vec![server];
        fake.adapters.lock().extend([real_adapter(), wireguard(), gateway_link]);
        let adapters = read(&fake);
        fake.now(5_000);
        let esp = ip_packet(pc, server, 50, &[0u8; 100]);
        adapters.saw_unparsed(&esp, 11, true);
        assert_eq!(adapters.side_of(50), Side::PastALink);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
        let unknown = ip_packet(pc, other, 50, &[0u8; 100]);
        adapters.saw_unparsed(&unknown, 11, true);
        assert_eq!(adapters.side_of(40), Side::CountsHere);
        assert_eq!(adapters.side_of(50), Side::PastALink);

        let fake2 = Fake::new();
        let v6_server = ip("2001:db8::9");
        let mut v6_link = site_link();
        v6_link.hops = vec![v6_server];
        fake2.adapters.lock().extend([real_adapter(), wireguard(), v6_link]);
        let adapters2 = read(&fake2);
        fake2.now(5_000);
        let esp6 = ip_packet(ip("2001:db8:1::27"), v6_server, 50, &[0u8; 100]);
        adapters2.saw_unparsed(&esp6, 11, true);
        assert_eq!(adapters2.side_of(51), Side::PastALink);
        assert_eq!(adapters2.side_of(40), Side::CountedOnItsCarrier);
    }

    #[test]
    fn teredo_and_iphttps_servers_and_teredo_port_stay_when_read_fails() {
        let fake = Fake::new();
        let teredo = Adapter::new(70, 131, "Teredo Tunneling Pseudo-Interface")
            .with_addresses(vec![ip("2001:0:4136:e378:8000:63bf:3fff:fdd2")]);
        let iphttps_server = ip("198.51.100.44");
        fake.adapters.lock().extend([real_adapter(), teredo]);
        fake.iphttps_servers.lock().push(iphttps_server);
        *fake.teredo_port.lock() = Some(61964);
        let adapters = read(&fake);
        assert!(adapters.is_transition_server(ip("65.54.227.120")));
        assert!(adapters.is_transition_server(ip("65.54.227.121")));
        assert!(adapters.is_transition_server(iphttps_server));
        assert!(!adapters.is_transition_server(ip("203.0.113.9")));
        assert!(!adapters.is_windows_vpn_server(iphttps_server));
        assert!(adapters.is_teredo_port(61964));
        assert!(!adapters.is_teredo_port(3314));
        assert!(!adapters.is_teredo_port(3544));

        fake.adapters.lock().retain(|a| a.index != 70);
        *fake.iphttps_fail.lock() = Some("SocketException 11001".into());
        *fake.teredo_fail.lock() = Some("Windows error 1168".into());
        fake.now(60_000);
        adapters.is_tunnel(11);
        fake.run_queued();
        assert!(!adapters.is_transition_server(ip("65.54.227.120")));
        assert!(adapters.is_transition_server(iphttps_server));
        assert!(adapters.is_teredo_port(61964));
    }

    #[test]
    fn carrier_that_only_receives_keeps_tunnel_counted() {
        let fake = Fake::new();
        fake.adapters.lock().extend([real_adapter(), wireguard()]);
        let adapters = read(&fake);
        let pc = ip("192.168.1.27");
        let server = ip("203.0.113.9");
        let sent = ip_packet(pc, server, 50, &[0u8; 100]);
        let received = ip_packet(server, pc, 50, &[0u8; 1400]);

        fake.now(5_000);
        adapters.saw_unparsed(&received, 11, false);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);

        fake.now(6_000);
        adapters.saw_unparsed(&sent, 11, true);
        fake.now(14_000);
        adapters.saw_unparsed(&received, 11, false);
        fake.now(22_000);
        adapters.saw_unparsed(&received, 11, false);
        fake.now(31_999);
        assert_eq!(adapters.side_of(40), Side::CountsHere);
        fake.now(32_000);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);

        fake.now(82_000);
        adapters.saw_unparsed(&received, 11, false);
        assert_eq!(adapters.side_of(40), Side::CountedOnItsCarrier);
    }

    #[test]
    fn carried_source_reads_ip_in_ip_and_plain_gre() {
        let pc = ip("192.168.1.27");
        let server = ip("203.0.113.9");
        let source = |packet: &[u8]| -> Option<IpAddr> {
            let (protocol, offset) = try_read_carried(packet)?;
            carried_source(packet, protocol, offset)
        };
        let inner = inner_udp("10.8.0.2", "10.20.0.5");
        assert_eq!(source(&ip_packet(pc, server, 4, &inner)), Some(ip("10.8.0.2")));
        assert_eq!(
            source(&ip_packet(pc, server, 41, &inner_udp("fd00:8::2", "fd00:20::5"))),
            Some(ip("fd00:8::2"))
        );
        assert_eq!(source(&ip_packet(pc, server, 47, &gre(0xB0, 0, 0x0800, &inner))), Some(ip("10.8.0.2")));
        assert_eq!(source(&ip_packet(pc, server, 47, &gre(0x30, 1, 0x880B, &inner))), None);
        assert_eq!(source(&ip_packet(pc, server, 50, &inner)), None);
        assert_eq!(source(&ip_packet(pc, server, 47, &gre(0, 0, 0x0800, &inner_udp("fd00:8::2", "fd00:20::5")))), None);
        assert_eq!(source(&ip_packet(pc, server, 4, &inner[..19])), None);
        let mut later = ip_packet(pc, server, 4, &inner);
        later[6..8].copy_from_slice(&185u16.to_be_bytes());
        assert_eq!(source(&later), None);
    }

    #[test]
    fn real_list_has_loopback_as_no_tunnel_and_addresses() {
        let adapters = read_adapters().expect("read adapters");
        let loopbacks: Vec<&Adapter> = adapters.iter().filter(|a| a.interface_type == 24).collect();
        assert!(loopbacks.iter().any(|a| a.index == 1), "loopback index 1 missing: {adapters:?}");
        assert!(loopbacks.iter().all(|a| !is_tunnel_type(a.interface_type, &a.description)));
        let index_one: Vec<&Adapter> = adapters.iter().filter(|a| a.index == 1).collect();
        assert!(index_one.iter().any(|a| a.addresses.contains(&ip("127.0.0.1"))), "adapters: {adapters:?}");
        assert!(index_one.iter().any(|a| a.addresses.contains(&ip("::1"))), "adapters: {adapters:?}");
    }
}

