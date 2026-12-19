//! The WinDivert 2.2 `WINDIVERT_ADDRESS` structure, kept as an 80-byte blob with accessors for
//! the fields the engine reads.
//!
//! Layout verified against `windivert.h` (v2.2.2):
//! - bytes 0..8: `INT64 Timestamp`
//! - bytes 8..12: bitfield `Layer:8 | Event:8 | Sniffed:1 | Outbound:1 | Loopback:1 |
//!   Impostor:1 | IPv6:1 | IPChecksum:1 | TCPChecksum:1 | UDPChecksum:1 | Reserved1:8`
//! - bytes 12..16: `UINT32 Reserved2`
//! - bytes 16..80: union of `WINDIVERT_DATA_NETWORK` (8 bytes), `WINDIVERT_DATA_FLOW` /
//!   `WINDIVERT_DATA_SOCKET` (41 bytes, padded), `WINDIVERT_DATA_REFLECT` (32 bytes) and
//!   `UINT8 Reserved3[64]`.

use onl_core::models::{FlowKey, TransportProtocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Size of `WINDIVERT_ADDRESS` in bytes (WinDivert 2.2.x).
pub const WINDIVERT_ADDRESS_SIZE: usize = 80;

pub const WINDIVERT_LAYER_NETWORK: u8 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: u8 = 1;
pub const WINDIVERT_LAYER_FLOW: u8 = 2;
pub const WINDIVERT_LAYER_SOCKET: u8 = 3;
pub const WINDIVERT_LAYER_REFLECT: u8 = 4;

pub const WINDIVERT_EVENT_NETWORK_PACKET: u8 = 0;
pub const WINDIVERT_EVENT_FLOW_ESTABLISHED: u8 = 1;
pub const WINDIVERT_EVENT_FLOW_DELETED: u8 = 2;

/// `WINDIVERT_ADDRESS` (80 bytes on WinDivert 2.2).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinDivertAddress {
    pub raw: [u8; WINDIVERT_ADDRESS_SIZE],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            raw: [0u8; WINDIVERT_ADDRESS_SIZE],
        }
    }
}

impl WinDivertAddress {
    pub const fn from_raw(raw: [u8; WINDIVERT_ADDRESS_SIZE]) -> Self {
        Self { raw }
    }

    pub fn timestamp(&self) -> i64 {
        i64::from_le_bytes(self.raw[0..8].try_into().unwrap())
    }

    pub fn set_timestamp(&mut self, timestamp: i64) {
        self.raw[0..8].copy_from_slice(&timestamp.to_le_bytes());
    }

    /// The combined bitfield at bytes 8..12: Layer (bits 0-7), Event (bits 8-15), flags above.
    pub fn flags(&self) -> u32 {
        u32::from_le_bytes(self.raw[8..12].try_into().unwrap())
    }

    pub fn set_flags(&mut self, flags: u32) {
        self.raw[8..12].copy_from_slice(&flags.to_le_bytes());
    }

    pub fn layer(&self) -> u8 {
        (self.flags() & 0xFF) as u8
    }

    pub fn set_layer(&mut self, layer: u8) {
        let mut flags = self.flags();
        flags = (flags & !0xFF) | layer as u32;
        self.set_flags(flags);
    }

    pub fn event(&self) -> u8 {
        ((self.flags() >> 8) & 0xFF) as u8
    }

    pub fn set_event(&mut self, event: u8) {
        let mut flags = self.flags();
        flags = (flags & !(0xFF << 8)) | ((event as u32) << 8);
        self.set_flags(flags);
    }

    pub fn sniffed(&self) -> bool {
        self.flags() & (1 << 16) != 0
    }

    pub fn outbound(&self) -> bool {
        self.flags() & (1 << 17) != 0
    }

    pub fn set_outbound(&mut self, value: bool) {
        let mut flags = self.flags();
        if value {
            flags |= 1 << 17;
        } else {
            flags &= !(1 << 17);
        }
        self.set_flags(flags);
    }

    pub fn loopback(&self) -> bool {
        self.flags() & (1 << 18) != 0
    }

    pub fn set_loopback(&mut self, value: bool) {
        let mut flags = self.flags();
        if value {
            flags |= 1 << 18;
        } else {
            flags &= !(1 << 18);
        }
        self.set_flags(flags);
    }

    pub fn impostor(&self) -> bool {
        self.flags() & (1 << 19) != 0
    }

    pub fn ipv6(&self) -> bool {
        self.flags() & (1 << 20) != 0
    }

    pub fn set_ipv6(&mut self, value: bool) {
        let mut flags = self.flags();
        if value {
            flags |= 1 << 20;
        } else {
            flags &= !(1 << 20);
        }
        self.set_flags(flags);
    }

    /// The network interface index from the union (first 4 bytes) when the layer is network.
    pub fn network_if_index(&self) -> u32 {
        u32::from_le_bytes(self.raw[16..20].try_into().unwrap())
    }

    pub fn set_network_if_index(&mut self, index: u32) {
        self.raw[16..20].copy_from_slice(&index.to_le_bytes());
    }

    /// The sub-interface index from `WINDIVERT_DATA_NETWORK`.
    pub fn sub_if_index(&self) -> u32 {
        u32::from_le_bytes(self.raw[20..24].try_into().unwrap())
    }

    // --- WINDIVERT_DATA_FLOW / WINDIVERT_DATA_SOCKET (union starts at byte 16) ---

    pub fn flow_endpoint_id(&self) -> u64 {
        u64::from_le_bytes(self.raw[16..24].try_into().unwrap())
    }

    pub fn flow_parent_endpoint_id(&self) -> u64 {
        u64::from_le_bytes(self.raw[24..32].try_into().unwrap())
    }

    pub fn flow_process_id(&self) -> u32 {
        u32::from_le_bytes(self.raw[32..36].try_into().unwrap())
    }

    pub fn set_flow_process_id(&mut self, process_id: u32) {
        self.raw[32..36].copy_from_slice(&process_id.to_le_bytes());
    }

    /// The 16 bytes of `WINDIVERT_DATA_FLOW::LocalAddr[4]`, in memory (host) byte order.
    pub fn flow_local_addr_words(&self) -> [u8; 16] {
        self.raw[36..52].try_into().unwrap()
    }

    /// The 16 bytes of `WINDIVERT_DATA_FLOW::RemoteAddr[4]`, in memory (host) byte order.
    pub fn flow_remote_addr_words(&self) -> [u8; 16] {
        self.raw[52..68].try_into().unwrap()
    }

    pub fn set_flow_local_addr_words(&mut self, words: [u8; 16]) {
        self.raw[36..52].copy_from_slice(&words);
    }

    pub fn set_flow_remote_addr_words(&mut self, words: [u8; 16]) {
        self.raw[52..68].copy_from_slice(&words);
    }

    pub fn flow_local_port(&self) -> u16 {
        u16::from_le_bytes(self.raw[68..70].try_into().unwrap())
    }

    pub fn flow_remote_port(&self) -> u16 {
        u16::from_le_bytes(self.raw[70..72].try_into().unwrap())
    }

    pub fn set_flow_local_port(&mut self, port: u16) {
        self.raw[68..70].copy_from_slice(&port.to_le_bytes());
    }

    pub fn set_flow_remote_port(&mut self, port: u16) {
        self.raw[70..72].copy_from_slice(&port.to_le_bytes());
    }

    pub fn flow_protocol(&self) -> u8 {
        self.raw[72]
    }

    pub fn set_flow_protocol(&mut self, protocol: u8) {
        self.raw[72] = protocol;
    }

    /// Inbound packets wait in lane 0, outbound ones in lane 1.
    pub fn lane(&self) -> usize {
        if self.outbound() {
            1
        } else {
            0
        }
    }
}

/// The flow-layer data decoded from a `WINDIVERT_ADDRESS`, matching `FlowAddress.ToFlowKey`.
///
/// WinDivert's `LocalAddr`/`RemoteAddr` are four `UINT32` words in host byte order. Reversing
/// their 16 raw bytes gives the network-order address; IPv4 flows arrive as IPv4-mapped IPv6
/// (`::ffff:a.b.c.d`) and are unmapped so they equal addresses read from IPv4 packet headers.
pub fn flow_words_to_ip(words: [u8; 16]) -> IpAddr {
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = words[15 - i];
    }
    let v6 = Ipv6Addr::from(bytes);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

pub fn flow_protocol_to_transport(protocol: u8) -> TransportProtocol {
    match protocol {
        6 => TransportProtocol::Tcp,
        17 => TransportProtocol::Udp,
        _ => TransportProtocol::Other,
    }
}

/// Converts the address fields of a flow-layer `WINDIVERT_ADDRESS` into the same `FlowKey`
/// shape the network layer builds from packet headers.
pub fn flow_key_of_address(addr: &WinDivertAddress) -> FlowKey {
    FlowKey {
        protocol: flow_protocol_to_transport(addr.flow_protocol()),
        local_address: flow_words_to_ip(addr.flow_local_addr_words()),
        local_port: addr.flow_local_port(),
        remote_address: flow_words_to_ip(addr.flow_remote_addr_words()),
        remote_port: addr.flow_remote_port(),
    }
}

/// Inverse of `flow_words_to_ip`: encodes an IP address the way WinDivert's flow layer reports
/// it (network-order bytes reversed, IPv4 mapped into `::ffff:a.b.c.d`).
pub fn ip_to_flow_words(address: IpAddr) -> [u8; 16] {
    let v6 = match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    let bytes = v6.octets();
    let mut words = [0u8; 16];
    for i in 0..16 {
        words[i] = bytes[15 - i];
    }
    words
}

/// IPv4 helper used by tests and the flow encoder.
pub fn ipv4_to_flow_words(v4: Ipv4Addr) -> [u8; 16] {
    ip_to_flow_words(IpAddr::V4(v4))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_bits_round_trip() {
        let mut addr = WinDivertAddress::default();
        assert!(!addr.outbound());
        assert_eq!(addr.lane(), 0);
        addr.set_outbound(true);
        addr.set_loopback(true);
        addr.set_ipv6(true);
        assert!(addr.outbound());
        assert!(addr.loopback());
        assert!(addr.ipv6());
        assert_eq!(addr.lane(), 1);
        addr.set_timestamp(-123456789);
        assert_eq!(addr.timestamp(), -123456789);
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), WINDIVERT_ADDRESS_SIZE);
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
    }

    #[test]
    fn layer_and_event_are_in_separate_bytes() {
        let mut addr = WinDivertAddress::default();
        addr.set_layer(WINDIVERT_LAYER_FLOW);
        addr.set_event(WINDIVERT_EVENT_FLOW_ESTABLISHED);
        addr.set_outbound(true);
        assert_eq!(addr.layer(), 2);
        assert_eq!(addr.event(), 1);
        assert!(addr.outbound());
        assert_eq!(addr.flags(), 2 | (1 << 8) | (1 << 17));
    }

    #[test]
    fn flow_fields_decode_like_flow_address() {
        let mut addr = WinDivertAddress::default();
        addr.set_flow_process_id(4242);
        addr.set_flow_protocol(6);
        addr.set_flow_local_addr_words(ip_to_flow_words("::ffff:192.168.1.27".parse().unwrap()));
        addr.set_flow_local_port(50123);
        addr.set_flow_remote_addr_words(ip_to_flow_words("::ffff:104.20.23.154".parse().unwrap()));
        addr.set_flow_remote_port(443);
        let key = flow_key_of_address(&addr);
        assert_eq!(key.protocol, TransportProtocol::Tcp);
        assert_eq!(key.local_address, "192.168.1.27".parse::<IpAddr>().unwrap());
        assert_eq!(key.local_port, 50123);
        assert_eq!(key.remote_address, "104.20.23.154".parse::<IpAddr>().unwrap());
        assert_eq!(key.remote_port, 443);
        assert_eq!(addr.flow_process_id(), 4242);

        addr.set_flow_local_addr_words(ip_to_flow_words("2001:db8::10".parse().unwrap()));
        assert_eq!(flow_key_of_address(&addr).local_address, "2001:db8::10".parse::<IpAddr>().unwrap());

        // A host-order IPv6Addr whose memory bytes are 0..15 reversed reads back as 0..15.
        let mut words = [0u8; 16];
        for i in 0..16 {
            words[i] = (15 - i) as u8;
        }
        let mut v6 = [0u8; 16];
        for i in 0..16 {
            v6[i] = i as u8;
        }
        assert_eq!(flow_words_to_ip(words), IpAddr::V6(Ipv6Addr::from(v6)));
    }
}
