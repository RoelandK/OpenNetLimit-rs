//! Which flow the later fragments of a UDP datagram belong to. Only the first one has the ports,
//! so its flow is kept by what every fragment has: where it's from and to, and the
//! identification its sender gave the datagram. Not thread-safe: only the packet loop uses it.

use crate::clock::{monotonic_ms, ClockFn};
use onl_core::models::{FlowKey, TransportProtocol};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// The most datagrams kept. Each has one place it can go, and a newer one there replaces it,
/// so a flood of first fragments costs others their flow at worst and never any memory.
pub const MAX_DATAGRAMS: usize = 1024;

/// How long after the first fragment the others can come. They're sent in one go, and the
/// identification is only 16 bits in IPv4, so a busy sender soon uses it again.
pub const FORGOTTEN_AFTER_MS: i64 = 5_000;

const UDP: u8 = 17;
const MAX_EXTENSION_HEADERS: usize = 8;

#[derive(Clone, Copy)]
struct Datagram {
    identification: u32,
    flow: FlowKey,
    seen_at_ms: i64,
}

pub struct UdpFragments {
    datagrams: Vec<Option<Datagram>>,
    now_ms: ClockFn,
}

impl Default for UdpFragments {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpFragments {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(monotonic_ms))
    }

    pub fn with_clock(now_ms: ClockFn) -> Self {
        Self {
            datagrams: vec![None; MAX_DATAGRAMS],
            now_ms,
        }
    }

    /// Keeps the flow of a packet that turns out to be a datagram's first fragment.
    pub fn saw(&mut self, packet: &[u8], packet_key: FlowKey) {
        if let Some((identification, true, _)) = try_read(packet) {
            let place = place_of(packet_key.local_address, packet_key.remote_address, identification);
            self.datagrams[place] = Some(Datagram {
                identification,
                flow: packet_key,
                seen_at_ms: (self.now_ms)(),
            });
        }
    }

    /// The flow a later fragment belongs to, and how many of the datagram's bytes it has. None
    /// for any other packet, and when its first fragment wasn't seen.
    pub fn try_find(&self, packet: &[u8]) -> Option<(FlowKey, i32)> {
        let (identification, first, payload_length) = try_read(packet)?;
        if first {
            return None;
        }
        let ipv4 = packet.first().is_some_and(|byte| byte >> 4 == 4);
        let source = if ipv4 {
            IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]))
        } else {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[8..24]);
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        let destination = if ipv4 {
            IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
        } else {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[24..40]);
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        let datagram = self.datagrams[place_of(source, destination, identification)]?;
        if datagram.identification != identification
            || datagram.flow.local_address != source
            || datagram.flow.remote_address != destination
            || (self.now_ms)() - datagram.seen_at_ms >= FORGOTTEN_AFTER_MS
        {
            return None;
        }
        Some((datagram.flow, payload_length))
    }
}

fn place_of(source: IpAddr, destination: IpAddr, identification: u32) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    source.hash(&mut hasher);
    destination.hash(&mut hasher);
    identification.hash(&mut hasher);
    (hasher.finish() as usize) % MAX_DATAGRAMS
}

/// Reads what a fragment of a UDP datagram says about itself. None for a whole one, and for a
/// packet whose lengths don't add up.
fn try_read(packet: &[u8]) -> Option<(u32, bool, i32)> {
    if packet.len() >= 20 && packet[0] >> 4 == 4 {
        // The last 13 bits are where in the datagram it starts, the one before says more follow.
        let place = u16::from_be_bytes([packet[6], packet[7]]) & 0x3FFF;
        if packet[9] != UDP || place == 0 {
            return None;
        }
        let header_length = ((packet[0] & 0x0F) as usize) * 4;
        let total_length = (u16::from_be_bytes([packet[2], packet[3]]) as usize).min(packet.len());
        if header_length < 20 || header_length > packet.len() || total_length < header_length {
            return None;
        }
        let identification = u16::from_be_bytes([packet[4], packet[5]]) as u32;
        let first = (place & 0x1FFF) == 0;
        let payload_length = (total_length - header_length) as i32;
        return Some((identification, first, payload_length));
    }
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }

    let end = (40 + u16::from_be_bytes([packet[4], packet[5]]) as usize).min(packet.len());
    let mut next = packet[6];
    let mut at = 40usize;
    // Hop-by-hop options, routing and destination options can come before the fragment header.
    let mut headers = 0;
    while headers < MAX_EXTENSION_HEADERS && matches!(next, 0 | 43 | 60) {
        if at + 2 > end {
            return None;
        }
        next = packet[at];
        at += (packet[at + 1] as usize + 1) * 8;
        headers += 1;
    }
    if next != 44 || at + 8 > end || at >= packet.len() || packet[at] != UDP {
        return None;
    }
    // The first 13 bits are where it starts, the last one says more follow.
    let part = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) & 0xFFF9;
    if part == 0 {
        return None;
    }
    let identification = u32::from_be_bytes([
        packet[at + 4],
        packet[at + 5],
        packet[at + 6],
        packet[at + 7],
    ]);
    let first = part >> 3 == 0;
    let payload_length = (end - at - 8) as i32;
    Some((identification, first, payload_length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn clock(start: i64) -> (ClockFn, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(start));
        let now_clone = now.clone();
        (Arc::new(move || now_clone.load(Ordering::SeqCst)), now)
    }

    fn flow_v4(src: Ipv4Addr, dst: Ipv4Addr) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Udp,
            local_address: IpAddr::V4(src),
            local_port: 5000,
            remote_address: IpAddr::V4(dst),
            remote_port: 6000,
        }
    }

    fn ipv4_fragment(identification: u16, offset_and_flags: u16, body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20 + body.len()];
        packet[0] = 0x45;
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[4..6].copy_from_slice(&identification.to_be_bytes());
        packet[6..8].copy_from_slice(&offset_and_flags.to_be_bytes());
        packet[8] = 64;
        packet[9] = UDP;
        packet[12..16].copy_from_slice(&[192, 168, 1, 20]);
        packet[16..20].copy_from_slice(&[203, 0, 113, 9]);
        packet[20..].copy_from_slice(body);
        packet
    }

    fn ipv6_fragment(identification: u32, offset_and_flags: u16, body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + 8 + body.len()];
        packet[0] = 0x60;
        let payload = (8 + body.len()) as u16;
        packet[4..6].copy_from_slice(&payload.to_be_bytes());
        packet[6] = 44; // fragment header
        packet[7] = 64;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        packet[40] = UDP;
        packet[42..44].copy_from_slice(&offset_and_flags.to_be_bytes());
        packet[44..48].copy_from_slice(&identification.to_be_bytes());
        packet[48..].copy_from_slice(body);
        packet
    }

    #[test]
    fn later_ipv4_fragments_find_the_first_fragments_flow() {
        let (now_clock, _now) = clock(1000);
        let mut fragments = UdpFragments::with_clock(now_clock);
        let src = Ipv4Addr::new(192, 168, 1, 20);
        let dst = Ipv4Addr::new(203, 0, 113, 9);
        let flow = flow_v4(src, dst);
        // First fragment: more fragments (0x2000), offset 0.
        fragments.saw(&ipv4_fragment(77, 0x2000, &[0u8; 100]), flow);
        // Later fragment: offset 185 * 8 = 1480.
        let later = ipv4_fragment(77, 185, &[0u8; 200]);
        let (found, length) = fragments.try_find(&later).expect("flow found");
        assert_eq!(found, flow);
        assert_eq!(length, 200);
    }

    #[test]
    fn later_ipv6_fragments_find_the_first_fragments_flow() {
        let (now_clock, _now) = clock(0);
        let mut fragments = UdpFragments::with_clock(now_clock);
        let flow = FlowKey {
            protocol: TransportProtocol::Udp,
            local_address: IpAddr::V6(Ipv6Addr::LOCALHOST),
            local_port: 5000,
            remote_address: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            remote_port: 6000,
        };
        fragments.saw(&ipv6_fragment(0x1234_5678, 0x0001, &[0u8; 64]), flow);
        // Offset 185 * 8 = 1480, M flag clear.
        let later = ipv6_fragment(0x1234_5678, 185 << 3, &[0u8; 80]);
        let (found, length) = fragments.try_find(&later).expect("found");
        assert_eq!(found, flow);
        assert_eq!(length, 80);
    }

    #[test]
    fn fragments_expire_unseen_and_mismatched_ones_are_ignored() {
        let (now_clock, now) = clock(0);
        let mut fragments = UdpFragments::with_clock(now_clock);
        let flow = flow_v4(Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(203, 0, 113, 9));
        let first = ipv4_fragment(5, 0x2000, &[0u8; 100]);
        fragments.saw(&first, flow);
        // Wrong identification.
        assert!(fragments.try_find(&ipv4_fragment(6, 1, &[0u8; 100])).is_none());
        // First fragment is not a "later" fragment.
        assert!(fragments.try_find(&first).is_none());
        // Non-UDP fragment is ignored.
        let mut other = ipv4_fragment(5, 1, &[0u8; 100]);
        other[9] = 6;
        assert!(fragments.try_find(&other).is_none());
        now.store(FORGOTTEN_AFTER_MS, Ordering::SeqCst);
        assert!(fragments.try_find(&ipv4_fragment(5, 1, &[0u8; 100])).is_none());
    }

    #[test]
    fn a_flood_of_first_fragments_stays_bounded() {
        let (now_clock, _now) = clock(0);
        let mut fragments = UdpFragments::with_clock(now_clock);
        let flow = flow_v4(Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(203, 0, 113, 9));
        for id in 0..(MAX_DATAGRAMS as u16 * 4) {
            fragments.saw(&ipv4_fragment(id, 0x2000, &[0u8; 16]), flow);
        }
        assert!(fragments.datagrams.len() == MAX_DATAGRAMS);
    }
}
