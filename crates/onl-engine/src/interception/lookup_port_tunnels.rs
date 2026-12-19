//! Kernel flows on the DNS and NTP ports that carry a VPN rather than lookups.

use super::packet_endpoints::PacketEndpoints;
use onl_core::models::TransportProtocol;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const MAX_FLOWS: usize = 256;
pub const FORGOTTEN_AFTER_MS: i64 = 120_000;
pub const LOOKUP_PAYLOAD_MAX: i32 = 1232;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    protocol: TransportProtocol,
    ends: PacketEndpoints,
}

/// Kernel flows on the DNS and NTP ports that carry a VPN rather than lookups. A WireGuard or
/// OpenVPN DCO tunnel moved to port 53 or 123 gets past firewalls that only let lookups out, and
/// its keepalives and ACKs are a lookup's size. Once one of a flow's packets has gone past that
/// size, the rest of the flow counts too. A flow is forgotten two minutes after its last packet,
/// and only the most recently used are kept.
pub struct LookupPortTunnels {
    flows: Mutex<HashMap<Key, i64>>,
    now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    count: AtomicUsize,
}

impl Default for LookupPortTunnels {
    fn default() -> Self {
        Self::new()
    }
}

impl LookupPortTunnels {
    pub fn new() -> Self {
        Self::with_now_ms(Box::new(crate::clock::monotonic_ms))
    }

    pub fn with_now_ms(now_ms: Box<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            flows: Mutex::new(HashMap::new()),
            now_ms,
            count: AtomicUsize::new(0),
        }
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Whether a kernel packet's flow is a tunnel on a lookup port: this packet is bigger than a
    /// lookup, or one of the flow's before it was. Only port 53 and 123 at the far end are looked at.
    pub fn saw(&self, protocol: TransportProtocol, ends: &PacketEndpoints, payload_length: i32) -> bool {
        if ends.remote_port != 53 && ends.remote_port != 123 {
            return false;
        }
        let tunnel = payload_length > LOOKUP_PAYLOAD_MAX;
        if !tunnel && self.count.load(Ordering::SeqCst) == 0 {
            return false;
        }
        let key = Key {
            protocol,
            ends: *ends,
        };
        let now = (self.now_ms)();
        let mut flows = self.flows.lock();
        if !tunnel {
            let Some(&seen_at) = flows.get(&key) else {
                return false;
            };
            if now - seen_at >= FORGOTTEN_AFTER_MS {
                flows.remove(&key);
                self.count.store(flows.len(), Ordering::SeqCst);
                return false;
            }
        }
        flows.insert(key, now);
        if flows.len() > MAX_FLOWS {
            trim(&mut flows, now);
        }
        self.count.store(flows.len(), Ordering::SeqCst);
        true
    }
}

/// Drops the flows quiet for two minutes, then the least recently used, down to seven eighths
/// of the limit so the next new flow doesn't trim again.
fn trim(flows: &mut HashMap<Key, i64>, now: i64) {
    flows.retain(|_, &mut seen_at| now - seen_at < FORGOTTEN_AFTER_MS);
    let target = MAX_FLOWS * 7 / 8;
    if flows.len() <= target {
        return;
    }
    let excess = flows.len() - target;
    let mut by_age: Vec<(i64, Key)> = flows.iter().map(|(key, &seen)| (seen, *key)).collect();
    by_age.sort_by_key(|(seen, _)| *seen);
    for (_, key) in by_age.into_iter().take(excess) {
        flows.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn flow(local_port: u16, remote_port: u16) -> PacketEndpoints {
        PacketEndpoints {
            local_address: "192.168.1.27".parse::<IpAddr>().unwrap(),
            local_port,
            remote_address: "203.0.113.9".parse::<IpAddr>().unwrap(),
            remote_port,
        }
    }

    #[test]
    fn flow_on_lookup_port_counts_once_packet_passes_lookup_size_until_quiet() {
        let now = std::sync::Arc::new(parking_lot::Mutex::new(0i64));
        let clock = now.clone();
        let tunnels = LookupPortTunnels::with_now_ms(Box::new(move || *clock.lock()));
        assert!(!tunnels.saw(TransportProtocol::Udp, &flow(51820, 53), 100));
        assert!(tunnels.saw(TransportProtocol::Udp, &flow(51820, 53), 1233));
        assert!(tunnels.saw(TransportProtocol::Udp, &flow(51820, 53), 32));
        assert!(!tunnels.saw(TransportProtocol::Udp, &flow(51821, 53), 32));
        assert!(!tunnels.saw(TransportProtocol::Tcp, &flow(51820, 53), 32));

        *now.lock() = 119_999;
        assert!(tunnels.saw(TransportProtocol::Udp, &flow(51820, 53), 32));
        *now.lock() = 239_998;
        assert!(tunnels.saw(TransportProtocol::Udp, &flow(51820, 53), 32));
        *now.lock() = 359_998;
        assert!(!tunnels.saw(TransportProtocol::Udp, &flow(51820, 53), 32));
        assert_eq!(tunnels.count(), 0);
    }

    #[test]
    fn other_ports_are_left_alone() {
        let tunnels = LookupPortTunnels::with_now_ms(Box::new(|| 0));
        for port in [443, 67, 51820] {
            assert!(!tunnels.saw(TransportProtocol::Udp, &flow(51820, port), 1400));
            assert_eq!(tunnels.count(), 0);
        }
    }

    #[test]
    fn only_most_recently_used_flows_are_kept() {
        let now = std::sync::Arc::new(parking_lot::Mutex::new(0i64));
        let clock = now.clone();
        let tunnels = LookupPortTunnels::with_now_ms(Box::new(move || *clock.lock()));
        for port in 1..=(MAX_FLOWS + 50) as u16 {
            assert!(tunnels.saw(TransportProtocol::Udp, &flow(port, 123), 1400));
            *now.lock() += 1;
        }
        assert!(tunnels.count() <= MAX_FLOWS);
        assert!(tunnels.saw(TransportProtocol::Udp, &flow((MAX_FLOWS + 50) as u16, 123), 48));
        assert!(!tunnels.saw(TransportProtocol::Udp, &flow(1, 123), 48));
    }
}
