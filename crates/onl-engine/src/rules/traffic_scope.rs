//! Classifies the side of the network a connection is on, as the whole-PC limit does. A rule's
//! `traffic_scope` follows this: internet only, local network only, or both.

use onl_core::models::TrafficScope;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv6Addr};

/// The IPv6 networks the PC's own adapters are on, tunnels and VPN adapters left out. Swapped
/// whole when the network changes, and read without a lock for every packet.
static OWN_NETWORKS: Mutex<Vec<(Ipv6Addr, u8)>> = Mutex::new(Vec::new());

/// Takes the PC's IPv6 addresses with their prefix lengths, so a neighbour reached over its
/// public IPv6 address counts as the local network. Link-local addresses are local anyway, and
/// prefixes shorter than /48 (a provider's, not a home network's) or a whole /128 are left out.
pub fn set_own_networks<I>(addresses: I)
where
    I: IntoIterator<Item = (IpAddr, u8)>,
{
    let mut networks: Vec<(Ipv6Addr, u8)> = Vec::new();
    for (address, prefix) in addresses {
        let IpAddr::V6(v6) = address else { continue };
        // fe80::/10 link-local covers the first ten bits 1111111010: first byte 0xfe, second & 0xc0 == 0x80.
        let b = v6.octets();
        if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || v6.to_ipv4_mapped().is_some() {
            continue;
        }
        if !(48..128).contains(&prefix) {
            continue;
        }
        let masked = masked_v6(v6, prefix);
        if !networks.contains(&(masked, prefix)) {
            networks.push((masked, prefix));
        }
    }
    *OWN_NETWORKS.lock() = networks;
}

pub fn clear_own_networks() {
    OWN_NETWORKS.lock().clear();
}

fn masked_v6(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mut b = address.octets();
    for (i, byte) in b.iter_mut().enumerate() {
        let bits_from_start = i as i32 * 8;
        let keep = (prefix as i32 - bits_from_start).clamp(0, 8) as u32;
        *byte &= if keep == 0 { 0 } else { 0xFFu8 << (8 - keep) };
    }
    Ipv6Addr::from(b)
}

fn on_own_network(address: IpAddr) -> bool {
    let IpAddr::V6(v6) = unmap(address) else { return false };
    let networks = OWN_NETWORKS.lock();
    networks.iter().any(|(network, prefix)| masked_v6(v6, *prefix) == *network)
}

fn unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Private (RFC 1918), unique local (fc00::/7) and the old IPv6 site-local (fec0::/10) addresses:
/// ones a network hands out to its own hosts, which a VPN can route to as well.
pub fn is_private(address: IpAddr) -> bool {
    match unmap(address) {
        IpAddr::V4(v4) => {
            let b = v4.octets();
            b[0] == 10
                || (b[0] == 172 && (b[1] & 0xF0) == 16)
                || (b[0] == 192 && b[1] == 168)
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0)
        }
    }
}

/// Private (RFC 1918), link-local, unique local (fc00::/7), the old IPv6 site-local (fec0::/10)
/// and multicast or broadcast addresses, and an address on one of the PC's own IPv6 networks.
/// Carrier-grade NAT (100.64.0.0/10) is the provider's side, so it isn't local.
pub fn is_local_network(address: IpAddr) -> bool {
    let address = unmap(address);
    if is_private(address) {
        return true;
    }
    match address {
        IpAddr::V4(v4) => {
            let b = v4.octets();
            (b[0] == 169 && b[1] == 254) || b[0] == 0 || b[0] >= 224
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) || b[0] == 0xFF || on_own_network(address)
        }
    }
}

/// The side of the network a packet is on: the internet or the local network, or
/// `TrafficScope::All` for one that never leaves the PC and is on neither.
/// `past_a_link`: the packet crossed a dial-up link or one of Windows' own VPNs, so a private
/// address is out past it. Link-local and multicast addresses never get further than the link.
pub fn scope_of(remote: IpAddr, loopback: bool, past_a_link: bool) -> TrafficScope {
    let remote = unmap(remote);
    if loopback || remote.is_loopback() {
        return TrafficScope::All;
    }
    if is_local_network(remote) && !(past_a_link && (is_private(remote) || on_own_network(remote))) {
        TrafficScope::Local
    } else {
        TrafficScope::Internet
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn local_and_internet_classification() {
        assert_eq!(scope_of(v4(192, 168, 1, 5), false, false), TrafficScope::Local);
        assert_eq!(scope_of(v4(10, 1, 2, 3), false, false), TrafficScope::Local);
        assert_eq!(scope_of(v4(172, 16, 0, 1), false, false), TrafficScope::Local);
        assert_eq!(scope_of(v4(172, 32, 0, 1), false, false), TrafficScope::Internet);
        assert_eq!(scope_of(v4(100, 64, 0, 1), false, false), TrafficScope::Internet);
        assert_eq!(scope_of(v4(8, 8, 8, 8), false, false), TrafficScope::Internet);
        assert_eq!(scope_of(v4(127, 0, 0, 1), false, false), TrafficScope::All);
        assert_eq!(scope_of(v4(8, 8, 8, 8), true, false), TrafficScope::All);
        assert_eq!(scope_of("fd00::1".parse().unwrap(), false, false), TrafficScope::Local);
        assert_eq!(scope_of("fe80::1".parse().unwrap(), false, false), TrafficScope::Local);
        assert_eq!(scope_of("2001:4860:4860::8888".parse().unwrap(), false, false), TrafficScope::Internet);
        // IPv4-mapped IPv6 classifies as IPv4.
        assert_eq!(scope_of("::ffff:192.168.1.5".parse().unwrap(), false, false), TrafficScope::Local);
        // Past a link, a private address is no longer local, but link-local stays local.
        assert_eq!(scope_of(v4(192, 168, 1, 5), false, true), TrafficScope::Internet);
        assert_eq!(scope_of(v4(169, 254, 1, 1), false, true), TrafficScope::Local);
        assert_eq!(scope_of(v4(8, 8, 8, 8), false, true), TrafficScope::Internet);
    }

    #[test]
    fn own_ipv6_networks_count_as_local() {
        let own: Ipv6Addr = "2001:db8:1234:5678::1".parse().unwrap();
        let neighbour: IpAddr = "2001:db8:1234:5678::99".parse().unwrap();
        assert_eq!(scope_of(neighbour, false, false), TrafficScope::Internet);
        set_own_networks([(IpAddr::V6(own), 64)]);
        assert_eq!(scope_of(neighbour, false, false), TrafficScope::Local);
        assert!(is_local_network(neighbour));
        // Past a link the PC's own network is private-side again.
        assert_eq!(scope_of(neighbour, false, true), TrafficScope::Internet);
        // Too-wide prefixes and /128 are ignored.
        set_own_networks([(IpAddr::V6(own), 32), (IpAddr::V6(own), 128)]);
        assert_eq!(scope_of(neighbour, false, false), TrafficScope::Internet);
        clear_own_networks();
        assert_eq!(scope_of(neighbour, false, false), TrafficScope::Internet);
    }
}
