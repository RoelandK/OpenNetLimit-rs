use onl_core::models::{TrafficScope, WholePcLimit};
use std::net::IpAddr;

/// Which packets the whole-PC limit covers.
pub struct PcLimitScope;

impl PcLimitScope {
    /// The side of the network a packet is on: the internet or the local network, or
    /// [`TrafficScope::All`] for one that never leaves the PC and is on neither.
    pub fn scope_of(remote: IpAddr, loopback: bool, past_a_link: bool) -> TrafficScope {
        crate::rules::scope_of(remote, loopback, past_a_link)
    }

    /// Whether a packet with this remote end counts toward the limit in its direction. Traffic
    /// within the PC never does, and the local network only when the limit includes it.
    /// `loopback` is WinDivert saying the packet never leaves the PC, which also covers traffic
    /// to the PC's own network and public addresses.
    pub fn applies(limit: Option<&WholePcLimit>, is_upload: bool, remote: IpAddr, loopback: bool) -> bool {
        Self::applies_past_a_link(limit, is_upload, remote, loopback, false)
    }

    /// `past_a_link`: the packet crossed a dial-up link, Windows' own VPNs included, so a
    /// private address is out past it: a company network behind a VPN uses them too. Link-local
    /// and multicast addresses never get further than the link, so they stay local.
    pub fn applies_past_a_link(
        limit: Option<&WholePcLimit>,
        is_upload: bool,
        remote: IpAddr,
        loopback: bool,
        past_a_link: bool,
    ) -> bool {
        let Some(limit) = limit else { return false };
        if loopback {
            return false;
        }
        let rate = if is_upload {
            limit.upload_bytes_per_second
        } else {
            limit.download_bytes_per_second
        };
        if rate <= 0 {
            return false;
        }
        let remote = unmap(remote);
        if remote.is_loopback() {
            return false;
        }
        limit.include_lan
            || !Self::is_local_network(remote)
            || (past_a_link && Self::is_private(remote))
    }

    /// Private (RFC 1918), link-local, unique local (fc00::/7), the old IPv6 site-local
    /// (fec0::/10) and multicast or broadcast addresses. Carrier-grade NAT (100.64.0.0/10) is
    /// the provider's side, so it isn't local.
    pub fn is_local_network(address: IpAddr) -> bool {
        let address = unmap(address);
        if Self::is_private(address) {
            return true;
        }
        match address {
            IpAddr::V4(v4) => {
                let b = v4.octets();
                (b[0] == 169 && b[1] == 254) || b[0] == 0 || b[0] >= 224
            }
            IpAddr::V6(v6) => {
                let b = v6.octets();
                (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) || b[0] == 0xFF
            }
        }
    }

    /// Private (RFC 1918), unique local (fc00::/7) and the old IPv6 site-local (fec0::/10)
    /// addresses: ones a network hands out to its own hosts, which a VPN can route to as well.
    pub fn is_private(address: IpAddr) -> bool {
        let address = unmap(address);
        match address {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn limit(dl: i64, ul: i64, lan: bool) -> WholePcLimit {
        WholePcLimit {
            download_bytes_per_second: dl,
            upload_bytes_per_second: ul,
            include_lan: lan,
            ..WholePcLimit::OFF
        }
    }

    #[test]
    fn local_network_classification() {
        assert!(PcLimitScope::is_local_network("192.168.1.5".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("10.1.2.3".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("172.16.0.1".parse().unwrap()));
        assert!(!PcLimitScope::is_local_network("172.32.0.1".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("169.254.1.1".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("224.0.0.1".parse().unwrap()));
        assert!(!PcLimitScope::is_local_network("100.64.0.1".parse().unwrap()));
        assert!(!PcLimitScope::is_local_network("8.8.8.8".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("fd00::1".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("fe80::1".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("fec0::1".parse().unwrap()));
        assert!(PcLimitScope::is_local_network("ff02::1".parse().unwrap()));
        assert!(!PcLimitScope::is_local_network("2001:4860:4860::8888".parse().unwrap()));
        // IPv4-mapped IPv6 is classified as IPv4.
        assert!(PcLimitScope::is_local_network("::ffff:192.168.1.5".parse().unwrap()));
    }

    #[test]
    fn scope_respects_direction_loopback_and_lan() {
        let l = limit(1000, 0, false);
        let public: IpAddr = Ipv4Addr::new(8, 8, 8, 8).into();
        let lan: IpAddr = Ipv4Addr::new(192, 168, 1, 10).into();
        let loopback: IpAddr = Ipv4Addr::LOCALHOST.into();
        assert!(PcLimitScope::applies(Some(&l), false, public, false));
        assert!(!PcLimitScope::applies(Some(&l), true, public, false)); // upload uncapped
        assert!(!PcLimitScope::applies(Some(&l), false, lan, false)); // LAN excluded
        assert!(!PcLimitScope::applies(Some(&l), false, public, true)); // loopback never counts
        assert!(!PcLimitScope::applies(Some(&l), false, loopback, false));

        let with_lan = limit(1000, 1000, true);
        assert!(PcLimitScope::applies(Some(&with_lan), false, lan, false));
        assert!(!PcLimitScope::applies(Some(&with_lan), false, loopback, false));
        assert!(!PcLimitScope::applies(Some(&with_lan), false, public, true));

        // Past a link, a private address is no longer local traffic.
        assert!(PcLimitScope::applies_past_a_link(Some(&l), false, lan, false, true));
        let link_local: IpAddr = Ipv4Addr::new(169, 254, 1, 1).into();
        assert!(!PcLimitScope::applies_past_a_link(Some(&l), false, link_local, false, true));
        let v6: IpAddr = Ipv6Addr::LOCALHOST.into();
        assert!(!PcLimitScope::applies(Some(&with_lan), false, v6, false));
    }
}
